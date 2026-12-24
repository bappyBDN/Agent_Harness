"""Append-only, hash-chained audit trail with redaction."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from uesh_core.canonical import content_hash

from .db import utcnow
from .models import AuditLog

_SENSITIVE_KEYS = re.compile(r"pass(word)?|secret|token|api[_-]?key|authorization|cookie|private", re.I)
_MAX_STR = 500


def redact(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated]"
    if isinstance(value, dict):
        return {k: ("[redacted]" if _SENSITIVE_KEYS.search(str(k)) else redact(v, depth + 1)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value[:50]]
    if isinstance(value, str) and len(value) > _MAX_STR:
        return value[:_MAX_STR] + "...[truncated]"
    return value


def record(
    db: Session,
    *,
    action: str,
    actor=None,
    entity_type: str = "",
    entity_id: str = "",
    outcome: str = "success",
    details: dict[str, Any] | None = None,
    request_id: str = "",
    ip: str = "",
) -> AuditLog:
    """Add an audit row to the current transaction (committed with the change it describes)."""
    if db.get_bind().dialect.name == "postgresql":
        # serialise chain appends across concurrent transactions
        db.execute(text("SELECT pg_advisory_xact_lock(727274)"))
    prev = db.execute(select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)).scalar()
    entry = AuditLog(
        occurred_at=utcnow(),
        actor_id=getattr(actor, "id", None),
        actor_email=getattr(actor, "email", "") or "",
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id)[:80],  # column limit; a longer name (an upload filename) would fail the write
        outcome=outcome,
        request_id=request_id,
        ip=ip,
        details=redact(details or {}),
        prev_hash=prev or "",
    )
    entry.entry_hash = content_hash({
        "prev": entry.prev_hash, "at": entry.occurred_at.isoformat(), "actor": str(entry.actor_id),
        "action": action, "entity": f"{entity_type}:{entity_id}", "outcome": outcome, "details": entry.details,
    })
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Return (ok, first_broken_id). Detects edits/deletions of audit rows."""
    prev = ""
    for row in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars():
        expected = content_hash({
            "prev": prev, "at": row.occurred_at.isoformat(), "actor": str(row.actor_id), "action": row.action,
            "entity": f"{row.entity_type}:{row.entity_id}", "outcome": row.outcome, "details": row.details,
        })
        if row.prev_hash != prev or row.entry_hash != expected:
            return False, row.id
        prev = row.entry_hash
    return True, None
