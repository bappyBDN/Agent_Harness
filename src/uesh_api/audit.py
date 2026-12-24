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
    entry.entry_hash = _hash_v2(entry, entry.prev_hash)
    db.add(entry)
    db.flush()
    return entry


def _hash_v1(row: AuditLog, prev: str) -> str:
    """Rows written before December 2026: actor email, address and request id were not covered."""
    return content_hash({
        "prev": prev, "at": row.occurred_at.isoformat(), "actor": str(row.actor_id), "action": row.action,
        "entity": f"{row.entity_type}:{row.entity_id}", "outcome": row.outcome, "details": row.details,
    })


def _hash_v2(row: AuditLog, prev: str) -> str:
    """Every stored field is covered."""
    return content_hash({
        "v": 2, "prev": prev, "at": row.occurred_at.isoformat(), "actor": str(row.actor_id),
        "actor_email": row.actor_email, "action": row.action, "entity": f"{row.entity_type}:{row.entity_id}",
        "outcome": row.outcome, "request_id": row.request_id, "ip": row.ip, "details": row.details,
    })


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Return (ok, first_broken_id). Detects edits/deletions of audit rows.

    Older rows may use the first hash format; once a row uses the current one, every later row must too, so an
    edited row cannot be passed off as an old-format row.
    """
    prev, current_seen = "", False
    for row in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars():
        if row.prev_hash != prev:
            return False, row.id
        if row.entry_hash == _hash_v2(row, prev):
            current_seen = True
        elif current_seen or row.entry_hash != _hash_v1(row, prev):
            return False, row.id
        prev = row.entry_hash
    return True, None


def head(db: Session) -> tuple[int, str] | None:
    row = db.execute(select(AuditLog.id, AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)).first()
    return (row[0], row[1]) if row else None


ANCHOR_RE = re.compile(r"^audit-anchor (\d+) ([0-9a-f]{64})$", re.M)


def verify_anchors(db: Session, messages: str) -> list[str]:
    """Check the audit rows recorded in signed registry commits ("audit-anchor <id> <hash>") are unchanged.

    The registry lives outside the database (and may be pushed to a remote), so rewriting the whole chain after
    an edit is caught here even though anyone with database access could recompute the hashes themselves.
    """
    problems = []
    for row_id, digest in ANCHOR_RE.findall(messages):
        row = db.get(AuditLog, int(row_id))
        if row is None:
            problems.append(f"audit row {row_id} recorded in the registry is missing")
        elif row.entry_hash != digest:
            problems.append(f"audit row {row_id} differs from the hash recorded in the registry")
    return problems
