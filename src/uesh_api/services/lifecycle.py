"""Shared draft -> in_review -> approved/rejected lifecycle for every versioned entity."""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal

from sqlalchemy.orm import Session

from ..config import Settings
from ..db import utcnow
from ..deps import Actor, log
from ..errors import ApiError, conflict
from ..models import Approval

EDITABLE = ("draft", "rejected")


def ensure_editable(version, expected_revision: int | None) -> None:
    if version.state not in EDITABLE:
        raise conflict("VERSION_IMMUTABLE",
                       f"Version {version.version_no} is {version.state}; create a new version to change it")
    if expected_revision is not None and expected_revision != version.revision:
        raise conflict("VERSION_CONFLICT", "This draft was modified by someone else. Refresh and review the "
                       "latest version.", {"current_revision": version.revision})


def mark_edited(version) -> None:
    version.revision += 1
    version.content_hash = None
    if version.state == "rejected":
        version.state = "draft"


def ensure_no_open_draft(versions) -> None:
    open_v = [v for v in versions if v.state in ("draft", "in_review", "rejected")]
    if open_v:
        raise conflict("OPEN_DRAFT_EXISTS",
                       f"Version {open_v[0].version_no} is still {open_v[0].state}; finish or edit it first")


def submit(db: Session, actor: Actor, version, entity_type: str, entity_label: str,
           compute_hash: Callable[[], str], expected_revision: int | None) -> None:
    ensure_editable(version, expected_revision)
    version.content_hash = compute_hash()
    version.state = "in_review"
    version.submitted_at = utcnow()
    version.revision += 1
    log(db, actor, f"{entity_type}.submitted", entity_type, entity_label,
        {"version": version.version_no, "content_hash": version.content_hash})


def review(db: Session, actor: Actor, settings: Settings, version, entity_type: str, entity_label: str,
           decision: Literal["approved", "rejected"], expected_hash: str, note: str,
           compute_hash: Callable[[], str]) -> None:
    if version.state != "in_review":
        raise conflict("INVALID_TRANSITION", f"Only in_review versions can be reviewed (state is {version.state})")
    if expected_hash != version.content_hash:
        raise conflict("CONTENT_CHANGED", "The reviewed content hash does not match the submitted version",
                       {"content_hash": version.content_hash})
    if compute_hash() != version.content_hash:
        raise conflict("CONTENT_TAMPERED", "Stored content no longer matches its submitted hash; resubmit")
    if _contributed(db, actor, version, entity_type, entity_label) and not (
            settings.allow_self_approval and settings.environment != "prod"):
        log(db, actor, f"{entity_type}.review_denied", entity_type, entity_label,
            {"reason": "self-approval"}, outcome="denied")
        db.commit()
        raise ApiError(403, "SELF_APPROVAL_FORBIDDEN",
                       "You wrote or edited this version, so someone else must review it")
    if decision == "rejected" and not note.strip():
        raise ApiError(422, "VALIDATION_FAILED", "A rejection needs a reason")
    version.state = decision
    version.revision += 1
    record_decision(db, version, decision, actor.id, version.content_hash, note)
    log(db, actor, f"{entity_type}.{decision}", entity_type, entity_label,
        {"version": version.version_no, "content_hash": version.content_hash, "note": note})


def _contributed(db: Session, actor: Actor, version, entity_type: str, entity_label: str) -> bool:
    """Did this person write any part of this version: as its author, by editing the draft, or by importing it?

    Comparing only `authored_by` let someone edit another person's draft and then approve it alone.
    """
    if version.authored_by == actor.id:
        return True
    from sqlalchemy import select

    from ..models import AuditLog

    rows = db.execute(select(AuditLog.details).where(
        AuditLog.entity_type == entity_type, AuditLog.entity_id == str(entity_label), AuditLog.actor_id == actor.id,
        AuditLog.action.in_((f"{entity_type}.version_edited", f"{entity_type}.imported")))).scalars().all()
    return any((d or {}).get("version") == version.version_no for d in rows)


def record_decision(db: Session, target, decision: str, reviewer_id, content_hash: str, note: str) -> None:
    """The single place a review decision is stored: one append-only row in `approvals`."""
    db.add(Approval.for_target(target, content_hash=content_hash, decision=decision, reviewer_id=reviewer_id,
                               note=note, decided_at=utcnow()))
    db.flush()
    db.expire(target, ["approvals"])  # the next read sees the new decision


def latest_approved(versions):
    approved = [v for v in versions if v.state == "approved"]
    return max(approved, key=lambda v: v.version_no) if approved else None


def next_version_no(versions) -> int:
    return max((v.version_no for v in versions), default=0) + 1
