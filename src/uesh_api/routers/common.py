from __future__ import annotations

import uuid
from typing import Any

from fastapi import Query, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..errors import invalid, not_found


class In(BaseModel):
    """Base for request bodies: unknown fields are rejected, never silently dropped."""

    model_config = ConfigDict(extra="forbid")


class Page:
    def __init__(self, page: int = Query(1, ge=1, le=10000), page_size: int = Query(25, ge=1, le=100)):
        self.page, self.page_size = page, page_size

    def apply(self, db: Session, stmt) -> tuple[list[Any], int]:
        total = db.execute(select(func.count()).select_from(stmt.order_by(None).subquery())).scalar_one()
        rows = db.execute(stmt.offset((self.page - 1) * self.page_size).limit(self.page_size)).scalars().all()
        return list(rows), total

    def envelope(self, items: list[Any], total: int) -> dict[str, Any]:
        return {"items": items, "total": total, "page": self.page, "page_size": self.page_size}


def parse_uuid(value: str, entity: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        raise not_found(entity) from exc


def get_or_404(db: Session, model, ident, entity: str):
    obj = db.get(model, ident)
    if obj is None:
        raise not_found(entity)
    return obj


def version_or_404(versions, version_no: int, entity: str):
    for v in versions:
        if v.version_no == version_no:
            return v
    raise not_found(f"{entity} version {version_no}")


def pydantic_errors(exc) -> list[dict[str, str]]:
    return [{"loc": ".".join(str(p) for p in e["loc"]), "msg": e["msg"]} for e in exc.errors()]


def raise_pydantic(exc, message: str = "Validation failed"):
    raise invalid(message, pydantic_errors(exc))


def user_label(user) -> dict[str, Any] | None:
    if user is None:
        return None
    return {"id": str(user.id), "display_name": user.display_name}


API_PREFIX = "/api/v1"


def created(response: Response, path: str) -> None:
    """REST: a 201 response names the new resource's URL in Location (RFC 9110 section 10.2.2)."""
    response.headers["Location"] = API_PREFIX + path


def approval_history(target) -> list[dict[str, Any]]:
    """Every review decision on a target, oldest first, in one shape for all entity types."""
    from sqlalchemy.orm import object_session

    from ..models import User

    s = object_session(target)
    return [{"decision": a.decision, "content_hash": a.content_hash, "note": a.note, "decided_at": a.decided_at,
             "reviewer": user_label(s.get(User, a.reviewer_id) if s else None)} for a in target.approvals]


def like_escape(text: str) -> str:
    """Search text is matched literally: % and _ typed by a user are not wildcards."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
