from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .config import Settings, get_settings
from .db import get_db, session_factory, utcnow
from .errors import ApiError
from .models import AuthSession, User
from .security import CSRF_HEADER, SESSION_COOKIE, constant_time_equal, permissions_for, token_hash

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class Actor:
    user: User
    session: AuthSession
    permissions: set[str]
    request_id: str
    ip: str

    @property
    def id(self):
        return self.user.id

    @property
    def email(self):
        return self.user.email

    def can(self, perm: str) -> bool:
        return perm in self.permissions


def client_ip(request: Request) -> str:
    # Deliberately ignores X-Forwarded-For: trust a proxy header only behind a configured proxy.
    return request.client.host if request.client else ""


def current_actor(request: Request, db: Session = Depends(get_db),
                  settings: Settings = Depends(get_settings)) -> Actor:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise ApiError(401, "UNAUTHENTICATED", "Sign in required")
    sess = db.execute(select(AuthSession).where(AuthSession.token_hash == token_hash(token))).scalar_one_or_none()
    now = utcnow()
    if (
        sess is None or sess.revoked_at is not None or sess.expires_at <= now
        or sess.last_seen_at + timedelta(minutes=settings.session_idle_minutes) <= now
        or sess.user.status != "active"
    ):
        raise ApiError(401, "SESSION_EXPIRED", "Your session has expired; sign in again")
    if request.method in UNSAFE_METHODS:
        header = request.headers.get(CSRF_HEADER, "")
        if not header or not constant_time_equal(token_hash(header), sess.csrf_hash):
            raise ApiError(403, "CSRF_FAILED", "Missing or invalid CSRF token")
    if (now - sess.last_seen_at).total_seconds() > 60:
        sess.last_seen_at = now
        db.commit()
    return Actor(sess.user, sess, permissions_for(sess.user.role_keys),
                 getattr(request.state, "request_id", ""), client_ip(request))


def require(permission: str):
    def dep(request: Request, actor: Actor = Depends(current_actor)) -> Actor:
        if not actor.can(permission):
            # Record the denial in its own transaction so it survives the failed request.
            with session_factory()() as db:
                audit.record(db, action="authz.denied", actor=actor.user, outcome="denied",
                             details={"permission": permission, "path": request.url.path,
                                      "method": request.method},
                             request_id=actor.request_id, ip=actor.ip)
                db.commit()
            raise ApiError(403, "FORBIDDEN", f"Missing permission: {permission}")
        return actor

    return dep


def log(db: Session, actor: Actor, action: str, entity_type: str, entity_id, details=None, outcome="success"):
    audit.record(db, action=action, actor=actor.user, entity_type=entity_type, entity_id=str(entity_id),
                 details=details, outcome=outcome, request_id=actor.request_id, ip=actor.ip)
