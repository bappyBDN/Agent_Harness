from __future__ import annotations

from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from typing import Annotated

from pydantic import AfterValidator, BaseModel, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .. import audit
from ..config import Settings, get_settings
from ..db import get_db, utcnow
from ..deps import Actor, client_ip, current_actor, log, require
from ..errors import ApiError, invalid, not_found
from ..models import AuthSession, LoginAttempt, User, UserRole
from ..security import (
    CSRF_COOKIE,
    ROLE_DESCRIPTIONS,
    SESSION_COOKIE,
    hash_password,
    needs_rehash,
    new_token,
    password_problems,
    permissions_for,
    password_check_slot,
    rate_limit_keys,
    session_expiry,
    token_hash,
    verify_password,
)
from .common import In, Page, created, parse_uuid

router = APIRouter()

def _email(v: str) -> str:
    import re

    v = v.strip().lower()
    if not re.fullmatch(r"[^@\s]{1,64}@[a-z0-9](?:[a-z0-9\-]{0,62}\.)+[a-z0-9\-]{2,63}", v):
        raise ValueError("invalid email address")
    return v


# Internal admin tool: accept internal domains (e.g. .local), so no public-suffix/deliverability checks.
EmailStr = Annotated[str, Field(min_length=3, max_length=254), AfterValidator(_email)]

RoleKey = Literal["owner", "rule_author", "security_reviewer", "release_manager", "auditor"]


class LoginIn(In):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


def user_out(u: User) -> dict:
    return {"id": str(u.id), "email": u.email, "display_name": u.display_name, "status": u.status,
            "roles": u.role_keys, "created_at": u.created_at, "last_login_at": u.last_login_at}


def _set_cookies(resp: Response, settings: Settings, token: str, csrf: str) -> None:
    max_age = settings.session_ttl_minutes * 60
    resp.set_cookie(SESSION_COOKIE, token, max_age=max_age, httponly=True, secure=settings.cookie_secure,
                    samesite="strict", path="/api")
    # Readable by the SPA (same origin) so it can echo it in X-CSRF-Token; useless to other origins.
    resp.set_cookie(CSRF_COOKIE, csrf, max_age=max_age, httponly=False, secure=settings.cookie_secure,
                    samesite="strict", path="/")


def _new_session(db: Session, user: User, request: Request, settings: Settings) -> tuple[str, str]:
    token, csrf = new_token(), new_token()
    db.add(AuthSession(user_id=user.id, token_hash=token_hash(token), csrf_hash=token_hash(csrf),
                       expires_at=session_expiry(settings.session_ttl_minutes), ip=client_ip(request),
                       user_agent=(request.headers.get("user-agent") or "")[:200]))
    return token, csrf


@router.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db),
          settings: Settings = Depends(get_settings)):
    ip = client_ip(request)
    keys = rate_limit_keys(body.email, ip)
    key = keys["pair"]
    if db.get_bind().dialect.name == "postgresql":
        # count-then-insert must not race: parallel attempts for the same email and address queue here
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": int(key[:15], 16)})
    since = utcnow() - timedelta(minutes=settings.login_window_minutes)
    limits = {"pair": settings.login_max_attempts, "ip": settings.login_max_attempts_per_ip,
              "account": settings.login_max_attempts_per_account}
    def failures(kind: str) -> int:
        return db.execute(select(func.count()).select_from(LoginAttempt).where(
            LoginAttempt.key_hash == keys[kind], LoginAttempt.success.is_(False),
            LoginAttempt.at >= since)).scalar_one()

    exceeded = next((kind for kind, limit in limits.items() if failures(kind) >= limit), None)
    if exceeded:
        audit.record(db, action="auth.login_throttled", outcome="denied",
                     details={"email": body.email, "limit": exceeded}, ip=ip, request_id=request.state.request_id)
        db.commit()
        raise ApiError(429, "TOO_MANY_ATTEMPTS", "Too many failed sign-in attempts. Try again later.")
    user = db.execute(select(User).where(func.lower(User.email) == body.email.lower())).scalar_one_or_none()
    slot = password_check_slot(settings.login_concurrent_hashes)
    if not slot.acquire(timeout=10):
        raise ApiError(503, "BUSY", "The server is busy. Try again in a moment.")
    try:
        ok = verify_password(user.password_hash if user else None, body.password)
    finally:
        slot.release()
    if not ok or user is None or user.status != "active":
        db.add_all([LoginAttempt(key_hash=k, success=False) for k in keys.values()])
        audit.record(db, action="auth.login_failed", outcome="denied", details={"email": body.email}, ip=ip,
                     request_id=request.state.request_id)
        db.commit()
        raise ApiError(401, "INVALID_CREDENTIALS", "Email or password is incorrect")
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    db.add(LoginAttempt(key_hash=key, success=True))
    user.last_login_at = utcnow()
    token, csrf = _new_session(db, user, request, settings)
    audit.record(db, action="auth.login", actor=user, entity_type="user", entity_id=str(user.id), ip=ip,
                 request_id=request.state.request_id)
    db.commit()
    _set_cookies(response, settings, token, csrf)
    return {"user": user_out(user), "permissions": sorted(permissions_for(user.role_keys)), "csrf_token": csrf}


@router.post("/auth/refresh")
def refresh(request: Request, response: Response, actor: Actor = Depends(current_actor),
            db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    sess = db.get(AuthSession, actor.session.id)
    sess.revoked_at = utcnow()
    token, csrf = _new_session(db, actor.user, request, settings)
    log(db, actor, "auth.session_rotated", "user", actor.user.id)
    db.commit()
    _set_cookies(response, settings, token, csrf)
    return {"csrf_token": csrf}


@router.post("/auth/logout", status_code=204)
def logout(response: Response, actor: Actor = Depends(current_actor), db: Session = Depends(get_db)):
    sess = db.get(AuthSession, actor.session.id)
    sess.revoked_at = utcnow()
    log(db, actor, "auth.logout", "user", actor.user.id)
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/api")
    response.delete_cookie(CSRF_COOKIE, path="/")
    response.status_code = 204
    return response


@router.get("/auth/me")
def me(actor: Actor = Depends(current_actor)):
    return {"user": user_out(actor.user), "permissions": sorted(actor.permissions)}


class PasswordChangeIn(In):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


@router.post("/auth/change-password", status_code=204)
def change_password(body: PasswordChangeIn, actor: Actor = Depends(current_actor), db: Session = Depends(get_db)):
    user = db.get(User, actor.user.id)
    if not verify_password(user.password_hash, body.current_password):
        raise ApiError(401, "INVALID_CREDENTIALS", "Current password is incorrect")
    problems = password_problems(body.new_password, user.email)
    if problems:
        raise invalid("Password does not meet the policy", problems)
    user.password_hash = hash_password(body.new_password)
    for s in db.execute(select(AuthSession).where(AuthSession.user_id == user.id,
                                                  AuthSession.id != actor.session.id,
                                                  AuthSession.revoked_at.is_(None))).scalars():
        s.revoked_at = utcnow()
    log(db, actor, "auth.password_changed", "user", user.id)
    db.commit()
    return Response(status_code=204)


# ----------------------------------------------------------------------------- users


class UserCreateIn(In):
    email: EmailStr
    display_name: str = Field(min_length=1, max_length=120)
    password: str = Field(max_length=256)
    roles: list[RoleKey] = Field(min_length=1)


class UserPatchIn(In):
    display_name: str | None = Field(default=None, min_length=1, max_length=120)
    roles: list[RoleKey] | None = None
    status: Literal["active", "disabled"] | None = None


@router.get("/roles")
def roles(_: Actor = Depends(require("read"))):
    from ..security import ROLE_PERMISSIONS

    return [{"key": k, "description": ROLE_DESCRIPTIONS[k], "permissions": sorted(v)}
            for k, v in ROLE_PERMISSIONS.items()]


@router.get("/users")
def list_users(page: Page = Depends(), _: Actor = Depends(require("users.manage")), db: Session = Depends(get_db)):
    rows, total = page.apply(db, select(User).order_by(User.email))
    return page.envelope([user_out(u) for u in rows], total)


@router.post("/users", status_code=201)
def create_user(response: Response, body: UserCreateIn, actor: Actor = Depends(require("users.manage")), db: Session = Depends(get_db)):
    if db.execute(select(User).where(func.lower(User.email) == body.email.lower())).scalar_one_or_none():
        raise ApiError(409, "EMAIL_EXISTS", "A user with this email already exists")
    problems = password_problems(body.password, body.email)
    if problems:
        raise invalid("Password does not meet the policy", problems)
    user = User(email=body.email.lower(), display_name=body.display_name, password_hash=hash_password(body.password),
                roles=[UserRole(role_key=r) for r in sorted(set(body.roles))])
    db.add(user)
    db.flush()
    log(db, actor, "user.created", "user", user.id, {"email": user.email, "roles": user.role_keys})
    db.commit()
    created(response, f"/users/{user.id}")
    return user_out(user)


@router.get("/users/{user_id}")
def get_user(user_id: str, _: Actor = Depends(require("users.manage")), db: Session = Depends(get_db)):
    user = db.get(User, parse_uuid(user_id, "user"))
    if user is None:
        raise not_found("user")
    return user_out(user)


@router.patch("/users/{user_id}")
def patch_user(user_id: str, body: UserPatchIn, actor: Actor = Depends(require("users.manage")),
               db: Session = Depends(get_db)):
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(727276)"))  # owner changes one at a time (see below)
    user = db.get(User, parse_uuid(user_id, "user"))
    if user is None:
        raise not_found("user")
    changes = {}
    if body.roles is not None:
        if user.id == actor.user.id and "owner" in user.role_keys and "owner" not in body.roles:
            raise ApiError(409, "LAST_OWNER", "You cannot remove your own owner role")
        user.roles = [UserRole(role_key=r) for r in sorted(set(body.roles))]
        changes["roles"] = sorted(set(body.roles))
    if body.display_name is not None:
        user.display_name = changes["display_name"] = body.display_name
    if body.status is not None:
        if user.id == actor.user.id and body.status == "disabled":
            raise ApiError(409, "SELF_DISABLE", "You cannot disable your own account")
        user.status = changes["status"] = body.status
    db.flush()
    # Two owners demoting each other at the same moment must not leave nobody able to manage users.
    owners = db.execute(select(func.count()).select_from(User).join(UserRole).where(
        User.status == "active", UserRole.role_key == "owner")).scalar_one()
    if owners == 0:
        db.rollback()
        raise ApiError(409, "LAST_OWNER", "At least one active owner must remain")
    if body.status == "disabled" or body.roles is not None:
        for s in db.execute(select(AuthSession).where(AuthSession.user_id == user.id,
                                                      AuthSession.revoked_at.is_(None))).scalars():
            if s.id != actor.session.id:
                s.revoked_at = utcnow()
    log(db, actor, "user.updated", "user", user.id, changes)
    db.commit()
    db.refresh(user)
    return user_out(user)
