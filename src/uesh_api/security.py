"""Authentication primitives: password hashing, opaque session tokens, CSRF and RBAC."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from datetime import timedelta
from functools import lru_cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from .db import utcnow

# Argon2id with argon2-cffi's RFC 9106 "low memory" profile defaults (64 MiB, t=3, p=4).
_hasher = PasswordHasher()
# Pre-computed hash so unknown-user logins cost the same as wrong-password logins.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

SESSION_COOKIE = "uesh_session"
CSRF_COOKIE = "uesh_csrf"
CSRF_HEADER = "X-CSRF-Token"

PERMISSIONS = (
    "read", "audit.read", "users.manage", "rules.write", "knowledge.write", "imports.write", "packs.write",
    "agents.write", "content.review", "exceptions.request", "exceptions.review", "releases.create",
    "releases.review", "releases.publish", "settings.manage",
)

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": frozenset(PERMISSIONS),
    "rule_author": frozenset({"read", "rules.write", "knowledge.write", "imports.write", "packs.write",
                              "agents.write", "exceptions.request"}),
    "security_reviewer": frozenset({"read", "content.review", "exceptions.review", "releases.review",
                                    "audit.read"}),
    "release_manager": frozenset({"read", "releases.create", "releases.publish"}),
    "auditor": frozenset({"read", "audit.read"}),
}

ROLE_DESCRIPTIONS = {
    "owner": "Manage users, roles, integrations and governance; all permissions",
    "rule_author": "Draft rules, conditions, knowledge, packs and agent profiles; submit for review",
    "security_reviewer": "Approve or reject content, exceptions and release candidates",
    "release_manager": "Create release candidates and publish approved releases; rollback",
    "auditor": "Read policy, history, releases and audit logs",
}


def permissions_for(roles: list[str]) -> set[str]:
    out: set[str] = set()
    for role in roles:
        out |= ROLE_PERMISSIONS.get(role, frozenset())
    return out


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def password_problems(password: str, email: str = "") -> list[str]:
    problems = []
    if len(password) < 12:
        problems.append("password must be at least 12 characters")
    if len(password) > 256:
        problems.append("password must be at most 256 characters")
    if email and email.split("@")[0].lower() in password.lower():
        problems.append("password must not contain the account name")
    return problems


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def rate_limit_key(email: str, ip: str) -> str:
    return hashlib.sha256(f"{email.lower()}|{ip}".encode()).hexdigest()


def rate_limit_keys(email: str, ip: str) -> dict[str, str]:
    """One counter per email+address, per address and per email (all stored as hashes, never in clear)."""
    return {"pair": rate_limit_key(email, ip),
            "ip": hashlib.sha256(f"ip|{ip}".encode()).hexdigest(),
            "account": hashlib.sha256(f"account|{email.lower()}".encode()).hexdigest()}


@lru_cache(maxsize=4)
def password_check_slot(limit: int) -> threading.BoundedSemaphore:
    """Bound how many Argon2 checks run at once, so a burst of logins cannot exhaust memory (one per limit)."""
    return threading.BoundedSemaphore(limit)


def session_expiry(minutes: int):
    return utcnow() + timedelta(minutes=minutes)
