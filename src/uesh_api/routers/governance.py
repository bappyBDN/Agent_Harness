"""Releases, publish jobs, exceptions, audit log and dashboard."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Query, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uesh_core.conditions import glob_problem

from .. import audit as audit_mod
from ..config import Settings, get_settings
from ..db import get_db, utcnow
from ..deps import Actor, log, require
from ..errors import ApiError, conflict, invalid, not_found
from ..models import (
    AuditLog,
    ImportBatch,
    KnowledgeDocumentVersion,
    PolicyException,
    PublishJob,
    Release,
    Rule,
    RuleVersion,
    User,
)
from ..services import lifecycle
from ..services import releases as rel
from ..services.artifacts import exception_hash
from .common import In, Page, approval_history, created, parse_uuid, user_label

router = APIRouter()


def _users(db: Session, ids) -> dict:
    ids = {i for i in ids if i}
    return {u.id: u for u in db.execute(select(User).where(User.id.in_(ids))).scalars()} if ids else {}


def job_out(j: PublishJob) -> dict[str, Any]:
    return {"id": str(j.id), "release_id": str(j.release_id), "state": j.state, "attempts": j.attempts,
            "max_attempts": j.max_attempts, "last_error": j.last_error, "log": j.log or [],
            "next_attempt_at": j.next_attempt_at, "created_at": j.created_at, "updated_at": j.updated_at}


def release_out(db: Session, r: Release, full: bool = False) -> dict[str, Any]:
    users = _users(db, [r.created_by, r.reviewed_by])
    snap = r.snapshot or {}
    out = {
        "id": str(r.id), "release_key": r.release_key, "state": r.state, "notes": r.notes,
        "snapshot_hash": r.snapshot_hash, "manifest_sha256": r.manifest_sha256, "git_commit": r.git_commit,
        "git_tag": r.git_tag, "created_at": r.created_at, "published_at": r.published_at,
        "reviewed_at": r.reviewed_at, "review_note": r.review_note, "last_error": r.last_error,
        "created_by": user_label(users.get(r.created_by)), "reviewed_by": user_label(users.get(r.reviewed_by)),
        "approvals": approval_history(r),
        "parent_release_key": snap.get("parent_release_key"),
        "rollback_of": str(r.rollback_of_id) if r.rollback_of_id else None,
        "counts": {k: len(snap.get(k, [])) for k in ("rules", "packs", "agents", "guides", "exceptions")},
        "jobs": [job_out(j) for j in db.execute(select(PublishJob).where(PublishJob.release_id == r.id)
                                                .order_by(PublishJob.created_at)).scalars()],
    }
    if full:
        out["contents"] = {
            "rules": [{"id": x["id"], "version": x["version"], "name": x["name"], "severity": x["severity"],
                       "mode": x["enforcement"]["mode"], "content_hash": x["content_hash"]} for x in snap.get("rules", [])],
            "packs": [{"key": x["key"], "version": x["version"], "layer": x["layer"], "rules": len(x["rules"])}
                      for x in snap.get("packs", [])],
            "agents": [{"key": x["key"], "version": x["version"], "role": x["role"]} for x in snap.get("agents", [])],
            "guides": [{"document_id": x["document_id"], "version": x["version"], "title": x["title"],
                        "license": x["license"]} for x in snap.get("guides", [])],
            "exceptions": snap.get("exceptions", []),
        }
        out["diff"] = _diff_against_parent(db, r)
    return out


def _diff_against_parent(db: Session, r: Release) -> dict[str, list[str]]:
    parent = db.get(Release, r.parent_release_id) if r.parent_release_id else None
    def keys(s):
        return {f"rule:{x['id']}@{x['version']}" for x in s.get("rules", [])} | \
               {f"pack:{x['key']}@{x['version']}" for x in s.get("packs", [])} | \
               {f"agent:{x['key']}@{x['version']}" for x in s.get("agents", [])} | \
               {f"guide:{x['document_id']}@{x['version']}" for x in s.get("guides", [])} | \
               {f"exception:{x['id']}" for x in s.get("exceptions", [])}
    new, old = keys(r.snapshot or {}), keys(parent.snapshot if parent else {})
    return {"added": sorted(new - old), "removed": sorted(old - new), "parent": parent.release_key if parent else None}


class CandidateIn(In):
    notes: str = Field(default="", max_length=2000)


class ReleaseReviewIn(In):
    decision: Literal["approved", "rejected"]
    snapshot_hash: str
    note: str = Field(default="", max_length=2000)


@router.get("/releases")
def list_releases(page: Page = Depends(), _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    rows, total = page.apply(db, select(Release).order_by(Release.created_at.desc()))
    return page.envelope([release_out(db, r) for r in rows], total)


@router.post("/releases", status_code=201)
def create_candidate(response: Response, body: CandidateIn, actor: Actor = Depends(require("releases.create")),
                     db: Session = Depends(get_db)):
    r = rel.build_candidate(db, actor.id, body.notes)
    log(db, actor, "release.candidate_created", "release", r.release_key, {"snapshot_hash": r.snapshot_hash})
    db.commit()
    created(response, f"/releases/{r.id}")
    return release_out(db, r, full=True)


@router.get("/releases/{release_id}")
def get_release(release_id: str, _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    r = db.get(Release, parse_uuid(release_id, "release"))
    if r is None:
        raise not_found("release")
    return release_out(db, r, full=True)


@router.post("/releases/{release_id}/review")
def review_release(release_id: str, body: ReleaseReviewIn, actor: Actor = Depends(require("releases.review")),
                   db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    r = db.get(Release, parse_uuid(release_id, "release"))
    if r is None:
        raise not_found("release")
    if r.state != "candidate":
        raise conflict("INVALID_TRANSITION", f"Release is {r.state}; only candidates can be reviewed")
    if body.snapshot_hash != r.snapshot_hash:
        raise conflict("CONTENT_CHANGED", "Snapshot hash does not match the candidate")
    if r.created_by == actor.id and not (settings.allow_self_approval and settings.environment != "prod"):
        raise ApiError(403, "SELF_APPROVAL_FORBIDDEN", "The candidate creator cannot approve it")
    if body.decision == "rejected" and not body.note.strip():
        raise invalid("A rejection needs a reason")
    r.state = body.decision
    lifecycle.record_decision(db, r, body.decision, actor.id, r.snapshot_hash, body.note)
    log(db, actor, f"release.{body.decision}", "release", r.release_key, {"snapshot_hash": r.snapshot_hash})
    db.commit()
    return release_out(db, r, full=True)


@router.post("/releases/{release_id}/publish", status_code=202)
def publish_release(release_id: str, idempotency_key: str = Header(..., alias="Idempotency-Key", min_length=8,
                                                                    max_length=100),
                    actor: Actor = Depends(require("releases.publish")), db: Session = Depends(get_db)):
    r = db.get(Release, parse_uuid(release_id, "release"))
    if r is None:
        raise not_found("release")
    scoped_key = f"publish:{r.id}:{idempotency_key}"
    existing = db.execute(select(PublishJob).where(PublishJob.idempotency_key == scoped_key)).scalar_one_or_none()
    if existing:
        return JSONResponse(jsonable_encoder(job_out(existing) | {"replayed": True}), status_code=200)
    if r.state == "failed":
        r.state = "approved"  # explicit retry of a failed publish keeps the approved snapshot
    if r.state != "approved":
        raise conflict("INVALID_TRANSITION", f"Release is {r.state}; only approved releases can be published")
    blockers = rel.publish_blockers(db, r)
    if blockers:
        raise conflict("RELEASE_STALE", "; ".join(blockers))
    active = db.execute(select(PublishJob).where(PublishJob.release_id == r.id,
                                                 PublishJob.state.in_(("queued", "running")))).scalar_one_or_none()
    if active:
        return JSONResponse(jsonable_encoder(job_out(active) | {"replayed": True}), status_code=200)
    job = PublishJob(release_id=r.id, idempotency_key=scoped_key, requested_by=actor.id)
    r.state = "publishing"
    db.add(job)
    db.flush()
    log(db, actor, "release.publish_requested", "release", r.release_key, {"job": str(job.id)})
    db.commit()
    rel.wake_worker()
    return job_out(job)


@router.get("/publish-jobs/{job_id}")
def get_job(job_id: str, _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    j = db.get(PublishJob, parse_uuid(job_id, "publish job"))
    if j is None:
        raise not_found("publish job")
    return job_out(j)


@router.post("/releases/{release_id}/rollback-candidates", status_code=201)
def rollback(response: Response, release_id: str, body: CandidateIn, actor: Actor = Depends(require("releases.create")),
             db: Session = Depends(get_db)):
    src = db.get(Release, parse_uuid(release_id, "release"))
    if src is None:
        raise not_found("release")
    r = rel.build_rollback_candidate(db, actor.id, src, body.notes)
    log(db, actor, "release.rollback_candidate_created", "release", r.release_key, {"source": src.release_key})
    db.commit()
    created(response, f"/releases/{r.id}")
    return release_out(db, r, full=True)


@router.get("/integrations/registry/status")
def registry_status(_: Actor = Depends(require("read")), settings: Settings = Depends(get_settings),
                    db: Session = Depends(get_db)):
    from uesh_core.signing import key_fingerprint

    from ..services import signing_keys

    # The public key file (Docker: the private key is not mounted here), or the UESH_SIGNING_KEY secret.
    public_key = signing_keys.public_key(settings)
    key_ok, fingerprint = public_key is not None, key_fingerprint(public_key) if public_key else None
    latest = rel.latest_published(db)
    remote_url = None
    if settings.registry_remote and settings.registry_remote.startswith("https://"):
        from urllib.parse import urlsplit, urlunsplit

        parts = urlsplit(settings.registry_remote)  # never show credentials embedded in the remote
        remote_url = urlunsplit((parts.scheme, parts.hostname + (f":{parts.port}" if parts.port else ""), parts.path,
                                 "", ""))
    return {"registry_path": str(settings.registry_path.resolve()), "registry_remote_url": remote_url,
            "registry_initialised": (settings.registry_path / ".git").exists(),
            "remote_configured": bool(settings.registry_remote), "signing_key_present": key_ok,
            "signing_key_fingerprint": fingerprint, "release_public_key": public_key,
            "latest_published": latest.release_key if latest else None,
            "latest_commit": latest.git_commit if latest else None}


# ----------------------------------------------------------------------------- exceptions


class ExceptionIn(In):
    rule_id: str
    rule_version: int = Field(ge=1)
    project_key: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]{1,63}$")
    path_globs: list[str] = Field(default_factory=list, max_length=20)
    reason: str = Field(min_length=10, max_length=2000)
    expires_in_days: int = Field(ge=1, le=90)

    @field_validator("path_globs")
    @classmethod
    def _globs(cls, v: list[str]) -> list[str]:
        for g in v:
            p = glob_problem(g)
            if p:
                raise ValueError(f"{g}: {p}")
        return v


class ExceptionReviewIn(In):
    decision: Literal["approved", "rejected"]
    note: str = Field(min_length=3, max_length=2000)


def exception_out(db: Session, e: PolicyException) -> dict[str, Any]:
    users = _users(db, [e.requested_by, e.reviewed_by, e.revoked_by])
    now = utcnow()
    effective = e.state == "approved" and e.expires_at > now
    return {"id": str(e.id), "public_id": e.public_id, "rule_id": e.rule_version.rule.public_id,
            "rule_version": e.rule_version.version_no, "severity": e.rule_version.severity,
            "project_key": e.project_key, "path_globs": e.path_globs, "reason": e.reason, "state": e.state,
            "effective": effective, "expired": e.expires_at <= now, "expires_at": e.expires_at,
            "created_at": e.created_at, "reviewed_at": e.reviewed_at, "review_note": e.review_note,
            "revoked_at": e.revoked_at, "requested_by": user_label(users.get(e.requested_by)),
            "reviewed_by": user_label(users.get(e.reviewed_by)), "revoked_by": user_label(users.get(e.revoked_by)),
            "approvals": approval_history(e)}


@router.get("/exceptions")
def list_exceptions(page: Page = Depends(), state: str | None = None, _: Actor = Depends(require("read")),
                    db: Session = Depends(get_db)):
    stmt = select(PolicyException).order_by(PolicyException.created_at.desc())
    if state:
        stmt = stmt.where(PolicyException.state == state)
    rows, total = page.apply(db, stmt)
    return page.envelope([exception_out(db, e) for e in rows], total)


@router.post("/exceptions", status_code=201)
def request_exception(response: Response, body: ExceptionIn, actor: Actor = Depends(require("exceptions.request")),
                      db: Session = Depends(get_db)):
    rule = db.execute(select(Rule).where(Rule.public_id == body.rule_id)).scalar_one_or_none()
    rv = next((v for v in rule.versions if v.version_no == body.rule_version), None) if rule else None
    if rv is None or rv.state != "approved":
        raise invalid("Exceptions can only target an approved rule version")
    enf = rv.enforcement or {}
    if not enf.get("waivable", True):
        raise ApiError(422, "NON_WAIVABLE", f"{body.rule_id} is non-waivable; exceptions are not permitted")
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(727275)"))  # numbering: one request at a time
    count = db.execute(select(func.count()).select_from(PolicyException)).scalar_one()
    e = PolicyException(public_id=f"EXC-{count + 1:04d}", rule_version_id=rv.id, project_key=body.project_key,
                        path_globs=body.path_globs, reason=body.reason, requested_by=actor.id,
                        expires_at=utcnow() + timedelta(days=body.expires_in_days))
    db.add(e)
    db.flush()
    log(db, actor, "exception.requested", "exception", e.public_id, body.model_dump())
    db.commit()
    created(response, f"/exceptions/{e.id}")
    return exception_out(db, e)


@router.get("/exceptions/{exc_id}")
def get_exception(exc_id: str, _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    e = db.get(PolicyException, parse_uuid(exc_id, "exception"))
    if e is None:
        raise not_found("exception")
    return exception_out(db, e)


@router.post("/exceptions/{exc_id}/review")
def review_exception(exc_id: str, body: ExceptionReviewIn, actor: Actor = Depends(require("exceptions.review")),
                     db: Session = Depends(get_db)):
    e = db.get(PolicyException, parse_uuid(exc_id, "exception"))
    if e is None:
        raise not_found("exception")
    if e.state != "requested":
        raise conflict("INVALID_TRANSITION", f"Exception is {e.state}")
    if e.requested_by == actor.id:
        raise ApiError(403, "SELF_APPROVAL_FORBIDDEN", "You cannot review your own exception request")
    if e.expires_at <= utcnow():
        raise conflict("EXPIRED", "This request has already expired")
    e.state = body.decision
    lifecycle.record_decision(db, e, body.decision, actor.id, exception_hash(e), body.note)
    log(db, actor, f"exception.{body.decision}", "exception", e.public_id, {"note": body.note})
    db.commit()
    return exception_out(db, e)


@router.post("/exceptions/{exc_id}/revoke")
def revoke_exception(exc_id: str, actor: Actor = Depends(require("exceptions.review")), db: Session = Depends(get_db)):
    e = db.get(PolicyException, parse_uuid(exc_id, "exception"))
    if e is None:
        raise not_found("exception")
    if e.state != "approved":
        raise conflict("INVALID_TRANSITION", "Only approved exceptions can be revoked")
    e.state, e.revoked_at, e.revoked_by = "revoked", utcnow(), actor.id
    log(db, actor, "exception.revoked", "exception", e.public_id)
    db.commit()
    return exception_out(db, e)


# ----------------------------------------------------------------------------- audit & dashboard


@router.get("/audit-logs")
def audit_logs(page: Page = Depends(), action: str | None = Query(None, max_length=80),
               entity_type: str | None = Query(None, max_length=40), outcome: str | None = None,
               actor_email: str | None = Query(None, max_length=254), _: Actor = Depends(require("audit.read")),
               db: Session = Depends(get_db)):
    stmt = select(AuditLog).order_by(AuditLog.id.desc())
    if action:
        prefix = re.sub(r"([\\%_])", r"\\\1", action)  # match the text literally, then any suffix
        stmt = stmt.where(AuditLog.action.like(f"{prefix}%", escape="\\"))
    if entity_type:
        stmt = stmt.where(AuditLog.entity_type == entity_type)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    if actor_email:
        stmt = stmt.where(AuditLog.actor_email == actor_email.lower())
    rows, total = page.apply(db, stmt)
    return page.envelope([{"id": a.id, "occurred_at": a.occurred_at, "actor_email": a.actor_email,
                           "action": a.action, "entity_type": a.entity_type, "entity_id": a.entity_id,
                           "outcome": a.outcome, "request_id": a.request_id, "details": a.details,
                           "entry_hash": a.entry_hash} for a in rows], total)


@router.get("/audit-logs/verify")
def audit_verify(_: Actor = Depends(require("audit.read")), db: Session = Depends(get_db),
                 settings: Settings = Depends(get_settings)):
    ok, broken = audit_mod.verify_chain(db)
    count = db.execute(select(func.count()).select_from(AuditLog)).scalar_one()
    messages = rel.registry_messages(settings.registry_path)
    problems = audit_mod.verify_anchors(db, messages)
    return {"ok": ok and not problems, "first_broken_id": broken, "entries": count,
            "anchors_checked": len(audit_mod.ANCHOR_RE.findall(messages)), "anchor_problems": problems}


@router.get("/dashboard")
def dashboard(actor: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    def count(stmt):
        return db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()

    latest_versions = select(RuleVersion.rule_id, func.max(RuleVersion.version_no).label("v")) \
        .group_by(RuleVersion.rule_id).subquery()
    latest = db.execute(select(RuleVersion).join(latest_versions, (RuleVersion.rule_id == latest_versions.c.rule_id)
                                                 & (RuleVersion.version_no == latest_versions.c.v))
                        .join(Rule).where(Rule.lifecycle == "active")).scalars().all()
    by_state: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for v in latest:
        by_state[v.state] = by_state.get(v.state, 0) + 1
        by_severity[v.severity] = by_severity.get(v.severity, 0) + 1
    published = rel.latest_published(db)
    in_review = (count(select(RuleVersion.id).where(RuleVersion.state == "in_review"))
                 + count(select(KnowledgeDocumentVersion.id).where(KnowledgeDocumentVersion.state == "in_review")))
    recent = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(8)).scalars().all() \
        if actor.can("audit.read") else []
    return {
        "rules": {"total": len(latest), "by_state": by_state, "by_severity": by_severity,
                  "critical_approved": sum(1 for v in latest if v.severity == "critical" and v.state == "approved"),
                  "archived": count(select(Rule.id).where(Rule.lifecycle == "archived"))},
        "documents": {"total": count(select(KnowledgeDocumentVersion.document_id).distinct()),
                      "approved_versions": count(select(KnowledgeDocumentVersion.id)
                                                 .where(KnowledgeDocumentVersion.state == "approved")),
                      "flagged_drafts": sum(1 for v in db.execute(select(KnowledgeDocumentVersion).where(
                          KnowledgeDocumentVersion.state != "approved")).scalars() if v.import_flags)},
        "reviews_pending": in_review,
        "exceptions": {"pending": count(select(PolicyException.id).where(PolicyException.state == "requested")),
                       "active": count(select(PolicyException.id).where(PolicyException.state == "approved",
                                                                        PolicyException.expires_at > utcnow()))},
        "releases": {"latest_published": published.release_key if published else None,
                     "latest_published_at": published.published_at if published else None,
                     "awaiting_review": count(select(Release.id).where(Release.state == "candidate")),
                     "failed": count(select(Release.id).where(Release.state == "failed"))},
        "jobs_attention": count(select(PublishJob.id).where(PublishJob.state.in_(("failed",))))
                          + count(select(PublishJob.id).where(PublishJob.state == "queued", PublishJob.attempts > 0)),
        "imports_pending": count(select(ImportBatch.id).where(ImportBatch.state == "previewed")),
        "recent_audit": [{"occurred_at": a.occurred_at, "actor_email": a.actor_email, "action": a.action,
                          "entity_id": a.entity_id, "outcome": a.outcome} for a in recent],
        "project_compliance": None,  # only shown when projects opt in to reporting (not implemented in Phase 1)
    }
