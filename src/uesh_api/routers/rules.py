from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import String, cast, or_, select
from sqlalchemy.orm import Session

from uesh_core.conditions import field_catalog, validate_condition, evaluate
from uesh_core.schema import RULE_ID_RE, RuleArtifact

from ..config import Settings, get_settings
from ..db import get_db
from ..deps import Actor, log, require
from ..errors import ApiError, conflict, invalid, not_found
from ..models import KnowledgeDocumentVersion, Rule, RuleCategory, RuleKnowledgeLink, RuleVersion, User
from ..services import lifecycle
from ..services.artifacts import rule_artifact, rule_hash
from .common import (
    In,
    Page,
    approval_history,
    created,
    like_escape,
    parse_uuid,
    pydantic_errors,
    user_label,
    version_or_404,
)

router = APIRouter()

EDITABLE_FIELDS = ("name", "severity", "priority", "short_directive", "rationale", "guide_markdown", "condition",
                   "technologies", "examples", "enforcement", "checks", "sources", "tags")


class LinkIn(In):
    document_version_id: str
    link_type: Literal["implementation_guide", "reference", "example", "test_guide"] = "implementation_guide"


class RuleContentIn(In):
    name: str = Field(min_length=3, max_length=200)
    severity: Literal["critical", "high", "medium", "low"]
    priority: int = Field(default=50, ge=1, le=100)
    short_directive: str = Field(min_length=10, max_length=600)
    rationale: str = Field(default="", max_length=2000)
    guide_markdown: str = Field(default="", max_length=60000)
    condition: dict[str, Any] | None = None
    technologies: list[str] = Field(default_factory=list)
    examples: list[dict[str, Any]] = Field(default_factory=list)
    enforcement: dict[str, Any] = Field(default_factory=lambda: {"mode": "warn"})
    checks: list[dict[str, Any]] = Field(default_factory=list)
    sources: list[dict[str, Any]] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    knowledge_links: list[LinkIn] = Field(default_factory=list, max_length=20)
    change_reason: str = Field(default="", max_length=2000)


class RuleCreateIn(RuleContentIn):
    public_id: str
    category: str


class RulePatchIn(RuleContentIn):
    revision: int


class SubmitIn(In):
    revision: int


class ReviewIn(In):
    decision: Literal["approved", "rejected"]
    content_hash: str
    note: str = Field(default="", max_length=2000)


class NewVersionIn(In):
    from_version: int | None = None
    change_reason: str = Field(min_length=3, max_length=2000)


class CategoryIn(In):
    key: str = Field(max_length=80, pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,3}$")
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)


# ----------------------------------------------------------------------------- helpers


def _validate_content(public_id: str, category: str, body: RuleContentIn) -> dict[str, Any]:
    """Validate through the canonical artifact model so the API can never store what cannot ship."""
    data = {f: getattr(body, f) for f in EDITABLE_FIELDS}
    try:
        art = RuleArtifact.model_validate({
            "id": public_id, "version": 1, "category": category, **{k: v for k, v in data.items() if k != "condition"},
            "applies_when": data["condition"],
        })
    except ValidationError as exc:
        raise invalid("Rule content is invalid", pydantic_errors(exc)) from exc
    normalized = art.model_dump(mode="json")
    data.update({
        "technologies": normalized["technologies"], "tags": normalized["tags"], "checks": normalized["checks"],
        "enforcement": normalized["enforcement"], "examples": normalized["examples"], "sources": normalized["sources"],
    })
    return data


def _apply_links(db: Session, version: RuleVersion, links: list[LinkIn]) -> None:
    # Keep the existing row for a link that stays: replacing it with a new object would make the flush INSERT the
    # new row before DELETEing the old one and trip the (rule_version_id, document_version_id) unique constraint.
    existing = {k.document_version_id: k for k in version.knowledge_links}
    resolved = []
    for link in links:
        dv = db.get(KnowledgeDocumentVersion, parse_uuid(link.document_version_id, "document version"))
        if dv is None:
            raise invalid("Linked document version does not exist", [{"loc": "knowledge_links",
                                                                      "msg": link.document_version_id}])
        kept = existing.get(dv.id)
        if kept is not None:
            kept.link_type = link.link_type
            resolved.append(kept)
        else:
            resolved.append(RuleKnowledgeLink(document_version_id=dv.id, link_type=link.link_type))
    if len({r.document_version_id for r in resolved}) != len(resolved):
        raise invalid("Duplicate knowledge links")
    version.knowledge_links = resolved


def _get_rule(db: Session, public_id: str) -> Rule:
    rule = db.execute(select(Rule).where(Rule.public_id == public_id)).scalar_one_or_none()
    if rule is None:
        raise not_found("rule")
    return rule


def version_summary(v: RuleVersion) -> dict[str, Any]:
    return {"version": v.version_no, "state": v.state, "name": v.name, "severity": v.severity,
            "revision": v.revision, "content_hash": v.content_hash, "updated_at": v.updated_at,
            "reviewed_at": v.reviewed_at}


def version_detail(db: Session, v: RuleVersion) -> dict[str, Any]:
    users = {u.id: u for u in db.execute(select(User).where(User.id.in_(
        {v.authored_by, v.reviewed_by} - {None}))).scalars()}
    try:
        artifact = rule_artifact(v).model_dump(mode="json")
        artifact_errors: list[str] = []
    except ValidationError as exc:  # e.g. link target removed
        artifact, artifact_errors = None, [e["msg"] for e in exc.errors()]
    return {
        **version_summary(v),
        **{f: getattr(v, f) for f in EDITABLE_FIELDS},
        "rule_id": v.rule.public_id, "category": v.rule.category.key, "change_reason": v.change_reason,
        "review_note": v.review_note, "submitted_at": v.submitted_at, "created_at": v.created_at,
        "authored_by": user_label(users.get(v.authored_by)), "reviewed_by": user_label(users.get(v.reviewed_by)),
        "knowledge_links": [{"document_version_id": str(link.document_version_id),
                             "document_id": link.document_version.document.public_id,
                             "version": link.document_version.version_no, "title": link.document_version.title,
                             "state": link.document_version.state, "link_type": link.link_type}
                            for link in v.knowledge_links],
        "approvals": approval_history(v),
        "artifact": artifact, "artifact_errors": artifact_errors,
        "current_hash": rule_hash(v) if artifact else None,
    }


def rule_out(r: Rule) -> dict[str, Any]:
    latest = r.versions[-1] if r.versions else None
    approved = lifecycle.latest_approved(r.versions)
    return {
        "id": str(r.id), "public_id": r.public_id, "category": r.category.key, "lifecycle": r.lifecycle,
        "created_at": r.created_at, "updated_at": r.updated_at,
        "latest": version_summary(latest) if latest else None,
        "approved_version": approved.version_no if approved else None,
        "versions": [version_summary(v) for v in r.versions],
    }


# ----------------------------------------------------------------------------- categories


@router.get("/rule-categories")
def list_categories(_: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    return [{"id": str(c.id), "key": c.key, "name": c.name, "description": c.description}
            for c in db.execute(select(RuleCategory).order_by(RuleCategory.key)).scalars()]


@router.post("/rule-categories", status_code=201)
def create_category(body: CategoryIn, actor: Actor = Depends(require("rules.write")), db: Session = Depends(get_db)):
    if db.execute(select(RuleCategory).where(RuleCategory.key == body.key)).scalar_one_or_none():
        raise conflict("CATEGORY_EXISTS", "Category key already exists")
    parent_key = body.key.rsplit(".", 1)[0] if "." in body.key else None
    parent = db.execute(select(RuleCategory).where(RuleCategory.key == parent_key)).scalar_one_or_none() \
        if parent_key else None
    cat = RuleCategory(key=body.key, name=body.name, description=body.description,
                       parent_id=parent.id if parent else None)
    db.add(cat)
    db.flush()
    log(db, actor, "category.created", "rule_category", body.key)
    db.commit()
    return {"id": str(cat.id), "key": cat.key, "name": cat.name, "description": cat.description}


# ----------------------------------------------------------------------------- rules


@router.get("/rules")
def list_rules(
    page: Page = Depends(), q: str | None = Query(None, max_length=100), category: str | None = None,
    severity: str | None = None, state: str | None = None, lifecycle_: str | None = Query("active", alias="lifecycle"),
    tag: str | None = None, _: Actor = Depends(require("read")), db: Session = Depends(get_db),
):
    stmt = select(Rule).join(RuleCategory).order_by(Rule.public_id)
    if lifecycle_ in ("active", "archived"):
        stmt = stmt.where(Rule.lifecycle == lifecycle_)
    if category:
        stmt = stmt.where(or_(RuleCategory.key == category,
                              RuleCategory.key.like(f"{like_escape(category)}.%", escape="\\")))
    if q or severity or state or tag:
        sub = select(RuleVersion.rule_id)
        if severity:
            sub = sub.where(RuleVersion.severity == severity)
        if state:
            sub = sub.where(RuleVersion.state == state)
        if tag:
            sub = sub.where(cast(RuleVersion.tags, String).contains(f'"{tag.lower()}"'))
        if q:
            like = f"%{like_escape(q)}%"
            sub = sub.where(or_(RuleVersion.name.ilike(like, escape="\\"),
                                RuleVersion.short_directive.ilike(like, escape="\\"),
                                RuleVersion.rule_id.in_(select(Rule.id).where(Rule.public_id.ilike(like, escape="\\")))))
        stmt = stmt.where(Rule.id.in_(sub))
    rows, total = page.apply(db, stmt)
    items = [rule_out(r) for r in rows]
    return page.envelope(items, total)


@router.post("/rules", status_code=201)
def create_rule(response: Response, body: RuleCreateIn, actor: Actor = Depends(require("rules.write")), db: Session = Depends(get_db)):
    if not RULE_ID_RE.match(body.public_id):
        raise invalid("Rule ID must look like SEC-AUTHZ-001", [{"loc": "public_id", "msg": "invalid format"}])
    if db.execute(select(Rule).where(Rule.public_id == body.public_id)).scalar_one_or_none():
        raise conflict("RULE_EXISTS", f"Rule {body.public_id} already exists; IDs are never reused")
    cat = db.execute(select(RuleCategory).where(RuleCategory.key == body.category)).scalar_one_or_none()
    if cat is None:
        raise invalid("Unknown category", [{"loc": "category", "msg": body.category}])
    data = _validate_content(body.public_id, body.category, body)
    rule = Rule(public_id=body.public_id, category_id=cat.id, created_by=actor.id)
    db.add(rule)
    db.flush()
    version = RuleVersion(rule_id=rule.id, version_no=1, authored_by=actor.id, change_reason=body.change_reason
                          or "Initial version", **data)
    db.add(version)
    db.flush()
    _apply_links(db, version, body.knowledge_links)
    log(db, actor, "rule.created", "rule", rule.public_id, {"version": 1})
    db.commit()
    db.refresh(rule)
    created(response, f"/rules/{rule.public_id}")
    return rule_out(rule)


@router.get("/rules/{public_id}")
def get_rule(public_id: str, _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    rule = _get_rule(db, public_id)
    out = rule_out(rule)
    out["latest_detail"] = version_detail(db, rule.versions[-1]) if rule.versions else None
    return out


@router.get("/rules/{public_id}/versions/{version_no}")
def get_version(public_id: str, version_no: int, _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    rule = _get_rule(db, public_id)
    return version_detail(db, version_or_404(rule.versions, version_no, "rule"))


@router.get("/rules/{public_id}/versions/{version_no}/diff")
def diff_version(public_id: str, version_no: int, against: int | None = None, _: Actor = Depends(require("read")),
                 db: Session = Depends(get_db)):
    rule = _get_rule(db, public_id)
    v = version_or_404(rule.versions, version_no, "rule")
    base_no = against if against is not None else version_no - 1
    base = next((x for x in rule.versions if x.version_no == base_no), None)
    def fields(x) -> dict:
        # a draft can be incomplete (not yet a valid artifact): compare the stored fields instead of failing
        try:
            return rule_artifact(x).model_dump(mode="json")
        except ValidationError:
            return {f: getattr(x, f, None) for f in EDITABLE_FIELDS}

    new = fields(v)
    old = fields(base) if base else {}
    changes = [{"field": k, "old": old.get(k), "new": new.get(k)}
               for k in sorted(set(new) | set(old)) if k not in ("version", "content_hash") and old.get(k) != new.get(k)]
    return {"version": version_no, "against": base.version_no if base else None, "changes": changes}


@router.post("/rules/{public_id}/versions", status_code=201)
def new_version(response: Response, public_id: str, body: NewVersionIn, actor: Actor = Depends(require("rules.write")),
                db: Session = Depends(get_db)):
    rule = _get_rule(db, public_id)
    if rule.lifecycle == "archived":
        raise conflict("RULE_ARCHIVED", "Unarchive the rule before creating a new version")
    lifecycle.ensure_no_open_draft(rule.versions)
    src = version_or_404(rule.versions, body.from_version, "rule") if body.from_version else rule.versions[-1]
    v = RuleVersion(rule_id=rule.id, version_no=lifecycle.next_version_no(rule.versions), authored_by=actor.id,
                    change_reason=body.change_reason, **{f: getattr(src, f) for f in EDITABLE_FIELDS})
    v.knowledge_links = [RuleKnowledgeLink(document_version_id=link.document_version_id, link_type=link.link_type)
                         for link in src.knowledge_links]
    db.add(v)
    log(db, actor, "rule.version_created", "rule", public_id, {"version": v.version_no, "from": src.version_no})
    db.commit()
    db.refresh(v)
    created(response, f"/rules/{public_id}/versions/{v.version_no}")
    return version_detail(db, v)


@router.patch("/rules/{public_id}/versions/{version_no}")
def patch_version(public_id: str, version_no: int, body: RulePatchIn, actor: Actor = Depends(require("rules.write")),
                  db: Session = Depends(get_db)):
    rule = _get_rule(db, public_id)
    v = version_or_404(rule.versions, version_no, "rule")
    lifecycle.ensure_editable(v, body.revision)
    data = _validate_content(public_id, rule.category.key, body)
    for k, val in data.items():
        setattr(v, k, val)
    if body.change_reason:
        v.change_reason = body.change_reason
    _apply_links(db, v, body.knowledge_links)
    lifecycle.mark_edited(v)
    log(db, actor, "rule.version_edited", "rule", public_id, {"version": version_no, "revision": v.revision})
    db.commit()
    db.refresh(v)
    return version_detail(db, v)


@router.post("/rules/{public_id}/versions/{version_no}/submit")
def submit_version(public_id: str, version_no: int, body: SubmitIn, actor: Actor = Depends(require("rules.write")),
                   db: Session = Depends(get_db)):
    rule = _get_rule(db, public_id)
    v = version_or_404(rule.versions, version_no, "rule")
    for link in v.knowledge_links:
        if link.document_version.state == "rejected":
            raise invalid(f"Linked document {link.document_version.document.public_id} v"
                          f"{link.document_version.version_no} was rejected; link another version")
    lifecycle.submit(db, actor, v, "rule", public_id, lambda: rule_hash(v), body.revision)
    db.commit()
    return version_detail(db, v)


@router.post("/rules/{public_id}/versions/{version_no}/review")
def review_version(public_id: str, version_no: int, body: ReviewIn, actor: Actor = Depends(require("content.review")),
                   db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    rule = _get_rule(db, public_id)
    v = version_or_404(rule.versions, version_no, "rule")
    lifecycle.review(db, actor, settings, v, "rule", public_id, body.decision, body.content_hash, body.note,
                     lambda: rule_hash(v))
    db.commit()
    return version_detail(db, v)


@router.post("/rules/{public_id}/archive")
def archive_rule(public_id: str, actor: Actor = Depends(require("rules.write")), db: Session = Depends(get_db)):
    rule = _get_rule(db, public_id)
    rule.lifecycle = "archived"
    log(db, actor, "rule.archived", "rule", public_id)
    db.commit()
    return rule_out(rule)


@router.post("/rules/{public_id}/unarchive")
def unarchive_rule(public_id: str, actor: Actor = Depends(require("rules.write")), db: Session = Depends(get_db)):
    rule = _get_rule(db, public_id)
    rule.lifecycle = "active"
    log(db, actor, "rule.unarchived", "rule", public_id)
    db.commit()
    return rule_out(rule)


# ----------------------------------------------------------------------------- conditions

SAMPLE_PROFILES = {
    "multi-tenant-saas": {"project": {"type": "saas", "languages": ["python", "typescript"],
                                      "frameworks": ["fastapi", "react"], "database": "postgresql",
                                      "multi_tenant": True, "risk_level": "high", "has_auth": True,
                                      "has_payments": False, "handles_pii": True, "exposes_api": True,
                                      "has_ai_tools": False},
                          "task": {"stage": "review", "type": "api_change"},
                          "change": {"paths": ["backend/api/orders.py"]}},
    "python-cli": {"project": {"type": "cli", "languages": ["python"], "frameworks": [], "multi_tenant": False,
                               "risk_level": "low", "has_auth": False, "exposes_api": False},
                   "task": {"stage": "implement", "type": "feature"}, "change": {"paths": ["cli/main.py"]}},
    "unknown-stack": {"project": {"type": "other"}, "task": {"stage": "plan"}},
}


class ConditionIn(In):
    condition: dict[str, Any] | None


class EvaluateIn(ConditionIn):
    context: dict[str, Any] | None = None
    sample: str | None = None


@router.get("/conditions/fields")
def condition_fields(_: Actor = Depends(require("read"))):
    return {"fields": field_catalog(), "samples": SAMPLE_PROFILES}


@router.post("/conditions/validate")
def condition_validate(body: ConditionIn, _: Actor = Depends(require("read"))):
    errors = validate_condition(body.condition)
    return {"valid": not errors, "errors": [e.to_dict() for e in errors]}


@router.post("/conditions/evaluate")
def condition_evaluate(body: EvaluateIn, _: Actor = Depends(require("read"))):
    errors = validate_condition(body.condition)
    if errors:
        raise invalid("Condition is invalid", [e.to_dict() for e in errors])
    if body.sample:
        if body.sample not in SAMPLE_PROFILES:
            raise invalid("Unknown sample profile")
        context = SAMPLE_PROFILES[body.sample]
    else:
        context = body.context or {}
    import json

    if len(json.dumps(context)) > 20000:
        raise ApiError(413, "PAYLOAD_TOO_LARGE", "Preview context too large")
    results = {}
    targets = {"custom": context} if not body.sample and body.context is not None else SAMPLE_PROFILES
    for name, ctx in targets.items():
        results[name] = evaluate(body.condition, ctx).to_dict()
    return {"results": results}
