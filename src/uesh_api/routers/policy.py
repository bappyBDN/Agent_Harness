"""Rule packs, Security Agent profiles and the trusted validator catalog."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session, object_session

from uesh_core.schema import (ALLOWED_AGENT_TOOLS, AVAILABLE_AGENT_ROLES, PLANNED_AGENT_ROLES, PROHIBITED_AGENT_ACTIONS,
                              AgentArtifact)
from uesh_core.validators_catalog import CATALOG, validate_binding_config

from ..config import Settings, get_settings
from ..db import get_db
from ..deps import Actor, log, require
from ..errors import conflict, invalid, not_found
from ..models import (Agent, AgentVersion, KnowledgeCollection, Rule, RulePack, RulePackItem, RulePackVersion,
                      RuleVersion, User)
from ..services import lifecycle
from ..services.artifacts import agent_artifact, agent_hash, pack_hash
from .common import In, approval_history, created, pydantic_errors, user_label, version_or_404

router = APIRouter()


class SubmitIn(In):
    revision: int


class ReviewIn(In):
    decision: Literal["approved", "rejected"]
    content_hash: str
    note: str = Field(default="", max_length=2000)


class NewVersionIn(In):
    change_reason: str = Field(min_length=3, max_length=2000)


# ----------------------------------------------------------------------------- packs


class PackItemIn(In):
    rule_id: str
    version: int = Field(ge=1)
    enforcement_override: Literal["warn", "review", "block"] | None = None


class PackCreateIn(In):
    key: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]{1,63}$")
    name: str = Field(min_length=2, max_length=200)
    layer: Literal["baseline", "risk", "domain", "profile", "stack", "project"] = "domain"
    description: str = Field(default="", max_length=2000)
    items: list[PackItemIn] = Field(default_factory=list, max_length=500)


class PackPatchIn(In):
    revision: int
    items: list[PackItemIn] = Field(max_length=500)
    change_reason: str = Field(default="", max_length=2000)


def _pack(db: Session, key: str) -> RulePack:
    p = db.execute(select(RulePack).where(RulePack.key == key)).scalar_one_or_none()
    if p is None:
        raise not_found("pack")
    return p


def _resolve_items(db: Session, items: list[PackItemIn]) -> list[RulePackItem]:
    out, seen, errors = [], set(), []
    for it in items:
        if it.rule_id in seen:
            errors.append({"loc": it.rule_id, "msg": "rule listed twice"})
            continue
        seen.add(it.rule_id)
        rule = db.execute(select(Rule).where(Rule.public_id == it.rule_id)).scalar_one_or_none()
        rv = next((v for v in rule.versions if v.version_no == it.version), None) if rule else None
        if rv is None:
            errors.append({"loc": it.rule_id, "msg": f"version {it.version} not found"})
            continue
        from uesh_core.schema import ENFORCEMENT_ORDER

        mode = (rv.enforcement or {}).get("mode", "warn")
        if it.enforcement_override and ENFORCEMENT_ORDER.index(it.enforcement_override) < ENFORCEMENT_ORDER.index(mode):
            errors.append({"loc": it.rule_id, "msg": f"override {it.enforcement_override} is weaker than the "
                                                     f"rule's {mode}; packs may only make rules stricter"})
        out.append(RulePackItem(rule_version_id=rv.id, enforcement_override=it.enforcement_override))
    if errors:
        raise invalid("Pack items are invalid", errors)
    return out


def _people(v) -> dict[str, Any]:
    """Author and reviewer of a version, in the same {id, display_name} shape every other endpoint uses."""
    s = object_session(v)
    return {"authored_by": user_label(s.get(User, v.authored_by) if s else None),
            "reviewed_by": user_label(s.get(User, v.reviewed_by) if s and v.reviewed_by else None),
            "approvals": approval_history(v)}


def pack_version_out(v: RulePackVersion) -> dict[str, Any]:
    return {"id": str(v.id), "version": v.version_no, "state": v.state, "revision": v.revision, **_people(v),
            "content_hash": v.content_hash, "change_reason": v.change_reason, "review_note": v.review_note,
            "current_hash": pack_hash(v), "updated_at": v.updated_at,
            "items": [{"rule_id": i.rule_version.rule.public_id, "version": i.rule_version.version_no,
                       "name": i.rule_version.name, "severity": i.rule_version.severity,
                       "state": i.rule_version.state, "mode": (i.rule_version.enforcement or {}).get("mode", "warn"),
                       "enforcement_override": i.enforcement_override}
                      for i in sorted(v.items, key=lambda i: i.rule_version.rule.public_id)]}


def pack_out(p: RulePack) -> dict[str, Any]:
    approved = lifecycle.latest_approved(p.versions)
    return {"id": str(p.id), "key": p.key, "name": p.name, "layer": p.layer, "description": p.description,
            "lifecycle": p.lifecycle, "approved_version": approved.version_no if approved else None,
            "versions": [pack_version_out(v) for v in p.versions]}


@router.get("/packs")
def list_packs(_: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    return [pack_out(p) for p in db.execute(select(RulePack).order_by(RulePack.key)).scalars()]


@router.get("/packs/{key}")
def get_pack(key: str, _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    return pack_out(_pack(db, key))


@router.post("/packs", status_code=201)
def create_pack(response: Response, body: PackCreateIn, actor: Actor = Depends(require("packs.write")), db: Session = Depends(get_db)):
    if db.execute(select(RulePack).where(RulePack.key == body.key)).scalar_one_or_none():
        raise conflict("PACK_EXISTS", "Pack key already exists")
    pack = RulePack(key=body.key, name=body.name, layer=body.layer, description=body.description,
                    created_by=actor.id)
    db.add(pack)
    db.flush()
    db.add(RulePackVersion(pack_id=pack.id, version_no=1, authored_by=actor.id, change_reason="Initial version",
                           items=_resolve_items(db, body.items)))
    log(db, actor, "pack.created", "pack", body.key)
    db.commit()
    db.refresh(pack)
    created(response, f"/packs/{pack.key}")
    return pack_out(pack)


@router.post("/packs/{key}/versions", status_code=201)
def new_pack_version(response: Response, key: str, body: NewVersionIn, actor: Actor = Depends(require("packs.write")),
                     db: Session = Depends(get_db)):
    pack = _pack(db, key)
    lifecycle.ensure_no_open_draft(pack.versions)
    src = pack.versions[-1]
    v = RulePackVersion(pack_id=pack.id, version_no=lifecycle.next_version_no(pack.versions), authored_by=actor.id,
                        change_reason=body.change_reason,
                        items=[RulePackItem(rule_version_id=i.rule_version_id,
                                            enforcement_override=i.enforcement_override) for i in src.items])
    db.add(v)
    log(db, actor, "pack.version_created", "pack", key, {"version": v.version_no})
    db.commit()
    db.refresh(pack)
    created(response, f"/packs/{key}")
    return pack_out(pack)


@router.patch("/packs/{key}/versions/{version_no}")
def patch_pack_version(key: str, version_no: int, body: PackPatchIn, actor: Actor = Depends(require("packs.write")),
                       db: Session = Depends(get_db)):
    pack = _pack(db, key)
    v = version_or_404(pack.versions, version_no, "pack")
    lifecycle.ensure_editable(v, body.revision)
    v.items = _resolve_items(db, body.items)
    if body.change_reason:
        v.change_reason = body.change_reason
    lifecycle.mark_edited(v)
    log(db, actor, "pack.version_edited", "pack", key, {"version": version_no, "items": len(body.items)})
    db.commit()
    db.refresh(pack)
    return pack_out(pack)


@router.post("/packs/{key}/versions/{version_no}/submit")
def submit_pack(key: str, version_no: int, body: SubmitIn, actor: Actor = Depends(require("packs.write")),
                db: Session = Depends(get_db)):
    pack = _pack(db, key)
    v = version_or_404(pack.versions, version_no, "pack")
    unapproved = [f"{i.rule_version.rule.public_id}@{i.rule_version.version_no} ({i.rule_version.state})"
                  for i in v.items if i.rule_version.state != "approved"]
    if unapproved:
        raise invalid("Packs may only contain approved rule versions", unapproved)
    lifecycle.submit(db, actor, v, "pack", key, lambda: pack_hash(v), body.revision)
    db.commit()
    return pack_out(pack)


@router.post("/packs/{key}/versions/{version_no}/review")
def review_pack(key: str, version_no: int, body: ReviewIn, actor: Actor = Depends(require("content.review")),
                db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    pack = _pack(db, key)
    v = version_or_404(pack.versions, version_no, "pack")
    lifecycle.review(db, actor, settings, v, "pack", key, body.decision, body.content_hash, body.note,
                     lambda: pack_hash(v))
    db.commit()
    return pack_out(pack)


# ----------------------------------------------------------------------------- agents


class AgentContentIn(In):
    instructions: str = Field(min_length=20, max_length=20000)
    pack_keys: list[str] = Field(default_factory=list, max_length=50)
    collection_keys: list[str] = Field(default_factory=list, max_length=50)
    allowed_tools: list[str] = Field(default_factory=list)
    review_stages: list[Literal["plan", "implement", "review", "verify"]] = Field(
        default_factory=lambda: ["plan", "review", "verify"])
    token_budget: dict[str, Any] = Field(default_factory=dict)
    model_policy: dict[str, Any] = Field(default_factory=dict)
    change_reason: str = Field(default="", max_length=2000)


class AgentCreateIn(AgentContentIn):
    key: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]{1,63}$")
    name: str = Field(min_length=2, max_length=200)
    role: Literal["security", "backend", "oop", "system_design", "database", "frontend", "ai_rag"] = "security"


class AgentPatchIn(AgentContentIn):
    revision: int


AGENT_FIELDS = ("instructions", "pack_keys", "collection_keys", "allowed_tools", "review_stages", "token_budget",
                "model_policy")


def _validate_agent(db: Session, key: str, name: str, role: str, body: AgentContentIn) -> dict[str, Any]:
    if role not in AVAILABLE_AGENT_ROLES:
        raise invalid(f"The {role} agent is planned for a later phase; available roles: "
                      f"{', '.join(AVAILABLE_AGENT_ROLES)}")
    try:
        art = AgentArtifact(key=key, version=1, name=name, role=role, instructions=body.instructions,
                            packs=body.pack_keys, knowledge_collections=body.collection_keys,
                            allowed_tools=body.allowed_tools, review_stages=body.review_stages,
                            token_budget=body.token_budget, model_policy=body.model_policy)
    except ValidationError as exc:
        raise invalid("Agent configuration is invalid", pydantic_errors(exc)) from exc
    errors = []
    for k in body.pack_keys:
        if not db.execute(select(RulePack).where(RulePack.key == k)).scalar_one_or_none():
            errors.append({"loc": "pack_keys", "msg": f"unknown pack {k}"})
    for k in body.collection_keys:
        if not db.execute(select(KnowledgeCollection).where(KnowledgeCollection.key == k)).scalar_one_or_none():
            errors.append({"loc": "collection_keys", "msg": f"unknown collection {k}"})
    if art.model_policy.mode == "remote_allowed" and not art.model_policy.allowed_providers:
        errors.append({"loc": "model_policy.allowed_providers", "msg": "remote mode requires an explicit provider list"})
    if art.model_policy.mode == "remote_allowed" and art.model_policy.max_cost_usd_per_run <= 0:
        errors.append({"loc": "model_policy.max_cost_usd_per_run", "msg": "remote mode requires a cost ceiling"})
    if errors:
        raise invalid("Agent configuration is invalid", errors)
    d = art.model_dump(mode="json")
    return {"instructions": d["instructions"], "pack_keys": d["packs"], "collection_keys": d["knowledge_collections"],
            "allowed_tools": d["allowed_tools"], "review_stages": d["review_stages"],
            "token_budget": d["token_budget"], "model_policy": d["model_policy"]}


def _agent(db: Session, key: str) -> Agent:
    a = db.execute(select(Agent).where(Agent.key == key)).scalar_one_or_none()
    if a is None:
        raise not_found("agent")
    return a


def agent_version_out(v: AgentVersion) -> dict[str, Any]:
    return {"id": str(v.id), "version": v.version_no, "state": v.state, "revision": v.revision, **_people(v),
            "content_hash": v.content_hash, "current_hash": agent_hash(v), "change_reason": v.change_reason,
            "review_note": v.review_note, "updated_at": v.updated_at, **{f: getattr(v, f) for f in AGENT_FIELDS},
            "artifact": agent_artifact(v).model_dump(mode="json")}


def agent_out(a: Agent) -> dict[str, Any]:
    approved = lifecycle.latest_approved(a.versions)
    return {"id": str(a.id), "key": a.key, "name": a.name, "role": a.role,
            "approved_version": approved.version_no if approved else None,
            "versions": [agent_version_out(v) for v in a.versions]}


@router.get("/agents/meta")
def agent_meta(_: Actor = Depends(require("read"))):
    return {"allowed_tools": list(ALLOWED_AGENT_TOOLS), "prohibited_actions": list(PROHIBITED_AGENT_ACTIONS),
            "model_modes": ["native_agent", "deterministic_only", "local_only", "remote_allowed"],
            "roles_available": list(AVAILABLE_AGENT_ROLES), "roles_planned": list(PLANNED_AGENT_ROLES)}


@router.get("/agents")
def list_agents(_: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    return [agent_out(a) for a in db.execute(select(Agent).order_by(Agent.key)).scalars()]


@router.get("/agents/{key}")
def get_agent(key: str, _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    return agent_out(_agent(db, key))


@router.get("/agents/{key}/coverage")
def agent_coverage(key: str, version: int | None = Query(None, ge=1), _: Actor = Depends(require("read")),
                   db: Session = Depends(get_db)):
    """The rules an agent version brings in through its packs.

    Uses each pack's latest approved version (what a release would contain) and reports packs with no approved
    version instead of guessing their contents.
    """
    a = _agent(db, key)
    v = version_or_404(a.versions, version, "agent") if version else a.versions[-1]
    packs, rules, missing = [], {}, []
    for pk in v.pack_keys:
        pack = db.execute(select(RulePack).where(RulePack.key == pk)).scalar_one_or_none()
        approved = lifecycle.latest_approved(pack.versions) if pack else None
        if approved is None:
            missing.append(pk)
            continue
        packs.append({"key": pk, "name": pack.name, "layer": pack.layer, "version": approved.version_no})
        for item in pack_version_out(approved)["items"]:
            entry = rules.setdefault(item["rule_id"], {**item, "packs": []})
            entry["packs"].append(pk)
    return {"agent": a.key, "version": v.version_no, "packs": packs, "packs_without_approved_version": missing,
            "rules": sorted(rules.values(), key=lambda r: r["rule_id"])}


@router.post("/agents", status_code=201)
def create_agent(response: Response, body: AgentCreateIn, actor: Actor = Depends(require("agents.write")), db: Session = Depends(get_db)):
    if db.execute(select(Agent).where(Agent.key == body.key)).scalar_one_or_none():
        raise conflict("AGENT_EXISTS", "Agent key already exists")
    data = _validate_agent(db, body.key, body.name, body.role, body)
    agent = Agent(key=body.key, name=body.name, role=body.role, created_by=actor.id)
    db.add(agent)
    db.flush()
    db.add(AgentVersion(agent_id=agent.id, version_no=1, authored_by=actor.id,
                        change_reason=body.change_reason or "Initial version", **data))
    log(db, actor, "agent.created", "agent", body.key)
    db.commit()
    db.refresh(agent)
    created(response, f"/agents/{agent.key}")
    return agent_out(agent)


@router.post("/agents/{key}/versions", status_code=201)
def new_agent_version(response: Response, key: str, body: NewVersionIn, actor: Actor = Depends(require("agents.write")),
                      db: Session = Depends(get_db)):
    agent = _agent(db, key)
    lifecycle.ensure_no_open_draft(agent.versions)
    src = agent.versions[-1]
    db.add(AgentVersion(agent_id=agent.id, version_no=lifecycle.next_version_no(agent.versions),
                        authored_by=actor.id, change_reason=body.change_reason,
                        **{f: getattr(src, f) for f in AGENT_FIELDS}))
    log(db, actor, "agent.version_created", "agent", key)
    db.commit()
    db.refresh(agent)
    created(response, f"/agents/{key}")
    return agent_out(agent)


@router.patch("/agents/{key}/versions/{version_no}")
def patch_agent_version(key: str, version_no: int, body: AgentPatchIn,
                        actor: Actor = Depends(require("agents.write")), db: Session = Depends(get_db)):
    agent = _agent(db, key)
    v = version_or_404(agent.versions, version_no, "agent")
    lifecycle.ensure_editable(v, body.revision)
    for k, val in _validate_agent(db, agent.key, agent.name, agent.role, body).items():
        setattr(v, k, val)
    if body.change_reason:
        v.change_reason = body.change_reason
    lifecycle.mark_edited(v)
    log(db, actor, "agent.version_edited", "agent", key, {"version": version_no})
    db.commit()
    db.refresh(agent)
    return agent_out(agent)


@router.post("/agents/{key}/versions/{version_no}/submit")
def submit_agent(key: str, version_no: int, body: SubmitIn, actor: Actor = Depends(require("agents.write")),
                 db: Session = Depends(get_db)):
    agent = _agent(db, key)
    v = version_or_404(agent.versions, version_no, "agent")
    lifecycle.submit(db, actor, v, "agent", key, lambda: agent_hash(v), body.revision)
    db.commit()
    return agent_out(agent)


@router.post("/agents/{key}/versions/{version_no}/review")
def review_agent(key: str, version_no: int, body: ReviewIn, actor: Actor = Depends(require("content.review")),
                 db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    agent = _agent(db, key)
    v = version_or_404(agent.versions, version_no, "agent")
    lifecycle.review(db, actor, settings, v, "agent", key, body.decision, body.content_hash, body.note,
                     lambda: agent_hash(v))
    db.commit()
    return agent_out(agent)


# ----------------------------------------------------------------------------- validators


class ValidatorConfigIn(In):
    validator: str
    config: dict[str, Any] = Field(default_factory=dict)


@router.get("/validators")
def list_validators(_: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    usage: dict[str, int] = {}
    for rv in db.execute(select(RuleVersion)).scalars():
        for c in rv.checks or []:
            usage[c.get("validator", "")] = usage.get(c.get("validator", ""), 0) + 1
    return [{**spec.to_dict(), "bound_rule_versions": usage.get(key, 0)} for key, spec in CATALOG.items()]


@router.post("/validators/validate-config")
def validate_validator_config(body: ValidatorConfigIn, _: Actor = Depends(require("read"))):
    normalized, errors = validate_binding_config(body.validator, body.config)
    return {"valid": not errors, "errors": errors, "config": normalized}
