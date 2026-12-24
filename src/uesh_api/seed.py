"""Seed loader: reuses the API handlers so seed content gets identical validation + audit."""

from __future__ import annotations

from pathlib import Path

import yaml
from fastapi import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import utcnow
from .deps import Actor
from .errors import ApiError
from .models import KnowledgeCollection, KnowledgeDocument, Rule, RuleCategory, RulePack, Agent, User
from .security import permissions_for


def _load(path: Path):
    if not path.exists():  # a seed folder may provide only some of the files
        return []
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or []


def load_seed(db: Session, root: Path, author_email: str) -> dict[str, int]:
    from .routers import knowledge, policy, rules

    user = db.execute(select(User).where(User.email == author_email.lower())).scalar_one_or_none()
    if user is None:
        raise SystemExit(f"user {author_email} not found")
    actor = Actor(user=user, session=None, permissions=permissions_for(user.role_keys), request_id="seed", ip="local")
    summary = {"categories": 0, "collections": 0, "documents": 0, "rules": 0, "packs": 0, "agents": 0, "skipped": 0}

    for c in _load(root / "categories.yaml"):
        if not db.execute(select(RuleCategory).where(RuleCategory.key == c["key"])).scalar_one_or_none():
            rules.create_category(rules.CategoryIn(**c), actor, db)
            summary["categories"] += 1
    for c in _load(root / "collections.yaml"):
        if not db.execute(select(KnowledgeCollection).where(KnowledgeCollection.key == c["key"])).scalar_one_or_none():
            knowledge.create_collection(knowledge.CollectionIn(**c), actor, db)
            summary["collections"] += 1
    for d in _load(root / "guides.yaml"):
        if db.execute(select(KnowledgeDocument).where(KnowledgeDocument.public_id == d["public_id"])).scalar_one_or_none():
            summary["skipped"] += 1
            continue
        content = (root / "guides" / d.pop("file")).read_text(encoding="utf-8")
        knowledge.create_document(Response(), knowledge.DocCreateIn(**d, content=content), actor, db)
        summary["documents"] += 1
    for r in _load(root / "rules.yaml"):
        if db.execute(select(Rule).where(Rule.public_id == r["public_id"])).scalar_one_or_none():
            summary["skipped"] += 1
            continue
        links = []
        for doc_id in r.pop("guides", []):
            doc = db.execute(select(KnowledgeDocument).where(KnowledgeDocument.public_id == doc_id)).scalar_one()
            links.append({"document_version_id": str(doc.versions[-1].id)})
        if "applies_when" in r:  # artifact vocabulary -> API field name
            r["condition"] = r.pop("applies_when")
        rules.create_rule(Response(), rules.RuleCreateIn(**r, knowledge_links=links), actor, db)
        summary["rules"] += 1
    for p in _load(root / "packs.yaml"):
        if db.execute(select(RulePack).where(RulePack.key == p["key"])).scalar_one_or_none():
            summary["skipped"] += 1
            continue
        items = [{"rule_id": rid, "version": 1} for rid in p.pop("rules")]
        policy.create_pack(Response(), policy.PackCreateIn(**p, items=items), actor, db)
        summary["packs"] += 1
    for a in _load(root / "agents.yaml"):
        if db.execute(select(Agent).where(Agent.key == a["key"])).scalar_one_or_none():
            summary["skipped"] += 1
            continue
        try:
            policy.create_agent(Response(), policy.AgentCreateIn(**a), actor, db)
            summary["agents"] += 1
        except ApiError as exc:
            raise SystemExit(f"agent {a['key']}: {exc.message} {exc.details}") from exc
    return summary


DEFAULT_SEED_ROOTS = ("seed/security", "seed/engineering")


def load_seeds(db: Session, roots: list[Path], author_email: str) -> dict[str, int]:
    """Load several seed folders in order (later folders may reference earlier categories and packs)."""
    total: dict[str, int] = {}
    for root in roots:
        for k, v in load_seed(db, root, author_email).items():
            total[k] = total.get(k, 0) + v
    return total


SEED_AUTHOR_EMAIL = "curated-content@uesh.system"


def ensure_seed_author(db: Session) -> str:
    """The account that authors curated seed drafts, so any real reviewer (including the owner) can approve them.

    It is created disabled with a random, never-stored password, so nobody can sign in as it. Its only role is
    rule_author; it can never review or publish. Returns its email.
    """
    import secrets

    from . import audit
    from .models import UserRole
    from .security import hash_password

    user = db.execute(select(User).where(User.email == SEED_AUTHOR_EMAIL)).scalar_one_or_none()
    if user is None:
        user = User(email=SEED_AUTHOR_EMAIL, display_name="UESH curated content (system)", status="disabled",
                    password_hash=hash_password(secrets.token_urlsafe(32)), roles=[UserRole(role_key="rule_author")])
        db.add(user)
        db.flush()
        audit.record(db, action="user.seed_author_created", entity_type="user", entity_id=str(user.id),
                     details={"email": user.email, "status": "disabled"})
    return user.email


def reassign_seed_drafts(db: Session) -> dict[str, int]:
    """Hand seed drafts that a person never touched to the system account, so a real reviewer can approve them.

    For instances bootstrapped before seed content had its own author. A version moves only when all hold:
    the seed loader created it (audit request id "seed"), nobody has edited it since, it has no review decision,
    and it is still a draft or in review. Anything a person wrote or changed keeps its author. Audited.
    """
    from . import audit
    from .models import AgentVersion, AuditLog, KnowledgeDocumentVersion, RulePackVersion, RuleVersion

    author_email = ensure_seed_author(db)
    system = db.execute(select(User).where(User.email == author_email)).scalar_one()
    kinds = (("rule", RuleVersion, lambda v: v.rule.public_id), ("document", KnowledgeDocumentVersion,
             lambda v: v.document.public_id), ("pack", RulePackVersion, lambda v: v.pack.key),
             ("agent", AgentVersion, lambda v: v.agent.key))
    moved: dict[str, int] = {}
    for entity_type, model, label in kinds:
        seeded = set(db.execute(select(AuditLog.entity_id).where(
            AuditLog.request_id == "seed", AuditLog.action == f"{entity_type}.created")).scalars())
        edited = set(db.execute(select(AuditLog.entity_id).where(
            AuditLog.entity_type == entity_type, AuditLog.action.in_(
                (f"{entity_type}.updated", f"{entity_type}.version_created", f"{entity_type}.version_edited",
                 f"{entity_type}.draft_saved")))).scalars())
        count = 0
        for v in db.execute(select(model).where(model.state.in_(("draft", "in_review")),
                                                model.authored_by != system.id)).scalars():
            if v.version_no == 1 and label(v) in seeded - edited and not v.approvals:
                v.authored_by = system.id
                count += 1
        moved[entity_type] = count
    db.flush()
    audit.record(db, action="seed.drafts_reassigned", entity_type="user", entity_id=str(system.id), details=moved)
    return moved


def approve_curated(db: Session, reviewer_email: str, *, release: bool = True) -> dict[str, object]:
    """Approve the curated UESH content shipped in seed/, as the named reviewer, and queue a signed release.

    This is an explicit operator decision (run by `uesh-admin approve-curated` or by `bootstrap` when
    UESH_APPROVE_CURATED is true), recorded per version in `approvals` and in the audit log under the reviewer's
    name. It only touches versions that the system account authored and nobody has edited; anything a person
    wrote or changed still needs a normal review. The release candidate is created by the system account and
    approved by the reviewer, so creator and approver stay different people.
    """
    from . import audit
    from .models import (
        AgentVersion,
        AuditLog,
        KnowledgeDocumentVersion,
        PublishJob,
        RulePackVersion,
        RuleVersion,
    )
    from .services import releases as rel
    from .services.artifacts import agent_hash, document_hash, pack_hash, rule_hash
    from .services.lifecycle import latest_approved, record_decision

    reviewer = db.execute(select(User).where(User.email == reviewer_email.strip().lower())).scalar_one_or_none()
    if reviewer is None or reviewer.status != "active":
        raise ValueError(f"reviewer {reviewer_email} does not exist or is disabled")
    if not {"owner", "security_reviewer"} & set(reviewer.role_keys):
        raise ValueError(f"{reviewer_email} needs the owner or security_reviewer role to approve content")
    system = db.execute(select(User).where(User.email == ensure_seed_author(db))).scalar_one()
    if reviewer.id == system.id:
        raise ValueError("the system account cannot approve its own content")
    note = "Curated UESH content approved at install by the operator (approve-curated)"
    now = utcnow()
    kinds = (("document", KnowledgeDocumentVersion, lambda v: v.document.public_id, document_hash),
             ("rule", RuleVersion, lambda v: v.rule.public_id, rule_hash),
             ("pack", RulePackVersion, lambda v: v.pack.key, pack_hash),
             ("agent", AgentVersion, lambda v: v.agent.key, agent_hash))
    approved: dict[str, int] = {}
    skipped: list[str] = []
    for entity_type, model, label, compute in kinds:
        edited = set(db.execute(select(AuditLog.entity_id).where(
            AuditLog.entity_type == entity_type, AuditLog.action.in_(
                (f"{entity_type}.updated", f"{entity_type}.version_edited", f"{entity_type}.draft_saved")))).scalars())
        count = 0
        for v in db.execute(select(model).where(model.state.in_(("draft", "in_review")),
                                                model.authored_by == system.id)).scalars().all():
            name = label(v)
            if name in edited:
                skipped.append(f"{entity_type} {name} (edited by a person; review it in the panel)")
                continue
            if entity_type == "pack" and any(i.rule_version.state != "approved" for i in v.items):
                skipped.append(f"pack {name} (contains rules that are not approved)")
                continue
            if entity_type == "agent":
                pending = [k for k in v.pack_keys if not latest_approved(
                    db.execute(select(RulePack).where(RulePack.key == k)).scalar_one().versions)]
                if pending:
                    skipped.append(f"agent {name} (uses packs that are not approved: {', '.join(pending)})")
                    continue
            h = compute(v)
            if v.state == "in_review" and v.content_hash and v.content_hash != h:
                skipped.append(f"{entity_type} {name} (content changed after submission)")
                continue
            v.content_hash, v.state, v.submitted_at = h, "approved", v.submitted_at or now
            v.revision += 1
            record_decision(db, v, "approved", reviewer.id, h, note)
            audit.record(db, action=f"{entity_type}.approved", actor=reviewer, entity_type=entity_type,
                         entity_id=name, request_id="approve-curated",
                         details={"version": v.version_no, "content_hash": h, "note": note})
            count += 1
        approved[entity_type] = count
        db.flush()
    result: dict[str, object] = {"approved": approved, "skipped": skipped, "release": None}
    if release and (sum(approved.values()) or rel.latest_published(db) is None):
        has_pack = any(latest_approved(p.versions) for p in db.execute(select(RulePack)).scalars())
        if has_pack:
            try:
                r = rel.build_candidate(db, system.id, "Curated UESH content (approve-curated)")
            except ApiError as exc:
                raise ValueError(f"{exc.message}: {exc.details}") from None
            r.state = "approved"
            record_decision(db, r, "approved", reviewer.id, r.snapshot_hash, note)
            job = PublishJob(release_id=r.id, idempotency_key=f"publish:{r.id}:approve-curated",
                             requested_by=reviewer.id)
            r.state = "publishing"
            db.add(job)
            audit.record(db, action="release.approved", actor=reviewer, entity_type="release",
                         entity_id=r.release_key, request_id="approve-curated",
                         details={"snapshot_hash": r.snapshot_hash, "created_by": "system"})
            result["release"] = r.release_key
    db.flush()
    return result
