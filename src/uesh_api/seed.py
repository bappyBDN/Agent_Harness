"""Seed loader: reuses the API handlers so seed content gets identical validation + audit."""

from __future__ import annotations

from pathlib import Path

import yaml
from fastapi import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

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
