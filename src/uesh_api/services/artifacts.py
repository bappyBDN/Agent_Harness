"""ORM -> canonical artifact conversion (single source for hashing and release compilation)."""

from __future__ import annotations

from uesh_core.canonical import content_hash, sha256_text
from uesh_core.schema import AgentArtifact, GuideArtifact, PackArtifact, RuleArtifact

from ..models import (
    AgentVersion,
    KnowledgeDocumentVersion,
    PolicyException,
    RulePackVersion,
    RuleVersion,
)


def rule_artifact(v: RuleVersion) -> RuleArtifact:
    art = RuleArtifact.model_validate({
        "id": v.rule.public_id,
        "version": v.version_no,
        "name": v.name,
        "category": v.rule.category.key,
        "severity": v.severity,
        "priority": v.priority,
        "short_directive": v.short_directive,
        "rationale": v.rationale,
        "guide_markdown": v.guide_markdown,
        "applies_when": v.condition,
        "technologies": v.technologies or [],
        "examples": v.examples or [],
        "enforcement": v.enforcement or {},
        "checks": v.checks or [],
        "guides": sorted(
            ({"document_id": link.document_version.document.public_id,
              "version": link.document_version.version_no, "link_type": link.link_type}
             for link in v.knowledge_links),
            key=lambda g: (g["document_id"], g["version"]),
        ),
        "sources": v.sources or [],
        "tags": v.tags or [],
    })
    art.content_hash = content_hash(art.hashable())
    return art


def rule_hash(v: RuleVersion) -> str:
    return rule_artifact(v).content_hash


def guide_artifact(v: KnowledgeDocumentVersion) -> GuideArtifact:
    return GuideArtifact(
        document_id=v.document.public_id, version=v.version_no, title=v.title, collection=v.document.collection.key,
        content=v.content, source_url=v.source_url, source_path=v.source_path, source_commit=v.source_commit,
        license=v.license, attribution=v.attribution, tags=sorted(v.tags or []), content_hash=sha256_text(v.content),
    )


def document_hash(v: KnowledgeDocumentVersion) -> str:
    return content_hash(guide_artifact(v).model_dump(mode="json") | {"confidentiality": v.confidentiality})


def pack_artifact(v: RulePackVersion) -> PackArtifact:
    return PackArtifact(
        key=v.pack.key, version=v.version_no, name=v.pack.name, layer=v.pack.layer, description=v.pack.description,
        rules=sorted(
            ({"id": i.rule_version.rule.public_id, "version": i.rule_version.version_no,
              "enforcement_override": i.enforcement_override} for i in v.items),
            key=lambda r: r["id"],
        ),
    )


def pack_hash(v: RulePackVersion) -> str:
    return content_hash(pack_artifact(v).model_dump(mode="json"))


def agent_artifact(v: AgentVersion) -> AgentArtifact:
    return AgentArtifact(
        key=v.agent.key, version=v.version_no, name=v.agent.name, role=v.agent.role, instructions=v.instructions,
        packs=sorted(v.pack_keys or []), knowledge_collections=sorted(v.collection_keys or []),
        allowed_tools=v.allowed_tools or [], review_stages=v.review_stages or ["plan", "review", "verify"],
        token_budget=v.token_budget or {}, model_policy=v.model_policy or {},
    )


def agent_hash(v: AgentVersion) -> str:
    return content_hash(agent_artifact(v).model_dump(mode="json"))


def exception_artifact(e: PolicyException, approver_label: str) -> dict:
    return {
        "id": e.public_id, "rule_id": e.rule_version.rule.public_id, "rule_version": e.rule_version.version_no,
        "project_key": e.project_key, "path_globs": e.path_globs or [], "reason": e.reason,
        "expires_at": e.expires_at.isoformat(), "approved_by": approver_label,
    }


def exception_hash(e: PolicyException) -> str:
    """The hash an exception decision is bound to: exactly what was requested, so a review covers that request."""
    import hashlib
    import json

    body = {"rule_version_id": str(e.rule_version_id), "project_key": e.project_key, "path_globs": e.path_globs or [],
            "reason": e.reason, "expires_at": e.expires_at.isoformat()}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
