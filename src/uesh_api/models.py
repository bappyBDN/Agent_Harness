"""ORM models. One module keeps migrations simple; sections follow the domain modules."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, declared_attr, mapped_column, relationship

from .db import Base, JSONType, UTCDateTime, new_id, utcnow

VERSION_STATES = ("draft", "in_review", "approved", "rejected")


def _states_check(name: str, column: str = "state", values=VERSION_STATES) -> CheckConstraint:
    return CheckConstraint(f"{column} IN ({', '.join(repr(v) for v in values)})", name=name)


# ----------------------------------------------------------------------------- identity


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(16), default="active")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    roles: Mapped[list["UserRole"]] = relationship(back_populates="user", cascade="all, delete-orphan",
                                                    lazy="selectin")
    __table_args__ = (_states_check("ck_users_status", "status", ("active", "disabled")),)

    @property
    def role_keys(self) -> list[str]:
        return sorted(r.role_key for r in self.roles)


class UserRole(Base):
    __tablename__ = "user_roles"
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role_key: Mapped[str] = mapped_column(String(40), primary_key=True)
    user: Mapped[User] = relationship(back_populates="roles")
    __table_args__ = (_states_check("ck_user_roles_key", "role_key",
                                    ("owner", "rule_author", "security_reviewer", "release_manager", "auditor")),)


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(200), default="")
    user: Mapped[User] = relationship(lazy="joined")


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_hash: Mapped[str] = mapped_column(String(64), index=True)
    success: Mapped[bool] = mapped_column(Boolean)
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)


# ----------------------------------------------------------------------------- versioning mixin


APPROVAL_TARGETS = ("rule_version_id", "document_version_id", "pack_version_id", "agent_version_id", "release_id",
                    "exception_id")


class HasApprovals:
    """Review decisions live only in `approvals` (one row per decision); nothing is copied onto the reviewed row.

    The latest decision supplies `reviewed_by`, `reviewed_at` and `review_note`, so readers keep one vocabulary
    while the data stays normalized. Subclasses name their typed foreign key in `__approval_fk__`.
    """

    __approval_fk__: str

    @declared_attr
    def approvals(cls) -> Mapped[list["Approval"]]:
        return relationship("Approval", primaryjoin=f"{cls.__name__}.id == foreign(Approval.{cls.__approval_fk__})",
                            order_by="Approval.decided_at", lazy="selectin", viewonly=True)

    @property
    def latest_decision(self) -> "Approval | None":
        return self.approvals[-1] if self.approvals else None

    @property
    def reviewed_by(self) -> uuid.UUID | None:
        d = self.latest_decision
        return d.reviewer_id if d else None

    @property
    def reviewed_at(self) -> datetime | None:
        d = self.latest_decision
        return d.decided_at if d else None

    @property
    def review_note(self) -> str:
        d = self.latest_decision
        return d.note if d else ""


class ReviewedVersionMixin(HasApprovals):
    """Shared lifecycle columns for every immutable-once-approved version table."""

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    version_no: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(16), default="draft", index=True)
    revision: Mapped[int] = mapped_column(Integer, default=1)  # optimistic concurrency token
    change_reason: Mapped[str] = mapped_column(Text, default="")
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    submitted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    @declared_attr.directive
    def __mapper_args__(cls) -> dict:
        # The database enforces the optimistic lock: every UPDATE carries `WHERE revision = <value read>`, so a
        # concurrent change makes it match no row and the transaction fails (409) instead of silently
        # overwriting. The application still sets the next revision itself (version_id_generator=False).
        return {"version_id_col": cls.__table__.c.revision, "version_id_generator": False}

    @declared_attr
    def authored_by(cls) -> Mapped[uuid.UUID]:
        return mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))



class Approval(Base):
    """Append-only history of every review decision, bound to the exact content hash that was reviewed.

    One table for all reviewable things. Typed foreign keys (exactly one set) give real referential integrity
    instead of a polymorphic id.
    """

    __tablename__ = "approvals"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    rule_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("rule_versions.id", ondelete="RESTRICT"), nullable=True, index=True)
    document_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("knowledge_document_versions.id", ondelete="RESTRICT"), nullable=True, index=True)
    pack_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("rule_pack_versions.id", ondelete="RESTRICT"), nullable=True, index=True)
    agent_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("agent_versions.id", ondelete="RESTRICT"), nullable=True, index=True)
    release_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("releases.id", ondelete="RESTRICT"), nullable=True, index=True)
    exception_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("policy_exceptions.id", ondelete="RESTRICT"), nullable=True, index=True)
    content_hash: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(16))
    reviewer_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), index=True)
    note: Mapped[str] = mapped_column(Text, default="")
    decided_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    __table_args__ = (
        _states_check("ck_approvals_decision", "decision", ("approved", "rejected")),
        CheckConstraint(" + ".join(f"CASE WHEN {c} IS NULL THEN 0 ELSE 1 END" for c in APPROVAL_TARGETS) + " = 1",
                        name="ck_approvals_one_target"),
    )

    @classmethod
    def for_target(cls, target: HasApprovals, **fields: Any) -> "Approval":
        return cls(**{target.__approval_fk__: target.id}, **fields)


# ----------------------------------------------------------------------------- rules


class RuleCategory(Base):
    __tablename__ = "rule_categories"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    key: Mapped[str] = mapped_column(String(80), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    parent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("rule_categories.id", ondelete="RESTRICT"), nullable=True)


class Rule(Base):
    __tablename__ = "rules"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    public_id: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    category_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("rule_categories.id", ondelete="RESTRICT"), index=True)
    lifecycle: Mapped[str] = mapped_column(String(16), default="active", index=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow, index=True)
    category: Mapped[RuleCategory] = relationship(lazy="joined")
    versions: Mapped[list["RuleVersion"]] = relationship(back_populates="rule", order_by="RuleVersion.version_no",
                                                         lazy="selectin")
    __table_args__ = (_states_check("ck_rules_lifecycle", "lifecycle", ("active", "archived")),)


class RuleVersion(ReviewedVersionMixin, Base):
    __tablename__ = "rule_versions"
    __approval_fk__ = "rule_version_id"
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("rules.id", ondelete="RESTRICT"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    priority: Mapped[int] = mapped_column(Integer, default=50)
    short_directive: Mapped[str] = mapped_column(Text)
    rationale: Mapped[str] = mapped_column(Text, default="")
    guide_markdown: Mapped[str] = mapped_column(Text, default="")
    condition: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    technologies: Mapped[list[str]] = mapped_column(JSONType, default=list)
    examples: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    enforcement: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    checks: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    sources: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    tags: Mapped[list[str]] = mapped_column(JSONType, default=list)
    rule: Mapped[Rule] = relationship(back_populates="versions")
    knowledge_links: Mapped[list["RuleKnowledgeLink"]] = relationship(
        back_populates="rule_version", cascade="all, delete-orphan", lazy="selectin")
    __table_args__ = (
        UniqueConstraint("rule_id", "version_no", name="uq_rule_versions_rule_version"),
        _states_check("ck_rule_versions_state"),
        CheckConstraint("severity IN ('critical','high','medium','low')", name="ck_rule_versions_severity"),
    )


# ----------------------------------------------------------------------------- knowledge


class KnowledgeCollection(Base):
    __tablename__ = "knowledge_collections"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    access_scope: Mapped[str] = mapped_column(String(16), default="internal")


class KnowledgeDocument(Base):
    __tablename__ = "knowledge_documents"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    public_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    collection_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("knowledge_collections.id", ondelete="RESTRICT"), index=True)
    lifecycle: Mapped[str] = mapped_column(String(16), default="active")
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    collection: Mapped[KnowledgeCollection] = relationship(lazy="joined")
    versions: Mapped[list["KnowledgeDocumentVersion"]] = relationship(
        back_populates="document", order_by="KnowledgeDocumentVersion.version_no", lazy="selectin")


class KnowledgeDocumentVersion(ReviewedVersionMixin, Base):
    __tablename__ = "knowledge_document_versions"
    __approval_fk__ = "document_version_id"
    document_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("knowledge_documents.id", ondelete="RESTRICT"),
                                                   index=True)
    title: Mapped[str] = mapped_column(String(300))
    content: Mapped[str] = mapped_column(Text)
    tags: Mapped[list[str]] = mapped_column(JSONType, default=list)
    source_url: Mapped[str] = mapped_column(String(500), default="")
    source_path: Mapped[str] = mapped_column(String(500), default="")
    source_commit: Mapped[str] = mapped_column(String(64), default="")
    license: Mapped[str] = mapped_column(String(80), default="")
    attribution: Mapped[str] = mapped_column(Text, default="")
    confidentiality: Mapped[str] = mapped_column(String(16), default="internal")
    text_hash: Mapped[str] = mapped_column(String(64), default="")
    import_flags: Mapped[list[str]] = mapped_column(JSONType, default=list)
    index_status: Mapped[str] = mapped_column(String(16), default="pending")
    document: Mapped[KnowledgeDocument] = relationship(back_populates="versions")
    chunks: Mapped[list["KnowledgeChunk"]] = relationship(back_populates="document_version",
                                                          cascade="all, delete-orphan")
    __table_args__ = (
        UniqueConstraint("document_id", "version_no", name="uq_kdv_doc_version"),
        _states_check("ck_kdv_state"),
    )


class KnowledgeChunk(Base):
    __tablename__ = "knowledge_chunks"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    document_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("knowledge_document_versions.id", ondelete="CASCADE"), index=True)
    ordinal: Mapped[int] = mapped_column(Integer)
    heading: Mapped[str] = mapped_column(String(300), default="")
    text: Mapped[str] = mapped_column(Text)
    search_text: Mapped[str] = mapped_column(Text)  # lowercase normalised text (portable search)
    source_location: Mapped[str] = mapped_column(String(120), default="")
    document_version: Mapped[KnowledgeDocumentVersion] = relationship(back_populates="chunks")


class RuleKnowledgeLink(Base):
    __tablename__ = "rule_knowledge_links"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    rule_version_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("rule_versions.id", ondelete="CASCADE"))
    document_version_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("knowledge_document_versions.id", ondelete="RESTRICT"))
    link_type: Mapped[str] = mapped_column(String(32), default="implementation_guide")
    rule_version: Mapped[RuleVersion] = relationship(back_populates="knowledge_links")
    document_version: Mapped[KnowledgeDocumentVersion] = relationship(lazy="joined")
    __table_args__ = (UniqueConstraint("rule_version_id", "document_version_id", name="uq_rule_doc_link"),)


class ImportBatch(Base):
    __tablename__ = "import_batches"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(16))  # documents | rules
    filename: Mapped[str] = mapped_column(String(255))
    file_sha256: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(16), default="previewed")
    items: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    result: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    __table_args__ = (_states_check("ck_import_state", "state", ("previewed", "confirmed", "discarded")),)


# ----------------------------------------------------------------------------- packs & agents


class RulePack(Base):
    __tablename__ = "rule_packs"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    layer: Mapped[str] = mapped_column(String(16), default="domain")
    description: Mapped[str] = mapped_column(Text, default="")
    lifecycle: Mapped[str] = mapped_column(String(16), default="active")
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    versions: Mapped[list["RulePackVersion"]] = relationship(back_populates="pack",
                                                             order_by="RulePackVersion.version_no", lazy="selectin")


class RulePackVersion(ReviewedVersionMixin, Base):
    __tablename__ = "rule_pack_versions"
    __approval_fk__ = "pack_version_id"
    pack_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("rule_packs.id", ondelete="RESTRICT"), index=True)
    pack: Mapped[RulePack] = relationship(back_populates="versions")
    items: Mapped[list["RulePackItem"]] = relationship(back_populates="pack_version", cascade="all, delete-orphan",
                                                       lazy="selectin")
    __table_args__ = (UniqueConstraint("pack_id", "version_no", name="uq_pack_version"),
                      _states_check("ck_pack_version_state"))


class RulePackItem(Base):
    __tablename__ = "rule_pack_items"
    pack_version_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("rule_pack_versions.id", ondelete="CASCADE"),
                                                       primary_key=True)
    rule_version_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("rule_versions.id", ondelete="RESTRICT"), primary_key=True)
    enforcement_override: Mapped[str | None] = mapped_column(String(16), nullable=True)
    pack_version: Mapped[RulePackVersion] = relationship(back_populates="items")
    rule_version: Mapped[RuleVersion] = relationship(lazy="joined")


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(32), default="security")
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    versions: Mapped[list["AgentVersion"]] = relationship(back_populates="agent", order_by="AgentVersion.version_no",
                                                          lazy="selectin")


class AgentVersion(ReviewedVersionMixin, Base):
    __tablename__ = "agent_versions"
    __approval_fk__ = "agent_version_id"
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="RESTRICT"), index=True)
    instructions: Mapped[str] = mapped_column(Text)
    pack_keys: Mapped[list[str]] = mapped_column(JSONType, default=list)
    collection_keys: Mapped[list[str]] = mapped_column(JSONType, default=list)
    allowed_tools: Mapped[list[str]] = mapped_column(JSONType, default=list)
    review_stages: Mapped[list[str]] = mapped_column(JSONType, default=list)
    token_budget: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    model_policy: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    agent: Mapped[Agent] = relationship(back_populates="versions")
    __table_args__ = (UniqueConstraint("agent_id", "version_no", name="uq_agent_version"),
                      _states_check("ck_agent_version_state"))


# ----------------------------------------------------------------------------- governance


class PolicyException(HasApprovals, Base):
    __tablename__ = "policy_exceptions"
    __approval_fk__ = "exception_id"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    public_id: Mapped[str] = mapped_column(String(32), unique=True)
    rule_version_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("rule_versions.id", ondelete="RESTRICT"), index=True)
    project_key: Mapped[str] = mapped_column(String(64), index=True)
    path_globs: Mapped[list[str]] = mapped_column(JSONType, default=list)
    reason: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(16), default="requested", index=True)
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    rule_version: Mapped[RuleVersion] = relationship(lazy="joined")
    __table_args__ = (_states_check("ck_exception_state", "state",
                                    ("requested", "approved", "rejected", "revoked")),)


class Release(HasApprovals, Base):
    __tablename__ = "releases"
    __approval_fk__ = "release_id"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    release_key: Mapped[str] = mapped_column(String(64), unique=True)
    state: Mapped[str] = mapped_column(String(16), default="candidate", index=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    parent_release_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("releases.id", ondelete="RESTRICT"), nullable=True)
    rollback_of_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("releases.id", ondelete="RESTRICT"), nullable=True)
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONType)
    snapshot_hash: Mapped[str] = mapped_column(String(64))
    manifest_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    git_commit: Mapped[str | None] = mapped_column(String(64), nullable=True)
    git_tag: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    published_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    items: Mapped[list["ReleaseItem"]] = relationship(cascade="all, delete-orphan", lazy="selectin")
    __table_args__ = (_states_check("ck_release_state", "state",
                                    ("candidate", "approved", "rejected", "publishing", "published", "failed",
                                     "superseded")),)


class ReleaseItem(Base):
    """Typed foreign keys (exactly one set) instead of a polymorphic reference."""

    __tablename__ = "release_items"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id", ondelete="CASCADE"), index=True)
    artifact_kind: Mapped[str] = mapped_column(String(16))
    rule_version_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("rule_versions.id", ondelete="RESTRICT"), nullable=True)
    document_version_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("knowledge_document_versions.id", ondelete="RESTRICT"),
                                                                  nullable=True)
    pack_version_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("rule_pack_versions.id", ondelete="RESTRICT"), nullable=True)
    agent_version_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_versions.id", ondelete="RESTRICT"), nullable=True)
    exception_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("policy_exceptions.id", ondelete="RESTRICT"), nullable=True)
    __table_args__ = (
        CheckConstraint(
            "(CASE WHEN rule_version_id IS NULL THEN 0 ELSE 1 END + CASE WHEN document_version_id IS NULL THEN 0 ELSE 1 END"
            " + CASE WHEN pack_version_id IS NULL THEN 0 ELSE 1 END + CASE WHEN agent_version_id IS NULL THEN 0 ELSE 1 END"
            " + CASE WHEN exception_id IS NULL THEN 0 ELSE 1 END) = 1",
            name="ck_release_item_one_ref",
        ),
    )


class PublishJob(Base):
    __tablename__ = "publish_jobs"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_id)
    release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id", ondelete="RESTRICT"), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(120), unique=True)
    state: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_error: Mapped[str] = mapped_column(Text, default="")
    log: Mapped[list[str]] = mapped_column(JSONType, default=list)
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    __table_args__ = (_states_check("ck_job_state", "state", ("queued", "running", "succeeded", "failed")),)


class AuditLog(Base):
    """Append-only, hash-chained. The API exposes no update/delete path for these rows."""

    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True, index=True)
    actor_email: Mapped[str] = mapped_column(String(254), default="")
    action: Mapped[str] = mapped_column(String(80), index=True)
    entity_type: Mapped[str] = mapped_column(String(40), default="", index=True)
    entity_id: Mapped[str] = mapped_column(String(80), default="")
    outcome: Mapped[str] = mapped_column(String(16), default="success")
    request_id: Mapped[str] = mapped_column(String(40), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), default="")
    entry_hash: Mapped[str] = mapped_column(String(64), default="")


Index("ix_chunks_search", KnowledgeChunk.document_version_id, KnowledgeChunk.ordinal)
