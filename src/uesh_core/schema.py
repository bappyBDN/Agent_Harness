"""Canonical policy artifact schema shared by the API compiler and the local harness."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .conditions import validate_condition
from .validators_catalog import validate_binding_config

SCHEMA_VERSION = 1
RULE_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}(-[A-Z0-9]{1,15}){0,3}-\d{3,4}$")
KEY_RE = r"^[a-z0-9][a-z0-9\-]{1,63}$"
DOC_ID_RE = re.compile(r"^KB-[A-Z0-9]{2,20}(-[A-Z0-9]{1,20}){0,3}$")

Severity = Literal["critical", "high", "medium", "low"]
EnforcementMode = Literal["block", "warn", "review"]
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
ENFORCEMENT_ORDER = ["warn", "review", "block"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Source(Strict):
    framework: str = Field(min_length=1, max_length=120)
    reference: str = Field(default="", max_length=120)
    url: str = Field(default="", max_length=500)
    license: str = Field(default="", max_length=80)

    @field_validator("url")
    @classmethod
    def _https(cls, v: str) -> str:
        if v and not v.startswith("https://"):
            raise ValueError("source URLs must use https://")
        return v


class CodeExample(Strict):
    kind: Literal["good", "bad"]
    language: str = Field(min_length=1, max_length=40, pattern=r"^[a-z0-9+#\-]+$")
    code: str = Field(min_length=1, max_length=8000)
    note: str = Field(default="", max_length=500)


class CheckBinding(Strict):
    validator: str
    config: dict[str, Any] = Field(default_factory=dict)
    required: bool = True

    @model_validator(mode="after")
    def _valid(self) -> "CheckBinding":
        normalized, errors = validate_binding_config(self.validator, self.config)
        if errors:
            raise ValueError(f"check {self.validator}: {'; '.join(errors)}")
        self.config = normalized
        return self


class Enforcement(Strict):
    mode: EnforcementMode = "warn"
    mandatory: bool = False
    waivable: bool = True
    manual_review_required: bool = False


class GuideRef(Strict):
    document_id: str
    version: int = Field(ge=1)
    link_type: Literal["implementation_guide", "reference", "example", "test_guide"] = "implementation_guide"


class RuleArtifact(Strict):
    schema_version: Literal[1] = 1
    id: str
    version: int = Field(ge=1)
    name: str = Field(min_length=3, max_length=200)
    category: str = Field(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,3}$")
    severity: Severity
    priority: int = Field(default=50, ge=1, le=100)
    short_directive: str = Field(min_length=10, max_length=600)
    rationale: str = Field(default="", max_length=2000)
    guide_markdown: str = Field(default="", max_length=60000)
    applies_when: dict[str, Any] | None = None
    technologies: list[str] = Field(default_factory=list, max_length=30)
    examples: list[CodeExample] = Field(default_factory=list, max_length=20)
    enforcement: Enforcement = Field(default_factory=Enforcement)
    checks: list[CheckBinding] = Field(default_factory=list, max_length=10)
    guides: list[GuideRef] = Field(default_factory=list, max_length=20)
    sources: list[Source] = Field(default_factory=list, max_length=20)
    tags: list[str] = Field(default_factory=list, max_length=30)
    content_hash: str = ""

    @field_validator("id")
    @classmethod
    def _rule_id(cls, v: str) -> str:
        if not RULE_ID_RE.match(v):
            raise ValueError("rule id must look like SEC-AUTHZ-001")
        return v

    @field_validator("applies_when")
    @classmethod
    def _condition(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        errors = validate_condition(v)
        if errors:
            raise ValueError("; ".join(f"{e.path}: {e.message}" for e in errors))
        return v

    @field_validator("technologies", "tags")
    @classmethod
    def _lower(cls, v: list[str]) -> list[str]:
        out = []
        for item in v:
            item = item.strip().lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9.+#\-]{0,39}", item):
                raise ValueError(f"invalid tag/technology {item!r}")
            out.append(item)
        return sorted(set(out))

    @property
    def is_mandatory(self) -> bool:
        return self.enforcement.mandatory or self.enforcement.mode == "block"

    def hashable(self) -> dict[str, Any]:
        """The content an approval binds to (everything except the hash itself)."""
        return self.model_dump(mode="json", exclude={"content_hash"})


class PackRuleRef(Strict):
    id: str
    version: int = Field(ge=1)
    enforcement_override: EnforcementMode | None = None


class PackArtifact(Strict):
    schema_version: Literal[1] = 1
    key: str = Field(pattern=KEY_RE)
    version: int = Field(ge=1)
    name: str = Field(min_length=2, max_length=200)
    layer: Literal["baseline", "risk", "domain", "profile", "stack", "project"] = "domain"
    description: str = Field(default="", max_length=2000)
    rules: list[PackRuleRef] = Field(default_factory=list, max_length=500)


class TokenBudget(Strict):
    max_context_tokens: int = Field(default=6000, ge=500, le=200000)
    max_guide_excerpts: int = Field(default=4, ge=0, le=50)
    excerpt_chars: int = Field(default=1200, ge=200, le=8000)


class ModelPolicy(Strict):
    mode: Literal["native_agent", "deterministic_only", "local_only", "remote_allowed"] = "native_agent"
    allowed_providers: list[str] = Field(default_factory=list, max_length=10)
    max_cost_usd_per_run: float = Field(default=0.0, ge=0, le=100)


ALLOWED_AGENT_TOOLS = (
    "read_files", "read_diff", "run_registered_checks", "propose_edits", "apply_edits_with_approval",
    "search_knowledge", "write_report",
)
# Roles that ship in Phase 1; the others exist in the schema so content can be prepared, but cannot be created yet.
AVAILABLE_AGENT_ROLES = ("security", "backend", "oop", "database", "system_design")
PLANNED_AGENT_ROLES = ("frontend", "ai_rag")

PROHIBITED_AGENT_ACTIONS = (
    "upload_private_source", "arbitrary_shell", "arbitrary_network", "change_tool_permissions",
    "install_unreviewed_code", "edit_protected_policy", "approve_own_exceptions", "push_or_deploy",
    "delete_data", "access_production",
)


class AgentArtifact(Strict):
    schema_version: Literal[1] = 1
    key: str = Field(pattern=KEY_RE)
    version: int = Field(ge=1)
    name: str = Field(min_length=2, max_length=200)
    role: Literal["security", "backend", "oop", "system_design", "database", "frontend", "ai_rag"] = "security"
    instructions: str = Field(min_length=20, max_length=20000)
    packs: list[str] = Field(default_factory=list, max_length=50)  # pack keys
    knowledge_collections: list[str] = Field(default_factory=list, max_length=50)
    allowed_tools: list[str] = Field(default_factory=list, max_length=len(ALLOWED_AGENT_TOOLS))
    review_stages: list[Literal["plan", "implement", "review", "verify"]] = Field(
        default_factory=lambda: ["plan", "review", "verify"]
    )
    token_budget: TokenBudget = Field(default_factory=TokenBudget)
    model_policy: ModelPolicy = Field(default_factory=ModelPolicy)

    @field_validator("allowed_tools")
    @classmethod
    def _tools(cls, v: list[str]) -> list[str]:
        bad = [t for t in v if t not in ALLOWED_AGENT_TOOLS]
        if bad:
            raise ValueError(f"tools not in the allowlist: {', '.join(bad)}")
        return sorted(set(v))


class GuideArtifact(Strict):
    schema_version: Literal[1] = 1
    document_id: str
    version: int = Field(ge=1)
    title: str = Field(min_length=1, max_length=300)
    collection: str
    content: str = Field(max_length=500000)
    source_url: str = ""
    source_path: str = ""
    source_commit: str = ""
    license: str = ""  # SPDX identifier, e.g. CC-BY-SA-4.0; "LicenseRef-Internal" for original content
    attribution: str = ""
    tags: list[str] = Field(default_factory=list)
    content_hash: str


class ExceptionArtifact(Strict):
    schema_version: Literal[1] = 1
    id: str
    rule_id: str
    rule_version: int
    project_key: str = Field(pattern=KEY_RE)
    path_globs: list[str] = Field(default_factory=list, max_length=20)
    reason: str
    expires_at: datetime
    approved_by: str


class ManifestFile(Strict):
    path: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    kind: Literal["rule", "pack", "agent", "guide", "exception", "index", "schema"]


class Manifest(Strict):
    schema_version: Literal[1] = 1
    release_key: str = Field(pattern=r"^[a-z0-9][a-z0-9.\-]{1,63}$")
    parent_release_key: str | None = None
    created_at: datetime
    snapshot_hash: str
    signing_key_fingerprint: str
    files: list[ManifestFile]

    @field_validator("files")
    @classmethod
    def _paths(cls, v: list[ManifestFile]) -> list[ManifestFile]:
        seen: set[str] = set()
        for f in v:
            if f.path.startswith("/") or ".." in f.path.split("/") or "\\" in f.path or ":" in f.path:
                raise ValueError(f"unsafe manifest path {f.path!r}")
            if f.path in seen:
                raise ValueError(f"duplicate manifest path {f.path!r}")
            seen.add(f.path)
        return v
