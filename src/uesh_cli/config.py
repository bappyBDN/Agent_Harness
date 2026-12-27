"""harness.yaml (tracked, non-sensitive project config) and harness.lock (pinned release)."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from uesh_core.conditions import RISK_ORDER, normalize_path

CONFIG_FILE = "harness.yaml"
LOCK_FILE = "harness.lock"
STATE_DIR = ".harness"


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProjectFacts(_M):
    key: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]{1,63}$")
    type: str | None = None
    languages: list[str] | None = None
    frameworks: list[str] | None = None
    database: str | None = None
    multi_tenant: bool | None = None
    risk_level: Literal["low", "medium", "high", "critical"] | None = None
    has_auth: bool | None = None
    has_payments: bool | None = None
    handles_pii: bool | None = None
    exposes_api: bool | None = None
    has_ai_tools: bool | None = None

    def context(self) -> dict[str, Any]:
        """Condition context. Unset facts are omitted so conditions see them as UNKNOWN."""
        return {k: v for k, v in self.model_dump(exclude={"key"}).items() if v is not None}


class PolicyConfig(_M):
    source: str
    release: str | None = None
    packs: list[str] = Field(default_factory=list)
    disabled_rules: list[str] = Field(default_factory=list)
    trusted_keys: list[str] = Field(default_factory=list, min_length=1)
    agents: list[str] = Field(default_factory=lambda: ["security-agent"], min_length=1, max_length=10)
    agent: str | None = None  # legacy single-agent field; merged into `agents`

    @model_validator(mode="after")
    def _merge_legacy_agent(self) -> "PolicyConfig":
        if self.agent and self.agent not in self.agents:
            self.agents = [self.agent, *self.agents]
        self.agent = None
        return self


class TestSuite(_M):
    runner: Literal["pytest"] = "pytest"
    paths: list[str] = Field(min_length=1, max_length=50)
    timeout_seconds: int = Field(default=300, ge=10, le=3600)

    @field_validator("paths")
    @classmethod
    def _safe(cls, v: list[str]) -> list[str]:
        out = []
        for p in v:
            n = normalize_path(p)
            if n is None or n.startswith("-"):
                raise ValueError(f"test path must be repository-relative and safe: {p!r}")
            out.append(n)
        return out


class ScanConfig(_M):
    exclude: list[str] = Field(default_factory=lambda: [
        ".harness/**", ".git/**", "node_modules/**", ".venv/**", "venv/**", "dist/**", "build/**", "**/__pycache__/**",
    ])
    max_file_bytes: int = Field(default=1_000_000, ge=1000, le=20_000_000)
    timeout_seconds: int = Field(default=300, ge=10, le=3600)

    @field_validator("exclude")
    @classmethod
    def _safe_globs(cls, v: list[str]) -> list[str]:
        from uesh_core.conditions import glob_problem

        if len(v) > 100:
            raise ValueError("at most 100 exclude patterns")
        for pat in v:
            problem = glob_problem(pat)
            if problem:
                raise ValueError(f"scan.exclude {pat!r}: {problem}")
        return v


class AgentReviewConfig(_M):
    """Defaults for `harness review --run` / `harness check --ai-review`. Command-line flags override them, and
    every value is clamped to the ceilings in uesh_core.agent_review (this file may come from a pull request).
    Network access cannot be enabled here: it needs `--network allow` on the command line as well."""

    runner: Literal["claude", "codex"] | None = None
    max_input_tokens: int = Field(24_000, ge=1)
    max_output_tokens: int = Field(4_000, ge=1)
    max_cost_usd: float = Field(0.50, gt=0)
    timeout_seconds: int = Field(300, ge=1)


class AgentConfig(_M):
    adapters: list[Literal["codex", "claude-code", "cursor", "copilot"]] = Field(default_factory=lambda: ["codex"])
    # May project code be sent to a hosted model? Also required (with --network allow) for an AI review.
    remote_model_allowed: bool = False
    confirm_privileged_actions: bool = True
    review: AgentReviewConfig = Field(default_factory=AgentReviewConfig)


class HarnessConfig(_M):
    schema_version: Literal[1] = 1
    project: ProjectFacts
    policy: PolicyConfig
    test_suites: dict[str, TestSuite] = Field(default_factory=dict)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    tools: dict[Literal["gitleaks", "semgrep", "bandit", "pip-audit", "npm", "python"], str] = \
        Field(default_factory=dict)
    agent: AgentConfig = Field(default_factory=AgentConfig)


class Lock(_M):
    schema_version: Literal[1] = 1
    release_key: str
    manifest_sha256: str
    snapshot_hash: str
    key_fingerprint: str
    git_commit: str | None = None
    synced_at: datetime
    adapters: dict[str, str] = Field(default_factory=dict)  # managed file path -> sha256 of managed content


def find_root(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / CONFIG_FILE).is_file():
            return p
    raise FileNotFoundError(f"no {CONFIG_FILE} found in {start} or its parents; run `harness init`")


TRUSTED_KEYS_ENV = "UESH_TRUSTED_KEYS"


def trusted_keys_override() -> list[str] | None:
    """Release keys from the environment (a CI secret), comma or space separated.

    In CI, harness.yaml comes from the pull request being checked, so its trusted_keys cannot be the trust root:
    a PR could point the harness at its own registry signed with its own key. When this variable is set, only
    these keys are trusted and the keys in harness.yaml are ignored.
    """
    raw = os.environ.get(TRUSTED_KEYS_ENV, "").strip()
    return [k for k in re.split(r"[\s,]+", raw) if k] or None


def load_config(root: Path) -> HarnessConfig:
    with open(root / CONFIG_FILE, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    cfg = HarnessConfig.model_validate(data)
    override = trusted_keys_override()
    if override:
        cfg.policy.trusted_keys = override
    return cfg


def save_config(root: Path, cfg: HarnessConfig) -> None:
    data = cfg.model_dump(mode="json", exclude_none=True)
    atomic_write(root / CONFIG_FILE, yaml.safe_dump(data, sort_keys=False, allow_unicode=True))


def load_lock(root: Path) -> Lock | None:
    p = root / LOCK_FILE
    return Lock.model_validate(json.loads(p.read_text(encoding="utf-8"))) if p.exists() else None


def save_lock(root: Path, lock: Lock) -> None:
    atomic_write(root / LOCK_FILE, json.dumps(lock.model_dump(mode="json"), indent=2, sort_keys=True) + "\n")


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class UnsafeStateError(SystemExit):
    """Raised (and printed, exit code 1) when the project ships its own .harness/ folder."""


_CHECKED_ROOTS: set[Path] = set()


def _refuse_tracked_state(root: Path) -> None:
    """`.harness/` is local-only. If git tracks anything in it, a repository is trying to supply its own registry
    mirror (git config runs commands), review attestations, guide index or reports: refuse to use it."""
    key = root.resolve()
    if key in _CHECKED_ROOTS:
        return
    import subprocess

    try:
        res = subprocess.run(["git", "-c", "core.fsmonitor=false", "ls-files", "-z", "--", STATE_DIR], cwd=root,
                             capture_output=True, text=True, timeout=60, shell=False)
    except (OSError, subprocess.SubprocessError):
        res = None
    tracked = [f for f in (res.stdout.split("\0") if res and res.returncode == 0 else []) if f]
    if tracked:
        raise UnsafeStateError(
            f"refused: this repository commits files inside {STATE_DIR}/ ({', '.join(tracked[:3])}"
            f"{', ...' if len(tracked) > 3 else ''}). That folder must stay local: a committed copy could run "
            f"commands or fake review results. Remove it from git (git rm -r --cached {STATE_DIR}) and try again.")
    _CHECKED_ROOTS.add(key)


def state_dir(root: Path) -> Path:
    _refuse_tracked_state(root)
    d = root / STATE_DIR
    if d.is_symlink():
        raise UnsafeStateError(f"refused: {d} is a symbolic link; it must be a real folder inside the project")
    d.mkdir(exist_ok=True)
    gi = d / ".gitignore"
    if not gi.exists():
        gi.write_text("*\n", encoding="utf-8")  # everything local-only stays out of git
    return d


__all__ = ["HarnessConfig", "Lock", "find_root", "load_config", "save_config", "load_lock", "save_lock",
           "state_dir", "RISK_ORDER", "atomic_write"]
