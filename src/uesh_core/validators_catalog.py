"""Catalog of trusted validators.

The catalog is code, reviewed with the harness itself. Admins may *bind* a catalog entry
to a rule and supply typed parameters validated by the entry's config model. Admins can
never define a command line: argv construction lives only in the local harness runner.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

BUNDLED_SEMGREP_RULESETS = ("uesh-python-security", "uesh-js-security")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GitleaksConfig(_Strict):
    pass


class SemgrepConfig(_Strict):
    ruleset: Literal["uesh-python-security", "uesh-js-security", "uesh-python-engineering", "uesh-python-database"]
    rule_ids: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("rule_ids")
    @classmethod
    def _ids(cls, v: list[str]) -> list[str]:
        for item in v:
            if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,100}", item):
                raise ValueError(f"invalid semgrep rule id {item!r}")
        return v


class BanditConfig(_Strict):
    tests: list[str] = Field(default_factory=list, max_length=50)
    min_severity: Literal["low", "medium", "high"] = "low"

    @field_validator("tests")
    @classmethod
    def _tests(cls, v: list[str]) -> list[str]:
        for item in v:
            if not re.fullmatch(r"B\d{3}", item):
                raise ValueError(f"invalid bandit test id {item!r} (expected e.g. B105)")
        return v


class PipAuditConfig(_Strict):
    """pip-audit has no severity data for most advisories, so every known vulnerability is reported."""


NPM_SEVERITIES = ("low", "moderate", "high", "critical")


class NpmAuditConfig(_Strict):
    min_severity: Literal["low", "moderate", "high", "critical"] = "low"
    omit_dev: bool = False  # audit production dependencies only


class PytestSuiteConfig(_Strict):
    suite_id: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]{0,63}$")


class ManualReviewConfig(_Strict):
    checklist: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("checklist")
    @classmethod
    def _items(cls, v: list[str]) -> list[str]:
        for item in v:
            if not item.strip() or len(item) > 200:
                raise ValueError("checklist items must be 1..200 characters")
        return v


@dataclass(frozen=True)
class ValidatorSpec:
    key: str
    name: str
    implementation_version: str
    tool: str | None
    min_tool_version: str | None
    languages: tuple[str, ...]
    description: str
    limitations: str
    config_model: type[BaseModel]
    executes: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "name": self.name,
            "implementation_version": self.implementation_version,
            "tool": self.tool,
            "min_tool_version": self.min_tool_version,
            "languages": list(self.languages),
            "description": self.description,
            "limitations": self.limitations,
            "executes": self.executes,
            "config_schema": self.config_model.model_json_schema(),
        }


CATALOG: dict[str, ValidatorSpec] = {
    s.key: s
    for s in (
        ValidatorSpec(
            "gitleaks.secrets", "Gitleaks secret scan", "1", "gitleaks", "8.18.0", ("*",),
            "Scans files for hardcoded credentials using Gitleaks' default ruleset (output redacted).",
            "Pattern-based; false positives and negatives occur. A leaked live secret must be rotated.",
            GitleaksConfig,
        ),
        ValidatorSpec(
            "semgrep.local", "Semgrep (bundled UESH rules)", "1", "semgrep", "1.50.0",
            ("python", "javascript", "typescript"),
            "Runs a reviewed ruleset bundled with the harness, offline, with metrics disabled.",
            "Covers only the bundled patterns; not proof of absence of the vulnerability class.",
            SemgrepConfig,
        ),
        ValidatorSpec(
            "bandit.python", "Bandit Python security lint", "1", "bandit", "1.7.0", ("python",),
            "Runs Bandit on Python files and reports issues at or above the configured severity.",
            "Python only; AST pattern checks are not proof of security.",
            BanditConfig,
        ),
        ValidatorSpec(
            "pip-audit.python", "pip-audit (Python dependencies)", "1", "pip-audit", "2.7.0", ("python",),
            "Audits pinned requirements*.txt files against the PyPI advisory database without installing anything "
            "(--disable-pip --no-deps). Needs network access to the advisory service.",
            "Only exactly pinned requirements files are audited; poetry.lock, uv.lock, Pipfile.lock and unpinned "
            "pyproject dependencies are reported as not audited, never as clean. Offline runs are CHECK_ERROR.",
            PipAuditConfig,
        ),
        ValidatorSpec(
            "npm-audit.node", "npm audit (Node dependencies)", "1", "npm", "7.0.0", ("javascript", "typescript"),
            "Audits package-lock.json / npm-shrinkwrap.json with `npm audit --package-lock-only` (no install, no "
            "scripts). Project .npmrc files are not used. Needs network access to the registry.",
            "A package.json without a committed lockfile is a finding; yarn.lock and pnpm-lock.yaml are reported "
            "as not audited. Offline runs are CHECK_ERROR.",
            NpmAuditConfig,
        ),
        ValidatorSpec(
            "pytest.suite", "Project test suite (pytest)", "1", "pytest", None, ("python",),
            "Runs a test suite the project declares in its tracked harness.yaml (reviewed with the code).",
            "Evidence is only as strong as the tests; suite paths come from the project, not the admin panel.",
            PytestSuiteConfig,
        ),
        ValidatorSpec(
            "manual.review", "Human security review", "1", None, None, ("*",),
            "Requires a recorded human attestation for the evaluated diff; nothing is executed.",
            "Stays INCOMPLETE until a reviewer attests locally or in CI.",
            ManualReviewConfig, executes=False,
        ),
    )
}


def validate_binding_config(validator_key: str, config: dict[str, Any] | None) -> tuple[dict[str, Any], list[str]]:
    """Validate a binding config; return (normalised config, error messages)."""
    spec = CATALOG.get(validator_key)
    if spec is None:
        return {}, [f"unknown validator {validator_key!r}"]
    try:
        model = spec.config_model.model_validate(config or {})
    except ValidationError as exc:
        return {}, [f"{'.'.join(str(p) for p in e['loc']) or 'config'}: {e['msg']}" for e in exc.errors()]
    return model.model_dump(), []
