"""Deterministic policy resolution: which rule versions apply to this project and task."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .conditions import Truth, evaluate, glob_match
from .release import Snapshot
from .schema import ENFORCEMENT_ORDER, ExceptionArtifact, RuleArtifact

LAYER_ORDER = ["baseline", "risk", "domain", "profile", "stack", "project"]


class Decision(str, Enum):
    APPLIED = "APPLIED"
    APPLIED_CONSERVATIVELY = "APPLIED_CONSERVATIVELY"  # mandatory rule whose condition is UNKNOWN
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN_NOT_APPLIED = "UNKNOWN_NOT_APPLIED"  # optional rule, missing facts; reported, not silent
    DISABLED_BY_PROJECT = "DISABLED_BY_PROJECT"


@dataclass
class Resolution:
    rule: RuleArtifact
    decision: Decision
    truth: Truth
    effective_mode: str
    packs: list[str]
    reason: str
    trace: list[str] = field(default_factory=list)
    unknown_fields: list[str] = field(default_factory=list)
    exceptions: list[ExceptionArtifact] = field(default_factory=list)

    @property
    def applies(self) -> bool:
        return self.decision in (Decision.APPLIED, Decision.APPLIED_CONSERVATIVELY)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule.id,
            "version": self.rule.version,
            "name": self.rule.name,
            "severity": self.rule.severity,
            "mandatory": self.rule.is_mandatory,
            "decision": self.decision.value,
            "condition_result": self.truth.value,
            "effective_mode": self.effective_mode,
            "packs": self.packs,
            "reason": self.reason,
            "unknown_fields": self.unknown_fields,
            "exceptions": [e.id for e in self.exceptions],
        }


@dataclass
class ResolutionResult:
    resolutions: list[Resolution]
    warnings: list[str]

    @property
    def applied(self) -> list[Resolution]:
        return [r for r in self.resolutions if r.applies]


def _stricter(a: str, b: str | None) -> str:
    if b is None:
        return a
    return a if ENFORCEMENT_ORDER.index(a) >= ENFORCEMENT_ORDER.index(b) else b


def resolve(
    snap: Snapshot,
    context: dict[str, Any],
    selected_packs: list[str],
    *,
    project_key: str,
    disabled_rules: list[str] | None = None,
    now: datetime | None = None,
) -> ResolutionResult:
    now = now or datetime.now(timezone.utc)
    warnings: list[str] = []
    packs = {p.key: p for p in snap.packs}
    rules = {(r.id, r.version): r for r in snap.rules}

    chosen = [p for p in snap.packs if p.layer == "baseline"]
    for key in selected_packs:
        if key not in packs:
            warnings.append(f"pack {key!r} is not in release {snap.release_key}; ignored")
        elif packs[key] not in chosen:
            chosen.append(packs[key])
    chosen.sort(key=lambda p: (LAYER_ORDER.index(p.layer), p.key))

    entries: dict[str, dict[str, Any]] = {}
    for pack in chosen:
        for ref in pack.rules:
            rule = rules[(ref.id, ref.version)]
            e = entries.setdefault(rule.id, {"rule": rule, "mode": rule.enforcement.mode, "packs": []})
            e["mode"] = _stricter(e["mode"], ref.enforcement_override)
            e["packs"].append(pack.key)

    disabled = set(disabled_rules or [])
    out: list[Resolution] = []
    for rule_id in sorted(entries, key=lambda rid: (-entries[rid]["rule"].priority, rid)):
        e = entries[rule_id]
        rule: RuleArtifact = e["rule"]
        ev = evaluate(rule.applies_when, context)
        mandatory = rule.is_mandatory or e["mode"] == "block"
        if ev.result == Truth.TRUE:
            decision, reason = Decision.APPLIED, "condition is TRUE"
        elif ev.result == Truth.FALSE:
            decision, reason = Decision.NOT_APPLICABLE, "condition is FALSE"
        elif mandatory:
            decision = Decision.APPLIED_CONSERVATIVELY
            reason = "condition is UNKNOWN for a mandatory rule; applied conservatively until the profile is confirmed"
        else:
            decision = Decision.UNKNOWN_NOT_APPLIED
            reason = "condition is UNKNOWN; optional rule not applied - confirm the missing profile facts"
        if rule_id in disabled:
            if mandatory:
                warnings.append(f"{rule_id} is mandatory and cannot be disabled by project configuration")
            elif decision in (Decision.APPLIED, Decision.UNKNOWN_NOT_APPLIED):
                decision, reason = Decision.DISABLED_BY_PROJECT, "disabled in harness.yaml (recorded in report)"
        exc = [
            x for x in snap.exceptions
            if x.rule_id == rule.id and x.rule_version == rule.version and x.project_key == project_key
            and x.expires_at > now and rule.enforcement.waivable
        ]
        out.append(Resolution(rule, decision, ev.result, e["mode"], e["packs"], reason, ev.trace,
                              sorted(set(ev.unknown_fields)), exc))
    return ResolutionResult(out, warnings)


def exception_covers(exc: ExceptionArtifact, path: str | None) -> bool:
    if not exc.path_globs:
        return True
    return path is not None and any(glob_match(path, g) for g in exc.path_globs)
