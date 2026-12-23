"""Gate semantics. A check that did not execute successfully can never produce PASS."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any

from .resolver import Resolution, exception_covers


class CheckStatus(str, Enum):
    PASS = "PASS"            # tool ran, output parsed, no findings
    FAIL = "FAIL"            # tool ran and reported findings / tests failed
    NOT_RUN = "NOT_RUN"      # tool unavailable or not applicable to any file
    CHECK_ERROR = "CHECK_ERROR"  # crash, timeout, unparsable output
    PENDING_REVIEW = "PENDING_REVIEW"  # human attestation missing
    NO_TARGETS = "NO_TARGETS"  # nothing in scope for this check (e.g. no Python files changed)


class GateStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    INCOMPLETE = "INCOMPLETE"
    BLOCKED = "BLOCKED"


GATE_ORDER = [GateStatus.PASS, GateStatus.WARN, GateStatus.INCOMPLETE, GateStatus.BLOCKED]


@dataclass
class Finding:
    validator: str
    tool_rule_id: str
    message: str
    path: str | None = None
    line: int | None = None
    tool_severity: str = ""
    rule_id: str = ""
    rule_version: int = 0
    severity: str = ""
    status: str = "OPEN"
    confidence: str = "reported_by_tool"
    exception_id: str | None = None

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.rule_version}|{self.validator}|{self.tool_rule_id}|{self.path}|{self.line}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint, "rule_id": self.rule_id, "rule_version": self.rule_version,
            "severity": self.severity, "status": self.status, "validator": self.validator,
            "tool_rule_id": self.tool_rule_id, "tool_severity": self.tool_severity,
            "location": {"path": self.path, "line": self.line}, "message": self.message,
            "confidence": self.confidence, "exception_id": self.exception_id,
        }


@dataclass
class CheckResult:
    validator: str
    status: CheckStatus
    tool_version: str | None = None
    message: str = ""
    duration_ms: int = 0
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "validator": self.validator, "status": self.status.value, "tool_version": self.tool_version,
            "message": self.message, "duration_ms": self.duration_ms, "files_scanned": self.files_scanned,
            "finding_count": len(self.findings),
        }


@dataclass
class RuleOutcome:
    resolution: Resolution
    status: GateStatus
    reasons: list[str]
    findings: list[Finding]
    verified_by: list[str]

    @property
    def verified(self) -> bool:
        """True only if at least one check actually ran on in-scope files (or a human attested)."""
        return bool(self.verified_by)

    @property
    def display_status(self) -> str:
        # A rule that passed without anything verifying it must never be shown as PASS.
        if self.status == GateStatus.PASS and not self.verified:
            return "UNVERIFIED"
        return self.status.value

    def to_dict(self) -> dict[str, Any]:
        r = self.resolution
        return {
            "rule_id": r.rule.id, "version": r.rule.version, "name": r.rule.name, "severity": r.rule.severity,
            "decision": r.decision.value, "effective_mode": r.effective_mode, "status": self.status.value,
            "display_status": self.display_status, "verified": self.verified, "reasons": self.reasons, "verified_by": self.verified_by,
            "findings": [f.fingerprint for f in self.findings],
        }


def _check_key(validator: str, config: dict[str, Any]) -> str:
    """Identify a concrete check execution (same validator + same config = one run)."""
    import json

    return validator + ":" + json.dumps(config, sort_keys=True)


def check_key(validator: str, config: dict[str, Any]) -> str:
    return _check_key(validator, config)


def evaluate_gate(
    applied: list[Resolution],
    results: dict[str, CheckResult],
    attestations: set[str] | None = None,
) -> tuple[GateStatus, list[RuleOutcome]]:
    """Combine check results with applicable rules.

    ``results`` maps check_key(validator, config) -> CheckResult. ``attestations`` holds rule
    IDs a human has attested for the evaluated diff.
    """
    attestations = attestations or set()
    outcomes: list[RuleOutcome] = []
    for res in applied:
        rule = res.rule
        status = GateStatus.PASS
        reasons: list[str] = []
        findings: list[Finding] = []
        verified_by: list[str] = []

        def raise_to(s: GateStatus) -> None:
            nonlocal status
            if GATE_ORDER.index(s) > GATE_ORDER.index(status):
                status = s

        for binding in rule.checks:
            if binding.validator == "manual.review":
                if rule.id in attestations:
                    verified_by.append("manual.review (attested)")
                elif binding.required:
                    raise_to(GateStatus.INCOMPLETE)
                    reasons.append("human review attestation is pending")
                continue
            result = results.get(_check_key(binding.validator, binding.config))
            if result is None or result.status in (CheckStatus.NOT_RUN, CheckStatus.CHECK_ERROR):
                label = "was not run" if result is None or result.status == CheckStatus.NOT_RUN else "errored"
                detail = f" ({result.message})" if result and result.message else ""
                if binding.required:
                    raise_to(GateStatus.INCOMPLETE)
                    reasons.append(f"required check {binding.validator} {label}{detail}")
                else:
                    reasons.append(f"optional check {binding.validator} {label}{detail}")
                continue
            if result.status == CheckStatus.NO_TARGETS:
                reasons.append(f"{binding.validator}: no files in scope (nothing to verify)")
                continue
            verified_by.append(f"{binding.validator} {result.tool_version or ''}".strip())
            if result.status == CheckStatus.FAIL:
                rule_findings = []
                for original in result.findings:
                    # copy: one tool finding may map to several rules; never mutate the input
                    f = replace(original, rule_id=rule.id, rule_version=rule.version, severity=rule.severity)
                    exc = next((x for x in res.exceptions if exception_covers(x, f.path)), None)
                    if exc:
                        f.status, f.exception_id = "ACCEPTED_EXCEPTION", exc.id
                    rule_findings.append(f)
                if not result.findings:  # e.g. failing test suite without parsed locations
                    rule_findings.append(Finding(binding.validator, "check-failed", result.message or "check failed",
                                                 rule_id=rule.id, rule_version=rule.version, severity=rule.severity,
                                                 confidence="confirmed_by_test"))
                findings.extend(rule_findings)
                open_findings = [f for f in rule_findings if f.status == "OPEN"]
                if open_findings:
                    if res.effective_mode == "block" or rule.severity in ("critical", "high"):
                        raise_to(GateStatus.BLOCKED)
                        reasons.append(f"{len(open_findings)} open finding(s) from {binding.validator}")
                    elif res.effective_mode == "review":
                        raise_to(GateStatus.INCOMPLETE)
                        reasons.append(f"{len(open_findings)} finding(s) from {binding.validator} need review")
                    else:
                        raise_to(GateStatus.WARN)
                        reasons.append(f"{len(open_findings)} finding(s) from {binding.validator} (warn)")
                else:
                    reasons.append("findings covered by approved, unexpired exceptions")
        if rule.enforcement.manual_review_required and rule.id not in attestations:
            raise_to(GateStatus.INCOMPLETE)
            reasons.append("rule requires human review; no attestation recorded")
        if not rule.checks and not rule.enforcement.manual_review_required:
            reasons.append("guidance-only rule: no deterministic check bound (not verified)")
        outcomes.append(RuleOutcome(res, status, reasons, findings, verified_by))

    overall = GateStatus.PASS
    for o in outcomes:
        if GATE_ORDER.index(o.status) > GATE_ORDER.index(overall):
            overall = o.status
    return overall, outcomes
