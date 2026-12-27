"""Advisory AI review: states, budgets and the strict parser for an agent's reply.

An AI review is never part of the gate. Its states are a separate enum from ``CheckStatus`` and ``GateStatus``
so that no code path can mistake an agent's opinion for a deterministic verdict, and every serialised result
carries ``authoritative: false``.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


class AdvisoryStatus(str, Enum):
    ADVISORY_PASS = "ADVISORY_PASS"  # the agent ran within budget, replied in the required format, raised nothing
    ADVISORY_WARN = "ADVISORY_WARN"  # the agent ran within budget and raised concerns (advisory, not findings)
    CHECK_ERROR = "CHECK_ERROR"      # the agent started but failed, timed out, overspent or replied unparsably
    NOT_RUN = "NOT_RUN"              # nothing was sent: not requested, not installed, refused by a pre-flight check


@dataclass(frozen=True)
class Budget:
    """Hard caps for one agent review. Exceeding any of them aborts the run (fail closed)."""

    max_input_tokens: int = 24_000
    max_output_tokens: int = 4_000
    max_cost_usd: float = 0.50
    timeout_seconds: int = 300

    def clamped(self) -> "Budget":
        """Never above the ceilings in code: harness.yaml comes from the repository and may be a pull request's."""
        return Budget(
            max(1, min(int(self.max_input_tokens), CEILING.max_input_tokens)),
            max(1, min(int(self.max_output_tokens), CEILING.max_output_tokens)),
            max(0.01, min(float(self.max_cost_usd), CEILING.max_cost_usd)),
            max(1, min(int(self.timeout_seconds), CEILING.timeout_seconds)),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


CEILING = Budget(max_input_tokens=200_000, max_output_tokens=32_000, max_cost_usd=5.0, timeout_seconds=1800)


def estimate_tokens(text: str) -> int:
    """Rough estimate (characters / 4). Always labelled as an estimate where it is stored or shown."""
    return math.ceil(len(text) / 4)


# --------------------------------------------------------------------------- secret scrubbing

_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"\bsk-(ant-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\bnpg_[A-Za-z0-9]{8,}"),
    re.compile(r"\b[Bb]earer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|secret|client[_-]?secret|"
               r"password|passwd|pwd|credentials?)\b(\s*[:=]\s*)(\"[^\"]+\"|'[^']+'|\S+)"),
    re.compile(r"://[^/\s:@]+:[^/\s@]+@"),  # credentials in URLs
]


def scrub_secrets(text: str) -> str:
    """Redact credential-looking substrings before anything reaches session.db, a report or the terminal."""
    out = text
    for pattern in _SECRET_PATTERNS:
        if pattern.groups >= 3:
            out = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", out)
        else:
            out = pattern.sub("[REDACTED]", out)
    return out


# --------------------------------------------------------------------------- reply format

REPLY_INSTRUCTIONS = """## Reply format (required)

Reply with ONE JSON object and nothing else:
{"verdict": "pass" | "concerns", "findings": [{"rule_id": "SEC-...", "path": "app/x.py", "line": 12,
  "message": "what and why, in one or two sentences", "confidence": "evidence" | "suspicion"}]}
Use "pass" with an empty list only if you found nothing. Never copy secret values into the reply.
Your reply is advisory: it is stored for a human and cannot change the deterministic gate."""

RULE_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}(-[A-Z0-9]{1,15}){1,4}$")


class _ReplyFinding(BaseModel):
    model_config = ConfigDict(extra="ignore")
    rule_id: str = "UNSPECIFIED"
    path: str | None = None
    line: int | None = Field(default=None, ge=0, le=10_000_000)
    message: str = Field(min_length=1)
    confidence: Literal["evidence", "suspicion"] = "suspicion"

    @field_validator("rule_id")
    @classmethod
    def _rule(cls, v: str) -> str:
        return v if RULE_ID_RE.match(v or "") else "UNSPECIFIED"

    @field_validator("path")
    @classmethod
    def _path(cls, v: str | None) -> str | None:
        return None if v is None else v.replace("\n", " ")[:300]

    @field_validator("message")
    @classmethod
    def _message(cls, v: str) -> str:
        return " ".join(v.split())[:500]


class _Reply(BaseModel):
    model_config = ConfigDict(extra="ignore")
    verdict: Literal["pass", "concerns"]
    findings: list[_ReplyFinding] = Field(default_factory=list, max_length=200)


class ReplyError(ValueError):
    """The agent's reply is not the required JSON object."""


@dataclass
class AdvisoryFinding:
    rule_id: str
    message: str
    path: str | None = None
    line: int | None = None
    confidence: str = "suspicion"

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "path": self.path, "line": self.line, "message": self.message,
                "confidence": self.confidence, "advisory": True}


_FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n\s*```\s*$", re.S)


def parse_reply(text: str, max_findings: int = 50) -> tuple[str, list[AdvisoryFinding]]:
    """Parse the agent's reply strictly: one JSON object (optionally in a single ```json fence)."""
    body = text.strip()
    fenced = _FENCE.match(body)
    if fenced:
        body = fenced.group(1).strip()
    if not body.startswith("{") or not body.endswith("}"):
        raise ReplyError("the reply is not a single JSON object")
    try:
        reply = _Reply.model_validate(json.loads(body))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise ReplyError(f"the reply does not match the required format: {str(exc).splitlines()[0][:200]}") from exc
    findings = [AdvisoryFinding(f.rule_id, scrub_secrets(f.message), f.path, f.line, f.confidence)
                for f in reply.findings[:max_findings]]
    return reply.verdict, findings


def advisory_status(verdict: str, findings: list[AdvisoryFinding]) -> AdvisoryStatus:
    return AdvisoryStatus.ADVISORY_PASS if verdict == "pass" and not findings else AdvisoryStatus.ADVISORY_WARN


# --------------------------------------------------------------------------- result

TokenSource = Literal["provider_reported", "estimate_chars_div_4", "unavailable"]
CHAR_ESTIMATE = "estimate_chars_div_4"  # label for token counts estimated as characters / 4


@dataclass
class AgentReview:
    status: AdvisoryStatus
    runner: str | None
    message: str
    diff_hash: str | None = None
    runner_version: str | None = None
    runner_verified: bool = False
    network_isolation: str = "not started"
    findings: list[AdvisoryFinding] = field(default_factory=list)
    input_tokens: int | None = None
    output_tokens: int | None = None
    token_source: TokenSource = "unavailable"
    cost_usd: float | None = None
    cost_source: Literal["provider_reported", "unavailable"] = "unavailable"
    duration_ms: int = 0
    budget: Budget | None = None

    @property
    def authoritative(self) -> bool:
        return False  # by construction: an agent's opinion never decides the gate

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value, "authoritative": False, "runner": self.runner,
            "runner_version": self.runner_version, "runner_verified": self.runner_verified,
            "message": scrub_secrets(self.message), "diff_hash": self.diff_hash,
            "network_isolation": self.network_isolation,
            "findings": [f.to_dict() for f in self.findings],
            "tokens": {"input": self.input_tokens, "output": self.output_tokens, "source": self.token_source},
            "cost_usd": {"value": self.cost_usd, "source": self.cost_source},
            "duration_ms": self.duration_ms, "budget": self.budget.to_dict() if self.budget else None,
            "note": "Advisory only: an AI review cannot change the gate, which comes from deterministic checks.",
        }


def not_run(message: str, runner: str | None = None, **kw: Any) -> AgentReview:
    return AgentReview(AdvisoryStatus.NOT_RUN, runner, message, **kw)
