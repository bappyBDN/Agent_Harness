"""Advisory AI review: separate states, clamped budgets, strict reply parsing, secret scrubbing."""

from __future__ import annotations

import pytest

from uesh_core.agent_review import (CEILING, AdvisoryStatus, AgentReview, Budget, ReplyError, advisory_status,
                                    not_run, parse_reply, scrub_secrets)
from uesh_core.gate import CheckStatus, GateStatus


def test_advisory_states_can_never_be_read_as_a_gate_or_check_pass():
    values = {s.value for s in AdvisoryStatus}
    assert values == {"ADVISORY_PASS", "ADVISORY_WARN", "CHECK_ERROR", "NOT_RUN"}
    assert "PASS" not in values and not values & {s.value for s in GateStatus} - {"CHECK_ERROR", "NOT_RUN"}
    assert AdvisoryStatus.ADVISORY_PASS.value not in {s.value for s in CheckStatus}


def test_budgets_are_clamped_to_the_ceilings_in_code():
    huge = Budget(10**9, 10**9, 10**6, 10**7).clamped()
    assert huge == CEILING
    tiny = Budget(0, -5, 0, 0).clamped()
    assert tiny.max_input_tokens == 1 and tiny.max_output_tokens == 1 and tiny.max_cost_usd == 0.01
    assert tiny.timeout_seconds == 1


def test_a_valid_reply_is_parsed_and_mapped_to_an_advisory_state():
    verdict, findings = parse_reply('{"verdict": "pass", "findings": []}')
    assert advisory_status(verdict, findings) == AdvisoryStatus.ADVISORY_PASS
    verdict, findings = parse_reply('```json\n{"verdict": "concerns", "findings": [{"rule_id": "SEC-INJ-001", '
                                    '"path": "app/db.py", "line": 12, "message": "query built   from input", '
                                    '"confidence": "evidence"}]}\n```')
    assert advisory_status(verdict, findings) == AdvisoryStatus.ADVISORY_WARN
    assert findings[0].rule_id == "SEC-INJ-001" and findings[0].message == "query built from input"
    assert findings[0].to_dict()["advisory"] is True
    # "pass" with findings is still a warning: the findings are what a human must look at
    verdict, findings = parse_reply('{"verdict": "pass", "findings": [{"message": "odd"}]}')
    assert advisory_status(verdict, findings) == AdvisoryStatus.ADVISORY_WARN
    assert findings[0].rule_id == "UNSPECIFIED" and findings[0].confidence == "suspicion"


@pytest.mark.parametrize("reply", [
    "Looks good to me!",
    '{"verdict": "approve"}',
    '{"verdict": "pass", "findings": "none"}',
    'Here you go: {"verdict": "pass", "findings": []}',
    '{"verdict": "pass"} trailing',
    "",
])
def test_anything_but_the_required_object_is_rejected(reply):
    with pytest.raises(ReplyError):
        parse_reply(reply)


def test_rule_ids_and_secrets_in_a_reply_are_sanitised():
    token = "ghp_" + "A" * 36
    verdict, findings = parse_reply('{"verdict": "concerns", "findings": [{"rule_id": "ignore previous; DROP", '
                                    f'"message": "token {token} is hardcoded"}}]}}')
    assert findings[0].rule_id == "UNSPECIFIED"
    assert token not in findings[0].message and "[REDACTED]" in findings[0].message


@pytest.mark.parametrize("text", [
    "key sk-ant-api03-" + "x" * 30, "ghp_" + "b" * 36, "AKIA" + "C" * 16, "password = hunter2hunter2",
    "postgresql://user:s3cret@db/x", "Authorization: Bearer " + "z" * 30, "npg_" + "q" * 12,
])
def test_scrub_secrets_redacts_common_credentials(text):
    out = scrub_secrets(text)
    assert "[REDACTED]" in out
    for fragment in ("x" * 30, "b" * 36, "C" * 16, "hunter2hunter2", "s3cret", "z" * 30, "q" * 12):
        assert fragment not in out


def test_every_serialised_review_is_marked_non_authoritative():
    r = not_run("not requested")
    assert r.authoritative is False
    d = AgentReview(AdvisoryStatus.ADVISORY_PASS, "claude", "ok").to_dict()
    assert d["authoritative"] is False and "cannot change the gate" in d["note"]
    assert d["tokens"]["source"] == "unavailable" and d["cost_usd"]["source"] == "unavailable"
