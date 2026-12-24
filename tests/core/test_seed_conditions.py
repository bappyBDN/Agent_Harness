"""The shipped rule conditions select the right rules for real project profiles, and every rule is well-formed."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from uesh_core.conditions import Truth, evaluate, validate_condition
from uesh_core.schema import CheckBinding

REPO = Path(__file__).resolve().parents[2]
RULES = {r["public_id"]: r for f in ("seed/security/rules.yaml", "seed/engineering/rules.yaml")
         for r in yaml.safe_load((REPO / f).read_text(encoding="utf-8"))}
PACKS = [p for f in ("seed/security/packs.yaml", "seed/engineering/packs.yaml")
         for p in yaml.safe_load((REPO / f).read_text(encoding="utf-8"))]

SHOP = {"project": {"languages": ["python"], "frameworks": ["fastapi"], "database": "postgresql",
                    "exposes_api": True, "has_auth": True, "handles_pii": True, "has_payments": True,
                    "multi_tenant": False, "risk_level": "high", "has_ai_tools": False}}
CLI_TOOL = {"project": {"languages": ["python"], "frameworks": [], "exposes_api": False, "has_auth": False,
                        "handles_pii": False, "has_payments": False, "multi_tenant": False, "risk_level": "low",
                        "has_ai_tools": False}}


def applies(rule_id: str, ctx: dict) -> Truth:
    return evaluate(RULES[rule_id].get("applies_when"), ctx).result


def test_every_rule_is_well_formed_and_in_exactly_one_pack():
    in_packs = [r for p in PACKS for r in p["rules"]]
    assert sorted(in_packs) == sorted(RULES), "each rule belongs to exactly one pack"
    for rid, r in RULES.items():
        assert not validate_condition(r["applies_when"]) if "applies_when" in r else True, rid
        for c in r.get("checks", []):
            CheckBinding(**c)  # validator exists and its config is valid
        assert r["sources"], f"{rid} cites no standard"
        mode = r["enforcement"]["mode"]
        assert mode in ("block", "warn", "review"), rid
        if mode == "block":
            assert r.get("checks"), f"{rid}: block mode needs an automated check"


@pytest.mark.parametrize("rule_id", [
    "SEC-AUTHN-001", "SEC-SESSION-001", "SEC-CORS-001", "SEC-MASS-001", "SEC-RATE-001", "SEC-PROXY-001",
    "SEC-PII-001", "SEC-PAY-001", "ENG-SYS-001", "ENG-SYS-002", "ENG-SYS-004", "ENG-SYS-008", "ENG-SYS-011",
])
def test_shop_api_gets_the_web_payment_and_scaling_rules(rule_id):
    assert applies(rule_id, SHOP) is Truth.TRUE


@pytest.mark.parametrize("rule_id", [
    "SEC-AUTHN-001", "SEC-SESSION-001", "SEC-CORS-001", "SEC-RATE-001", "SEC-PII-001", "SEC-PAY-001",
    "ENG-SYS-001", "ENG-SYS-002", "ENG-SYS-008", "ENG-SYS-011",
])
def test_offline_cli_tool_does_not(rule_id):
    assert applies(rule_id, CLI_TOOL) is Truth.FALSE


def test_unknown_facts_stay_unknown_so_mandatory_rules_apply_conservatively():
    assert applies("SEC-PAY-001", {"project": {"languages": ["python"]}}) is Truth.UNKNOWN
    assert RULES["SEC-PAY-001"]["enforcement"] == {"mode": "block", "mandatory": True, "waivable": False}


def test_redundancy_rule_follows_risk_level():
    for level, expected in (("low", Truth.FALSE), ("medium", Truth.FALSE), ("high", Truth.TRUE),
                            ("critical", Truth.TRUE)):
        assert applies("ENG-SYS-011", {"project": {"risk_level": level}}) is expected
