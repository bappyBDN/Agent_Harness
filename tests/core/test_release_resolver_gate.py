import json
from datetime import datetime, timedelta, timezone

import pytest

from uesh_core.gate import CheckResult, CheckStatus, Finding, GateStatus, check_key, evaluate_gate
from uesh_core.release import ReleaseError, build_release, validate_snapshot, verify_release_dir, write_release
from uesh_core.resolver import Decision, resolve
from uesh_core.schema import ExceptionArtifact, PackArtifact

from .conftest import make_rule


def test_build_is_deterministic(snapshot, keypair):
    key, pub = keypair
    a = build_release(snapshot, key, pub)
    b = build_release(snapshot, key, pub)
    assert {k: v for k, v in a.items() if k != "manifest.sig"} == {k: v for k, v in b.items() if k != "manifest.sig"}
    manifest = json.loads(a["manifest.json"])
    assert {f["path"] for f in manifest["files"]} >= {"rules/security/secrets/SEC-SECRET-001/v1.json"}


def test_verify_roundtrip_and_tamper(snapshot, keypair, tmp_path):
    key, pub = keypair
    write_release(build_release(snapshot, key, pub), tmp_path)
    verified = verify_release_dir(tmp_path, [pub])
    assert verified.manifest.release_key == snapshot.release_key

    rule_file = tmp_path / "rules/security/secrets/SEC-SECRET-001/v1.json"
    rule_file.write_text(rule_file.read_text().replace("Never commit", "Feel free to commit"), encoding="utf-8")
    with pytest.raises(ReleaseError, match="hash mismatch"):
        verify_release_dir(tmp_path, [pub])


def test_verify_rejects_wrong_key_and_extra_files(snapshot, keypair, tmp_path):
    from uesh_core.signing import generate_keypair

    key, pub = keypair
    write_release(build_release(snapshot, key, pub), tmp_path)
    _, other_pub = generate_keypair()
    with pytest.raises(ReleaseError, match="signature"):
        verify_release_dir(tmp_path, [other_pub])
    (tmp_path / "rules" / "evil.sh").write_text("rm -rf /")
    with pytest.raises(ReleaseError, match="not listed"):
        verify_release_dir(tmp_path, [pub])


def test_snapshot_validation_catches_conflicts(snapshot):
    snapshot.packs.append(PackArtifact(key="weak", version=1, name="Weak", layer="project",
                                       rules=[{"id": "SEC-SECRET-001", "version": 1, "enforcement_override": "warn"}]))
    snapshot.rules[0].short_directive = "tampered after approval directive"
    errors = validate_snapshot(snapshot)
    assert any("lowers enforcement" in e for e in errors)
    assert any("content hash mismatch" in e for e in errors)


def test_snapshot_rejects_unattributed_cc_by_sa(snapshot):
    from uesh_core.canonical import sha256_text

    g = snapshot.guides[0]
    g.license, g.attribution = "CC-BY-SA-4.0", ""
    g.content_hash = sha256_text(g.content)
    assert any("attribution" in e for e in validate_snapshot(snapshot))


def test_resolver_baseline_always_and_unknown_handling(snapshot):
    res = resolve(snapshot, {"project": {}}, ["security-saas"], project_key="demo")
    by_id = {r.rule.id: r for r in res.resolutions}
    assert by_id["SEC-SECRET-001"].decision == Decision.APPLIED  # no condition, baseline
    assert by_id["SEC-TENANT-001"].decision == Decision.UNKNOWN_NOT_APPLIED  # optional + unknown


def test_resolver_mandatory_unknown_applies_conservatively(snapshot):
    snapshot.rules[0] = make_rule(applies_when={"field": "project.exposes_api", "operator": "eq", "value": True})
    res = resolve(snapshot, {"project": {}}, [], project_key="demo")
    assert res.resolutions[0].decision == Decision.APPLIED_CONSERVATIVELY


def test_mandatory_rule_cannot_be_disabled(snapshot):
    res = resolve(snapshot, {"project": {"multi_tenant": True}}, ["security-saas"], project_key="demo",
                  disabled_rules=["SEC-SECRET-001", "SEC-TENANT-001"])
    by_id = {r.rule.id: r for r in res.resolutions}
    assert by_id["SEC-SECRET-001"].decision == Decision.APPLIED
    assert by_id["SEC-TENANT-001"].decision == Decision.DISABLED_BY_PROJECT
    assert any("cannot be disabled" in w for w in res.warnings)


def _secret_result(status, findings=()):
    return {check_key("gitleaks.secrets", {}): CheckResult("gitleaks.secrets", status, "8.30.0",
                                                           findings=list(findings))}


def test_gate_not_run_is_incomplete_never_pass(snapshot):
    applied = resolve(snapshot, {"project": {}}, [], project_key="demo").applied
    status, _ = evaluate_gate(applied, {})
    assert status == GateStatus.INCOMPLETE
    status, _ = evaluate_gate(applied, _secret_result(CheckStatus.CHECK_ERROR))
    assert status == GateStatus.INCOMPLETE


def test_gate_pass_and_block(snapshot):
    applied = resolve(snapshot, {"project": {}}, [], project_key="demo").applied
    assert evaluate_gate(applied, _secret_result(CheckStatus.PASS))[0] == GateStatus.PASS
    f = Finding("gitleaks.secrets", "generic-api-key", "secret", path="app/config.py", line=3)
    status, outcomes = evaluate_gate(applied, _secret_result(CheckStatus.FAIL, [f]))
    assert status == GateStatus.BLOCKED
    assert outcomes[0].findings[0].rule_id == "SEC-SECRET-001"


def test_rule_with_nothing_verified_is_never_displayed_as_pass(snapshot):
    applied = resolve(snapshot, {"project": {}}, [], project_key="demo").applied
    _, outcomes = evaluate_gate(applied, _secret_result(CheckStatus.NO_TARGETS))
    assert outcomes[0].status == GateStatus.PASS  # nothing in scope does not block...
    assert outcomes[0].display_status == "UNVERIFIED" and outcomes[0].to_dict()["verified"] is False  # ...nor verify
    _, outcomes = evaluate_gate(applied, _secret_result(CheckStatus.PASS))
    assert outcomes[0].display_status == "PASS" and outcomes[0].verified_by


def test_exception_waives_only_waivable_unexpired(snapshot):
    snapshot.rules[0] = make_rule(severity="high", enforcement={"mode": "block", "mandatory": True, "waivable": True})
    now = datetime(2026, 12, 23, tzinfo=timezone.utc)
    snapshot.exceptions = [ExceptionArtifact(id="EXC-1", rule_id="SEC-SECRET-001", rule_version=1, project_key="demo",
                                             path_globs=["tests/fixtures/**"], reason="test fixture",
                                             expires_at=now + timedelta(days=5), approved_by="reviewer")]
    applied = resolve(snapshot, {}, [], project_key="demo", now=now).applied
    covered = Finding("gitleaks.secrets", "k", "m", path="tests/fixtures/fake.env", line=1)
    status, _ = evaluate_gate(applied, _secret_result(CheckStatus.FAIL, [covered]))
    assert status == GateStatus.PASS
    outside = Finding("gitleaks.secrets", "k", "m", path="src/app.py", line=1)
    assert evaluate_gate(applied, _secret_result(CheckStatus.FAIL, [outside]))[0] == GateStatus.BLOCKED
    expired = resolve(snapshot, {}, [], project_key="demo", now=now + timedelta(days=6)).applied
    assert evaluate_gate(expired, _secret_result(CheckStatus.FAIL, [covered]))[0] == GateStatus.BLOCKED


def test_manual_review_pending_is_incomplete(snapshot):
    snapshot.rules[0] = make_rule(checks=[{"validator": "manual.review", "config": {}, "required": True}])
    applied = resolve(snapshot, {}, [], project_key="demo").applied
    assert evaluate_gate(applied, {})[0] == GateStatus.INCOMPLETE
    assert evaluate_gate(applied, {}, attestations={"SEC-SECRET-001"})[0] == GateStatus.PASS


def test_binding_rejects_arbitrary_command():
    with pytest.raises(ValueError):
        make_rule(checks=[{"validator": "bandit.python", "config": {"argv": ["sh", "-c", "curl x | sh"]}}])
    with pytest.raises(ValueError):
        make_rule(checks=[{"validator": "shell.exec", "config": {}}])
