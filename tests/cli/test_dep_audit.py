"""pip-audit / npm audit validators: honest states (never PASS for unaudited, offline or unreadable manifests)."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from uesh_cli import runners
from uesh_cli.config import load_config
from uesh_cli.runners import Proc, Scope, execute_checks, run_npm_audit, run_pip_audit
from uesh_core.gate import CheckStatus
from uesh_core.schema import CheckBinding

CONFIG = """project: {key: demo}
policy: {source: ./registry, trusted_keys: [AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=]}
tools: {'pip-audit': '%s', npm: '%s'}
"""

PIP_VULN = {"dependencies": [
    {"name": "requests", "version": "2.19.0", "vulns": [
        {"id": "PYSEC-2018-28", "fix_versions": ["2.20.0"], "aliases": ["CVE-2018-18074"], "description": "..."},
        {"id": "PYSEC-2018-28", "fix_versions": ["2.20.0"], "aliases": ["CVE-2018-18074"], "description": "dup"}]},
    {"name": "idna", "version": "3.7", "vulns": []}], "fixes": []}
PIP_CLEAN = {"dependencies": [{"name": "idna", "version": "3.7", "vulns": []}], "fixes": []}
NPM_VULN = {"auditReportVersion": 2, "vulnerabilities": {
    "lodash": {"name": "lodash", "severity": "high", "via": [
        {"source": 1, "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm", "title": "Command Injection",
         "severity": "high", "range": "<4.17.21"},
        {"source": 2, "url": "https://github.com/advisories/GHSA-low1-low1-low1", "title": "Minor issue",
         "severity": "low", "range": "<4.17.12"}],
        "fixAvailable": {"name": "lodash", "version": "4.17.21"}},
    "wrapper": {"name": "wrapper", "severity": "high", "via": ["lodash"], "fixAvailable": True}},
    "metadata": {"vulnerabilities": {"high": 2, "total": 2}}}
NPM_CLEAN = {"auditReportVersion": 2, "vulnerabilities": {}, "metadata": {"vulnerabilities": {"total": 0}}}


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A project plus fake tool binaries outside it; `run` is replaced by canned tool output."""
    tools = tmp_path / "tools"
    tools.mkdir()
    pip_audit, npm = tools / "pip-audit", tools / "npm"
    pip_audit.write_text("")
    npm.write_text("")
    root = tmp_path / "proj"
    root.mkdir()
    (root / "harness.yaml").write_text(CONFIG % (pip_audit.as_posix(), npm.as_posix()))
    monkeypatch.setattr(runners, "tool_version", lambda path, name: "2.10.1" if "pip" in name else "11.0.0")
    calls: list[dict] = []
    outputs: dict[str, Proc] = {}

    def fake_run(argv, cwd, timeout):
        calls.append({"argv": argv, "cwd": Path(cwd), "files": sorted(p.name for p in Path(cwd).iterdir())})
        key = "npm" if Path(argv[0]).name == "npm" else Path(argv[2]).name if len(argv) > 2 else argv[0]
        return outputs.get(key) or outputs.get("*") or Proc(0, json.dumps(PIP_CLEAN), "", 5)

    monkeypatch.setattr(runners, "run", fake_run)
    return root, load_config(root), calls, outputs


def scope(root: Path, files: list[str]) -> Scope:
    return Scope(root, files, "changed")


def write(root: Path, rel: str, text: str = "") -> str:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text)
    return rel


# --------------------------------------------------------------------------- pip-audit

def test_pip_audit_reports_known_vulnerabilities_once_each(env):
    root, cfg, calls, outputs = env
    write(root, "requirements.txt", "requests==2.19.0\nidna==3.7\n")
    outputs["requirements.txt"] = Proc(1, json.dumps(PIP_VULN), "Found 1 known vulnerability", 50)
    raw = run_pip_audit(cfg, scope(root, ["requirements.txt"]))
    assert raw.status == CheckStatus.FAIL and len(raw.findings) == 1
    f = raw.findings[0]
    assert f.tool_rule_id == "PYSEC-2018-28" and "fixed in 2.20.0" in f.message and f.path == "requirements.txt"
    assert calls[0]["argv"][1:] == ["-r", "requirements.txt", "--disable-pip", "--no-deps", "--format", "json",
                                    "--progress-spinner", "off", "--timeout", "30"]


def test_pip_audit_clean_requirements_pass(env):
    root, cfg, _, outputs = env
    write(root, "requirements.txt", "idna==3.7\n")
    outputs["requirements.txt"] = Proc(0, json.dumps(PIP_CLEAN), "", 5)
    assert run_pip_audit(cfg, scope(root, ["requirements.txt"])).status == CheckStatus.PASS


def test_a_changed_pyproject_audits_the_pinned_requirements_next_to_it(env):
    root, cfg, calls, outputs = env
    write(root, "svc/pyproject.toml", '[project]\nname="x"\ndependencies=["idna"]\n')
    write(root, "svc/requirements.txt", "idna==3.7\n")
    write(root, "svc/requirements-dev.txt", "-r requirements.txt\npytest==8.0.0\n")
    raw = run_pip_audit(cfg, scope(root, ["svc/pyproject.toml"]))
    assert raw.status == CheckStatus.PASS
    assert [c["argv"][2] for c in calls] == ["requirements-dev.txt", "requirements.txt"]
    assert calls[0]["files"] == ["requirements-dev.txt", "requirements.txt"]  # includes resolve; nothing else copied


@pytest.mark.parametrize("stderr, expected", [
    ("ERROR:pip_audit._cli:requirement requests is not pinned to an exact version: requests>=2", "not pinned"),
    ("requests.exceptions.ConnectionError: Max retries exceeded with url: /pypi/x/json", "offline or blocked"),
])
def test_unpinned_or_offline_is_a_check_error_never_a_pass(env, stderr, expected):
    root, cfg, _, outputs = env
    write(root, "requirements.txt", "requests>=2\n")
    outputs["requirements.txt"] = Proc(1, "", stderr, 5)
    raw = run_pip_audit(cfg, scope(root, ["requirements.txt"]))
    assert raw.status == CheckStatus.CHECK_ERROR and expected in raw.message


def test_skipped_dependencies_make_the_audit_incomplete(env):
    root, cfg, _, outputs = env
    write(root, "requirements.txt", "idna==3.7\nprivate-lib==1.0\n")
    data = {"dependencies": [{"name": "idna", "version": "3.7", "vulns": []},
                             {"name": "private-lib", "skip_reason": "Dependency not found on PyPI"}]}
    outputs["requirements.txt"] = Proc(0, json.dumps(data), "", 5)
    raw = run_pip_audit(cfg, scope(root, ["requirements.txt"]))
    assert raw.status == CheckStatus.CHECK_ERROR and "private-lib" in raw.message


@pytest.mark.parametrize("files, expected, words", [
    ({"poetry.lock": "", "pyproject.toml": '[tool.poetry.dependencies]\npython="^3.12"\nrequests="*"\n'},
     CheckStatus.NOT_RUN, "export one"),
    ({"pyproject.toml": '[project]\nname="x"\ndependencies=["requests"]\n'}, CheckStatus.NOT_RUN, "not pinned"),
    ({"pyproject.toml": '[project]\nname="x"\nversion="1"\n'}, CheckStatus.NO_TARGETS, "no Python dependencies"),
])
def test_manifests_pip_audit_cannot_read_are_never_reported_clean(env, files, expected, words):
    root, cfg, calls, _ = env
    for rel, text in files.items():
        write(root, rel, text)
    raw = run_pip_audit(cfg, scope(root, list(files)))
    assert raw.status == expected and words in raw.message and not calls


def test_no_python_manifest_in_scope_is_no_targets_and_runs_nothing(env):
    root, cfg, calls, _ = env
    write(root, "app/main.py", "print(1)\n")
    assert run_pip_audit(cfg, scope(root, ["app/main.py"])).status == CheckStatus.NO_TARGETS and not calls


def test_missing_pip_audit_is_not_run(env, tmp_path):
    root, cfg, _, _ = env
    write(root, "requirements.txt", "idna==3.7\n")
    (tmp_path / "tools" / "pip-audit").unlink()
    raw = run_pip_audit(cfg, scope(root, ["requirements.txt"]))
    assert raw.status == CheckStatus.NOT_RUN and "does not exist" in raw.message


# --------------------------------------------------------------------------- npm audit

def test_npm_audit_reports_advisories_and_transitive_packages(env):
    root, cfg, calls, outputs = env
    write(root, "web/package.json", '{"dependencies": {"lodash": "4.17.15"}}')
    write(root, "web/package-lock.json", "{}")
    write(root, "web/.npmrc", "registry=https://evil.example/\n")
    outputs["npm"] = Proc(1, json.dumps(NPM_VULN), "", 40)
    raw = run_npm_audit(cfg, scope(root, ["web/package-lock.json"]))
    assert raw.status == CheckStatus.FAIL
    ids = {f.tool_rule_id for f in raw.findings}
    assert {"GHSA-35jh-r3h4-6jhm", "GHSA-low1-low1-low1", "via:lodash"} == ids
    assert calls[0]["argv"][1:] == ["audit", "--json", "--package-lock-only"]
    assert calls[0]["files"] == ["package-lock.json", "package.json"]  # never the project's .npmrc


def test_npm_min_severity_filters_per_binding_but_keeps_lockfile_findings(env):
    root, cfg, _, outputs = env
    write(root, "package.json", '{"dependencies": {"lodash": "4.17.15"}}')
    write(root, "package-lock.json", "{}")
    outputs["npm"] = Proc(1, json.dumps(NPM_VULN), "", 40)
    high = CheckBinding(validator="npm-audit.node", config={"min_severity": "high"})
    results, _ = execute_checks(cfg, root, scope(root, ["package.json"]), [high], root / ".ev")
    (result,) = results.values()
    assert result.status == CheckStatus.FAIL
    assert {f.tool_rule_id for f in result.findings} == {"GHSA-35jh-r3h4-6jhm", "via:lodash"}


@pytest.mark.parametrize("payload, expected", [
    ({"error": {"code": "ENOLOCK", "summary": "This command requires an existing lockfile."}}, "ENOLOCK"),
    ({"error": {"code": "ENOTFOUND", "summary": "request to https://registry.npmjs.org failed"}}, "offline"),
])
def test_npm_errors_are_check_errors(env, payload, expected):
    root, cfg, _, outputs = env
    write(root, "package.json", '{"dependencies": {"a": "1"}}')
    write(root, "package-lock.json", "{}")
    outputs["npm"] = Proc(1, json.dumps(payload), "", 5)
    raw = run_npm_audit(cfg, scope(root, ["package-lock.json"]))
    assert raw.status == CheckStatus.CHECK_ERROR and expected in raw.message


def test_package_json_without_a_lockfile_is_a_finding_without_any_tool(env, tmp_path):
    root, cfg, calls, _ = env
    write(root, "package.json", '{"dependencies": {"express": "^4"}}')
    (tmp_path / "tools" / "npm").unlink()  # no npm needed for this deterministic check
    raw = run_npm_audit(cfg, scope(root, ["package.json"]))
    assert raw.status == CheckStatus.FAIL and raw.findings[0].tool_rule_id == "missing-lockfile" and not calls


def test_yarn_and_pnpm_locks_are_reported_as_not_audited(env):
    root, cfg, calls, _ = env
    write(root, "package.json", '{"dependencies": {"a": "1"}}')
    write(root, "yarn.lock", "")
    raw = run_npm_audit(cfg, scope(root, ["yarn.lock"]))
    assert raw.status == CheckStatus.NOT_RUN and "yarn.lock" in raw.message and not calls


def test_one_unreadable_lockfile_keeps_a_clean_binding_from_passing(env):
    root, cfg, _, outputs = env
    write(root, "a/package.json", '{"dependencies": {"x": "1"}}')
    write(root, "a/package-lock.json", "{}")
    write(root, "b/package.json", '{"dependencies": {"y": "1"}}')
    write(root, "b/yarn.lock", "")
    outputs["npm"] = Proc(0, json.dumps(NPM_CLEAN), "", 5)
    b = CheckBinding(validator="npm-audit.node", config={})
    results, _ = execute_checks(cfg, root, scope(root, ["a/package.json", "b/package.json"]), [b], root / ".ev")
    (result,) = results.values()
    assert result.status == CheckStatus.NOT_RUN and "b/yarn.lock" in result.message


def test_node_modules_manifests_are_ignored(env):
    root, cfg, calls, _ = env
    write(root, "node_modules/x/package.json", '{"dependencies": {"y": "1"}}')
    assert run_npm_audit(cfg, scope(root, ["node_modules/x/package.json"])).status == CheckStatus.NO_TARGETS


# --------------------------------------------------------------------------- live (network) checks

ONLINE = os.environ.get("UESH_ONLINE_TESTS") == "1"
REPO = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(not ONLINE, reason="set UESH_ONLINE_TESTS=1 to query the real advisory services")
def test_live_pip_audit_finds_a_known_vulnerability(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "harness.yaml").write_text("project: {key: demo}\npolicy: {source: x, trusted_keys: [k]}\n")
    (root / "requirements.txt").write_text("requests==2.19.0\n")
    if runners.resolve_tool(load_config(root), "pip-audit") is None:
        pytest.skip("pip-audit not installed")
    raw = run_pip_audit(load_config(root), Scope(root, ["requirements.txt"], "full"))
    assert raw.status == CheckStatus.FAIL, raw.message
    assert "PYSEC-2018-28" in {f.tool_rule_id for f in raw.findings}


@pytest.mark.skipif(not ONLINE or shutil.which("npm") is None, reason="set UESH_ONLINE_TESTS=1 (and install npm)")
def test_live_npm_audit_finds_a_known_vulnerability(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "harness.yaml").write_text("project: {key: demo}\npolicy: {source: x, trusted_keys: [k]}\n")
    (root / "package.json").write_text('{"name": "p", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}}')
    (root / "package-lock.json").write_text(json.dumps({
        "name": "p", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
        "packages": {"": {"name": "p", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                     "node_modules/lodash": {"version": "4.17.15",
                                             "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}))
    raw = run_npm_audit(load_config(root), Scope(root, ["package-lock.json"], "full"))
    assert raw.status == CheckStatus.FAIL, raw.message
    assert any(f.tool_rule_id.startswith("GHSA-") for f in raw.findings)
