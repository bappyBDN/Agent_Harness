"""AgentRunner: budgets fail closed, network isolation is honest, nothing is sent after a refusal, results persist."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

from uesh_cli import agent_runner
from uesh_cli.agent_runner import RunnerSpec, _parse_claude, network_isolation, run_agent_review
from uesh_cli.config import HarnessConfig, load_config
from uesh_cli.runners import BUNDLED_TOOLS_DIR, resolve_tool
from uesh_cli.session import SessionStore
from uesh_core.agent_review import CHAR_ESTIMATE, AdvisoryStatus, Budget

CONFIG = """project: {key: demo}
policy: {source: ./registry, trusted_keys: [AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=]}
agent: {remote_model_allowed: %s}
"""

FAKE_AGENT = r'''
import json, os, socket, sys, time
mode = os.environ.get("FAKE_AGENT_MODE", "pass")
marker = os.environ.get("FAKE_AGENT_MARKER")
prompt = sys.stdin.read()
if marker:
    open(marker, "w").write(str(len(prompt)))
def result(text, cost=0.01, out_tokens=50):
    print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": text,
                      "total_cost_usd": cost, "usage": {"input_tokens": 1200, "cache_read_input_tokens": 300,
                                                        "output_tokens": out_tokens}}))
if mode == "pass":
    result('{"verdict": "pass", "findings": []}')
elif mode == "concerns":
    result(json.dumps({"verdict": "concerns", "findings": [{"rule_id": "SEC-INJ-001", "path": "app/db.py",
           "line": 3, "message": "query uses ghp_" + "A" * 36, "confidence": "evidence"}]}))
elif mode == "prose":
    result("Everything looks fine to me.")
elif mode == "sleep":
    time.sleep(60)
elif mode == "flood":
    sys.stdout.write("x" * 5_000_000)
elif mode == "overspend":
    result('{"verdict": "pass", "findings": []}', cost=9.99)
elif mode == "many-tokens":
    result('{"verdict": "pass", "findings": []}', out_tokens=999_999)
elif mode == "budget-stop":
    print(json.dumps({"type": "result", "subtype": "error_max_budget_usd", "is_error": True, "result": ""}))
elif mode == "exit1":
    sys.stderr.write("boom token=supersecretvalue123\n"); sys.exit(1)
elif mode == "netprobe":
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=3).close()
        result('{"verdict": "concerns", "findings": [{"message": "network reachable"}]}')
    except OSError:
        result('{"verdict": "pass", "findings": []}')
'''

FAKE_SPEC = RunnerSpec("fake", "fake", True, lambda b: [], ("FAKE_AGENT_MODE", "FAKE_AGENT_MARKER"), _parse_claude)
GITLEAKS = resolve_tool(HarnessConfig.model_validate(
    {"project": {"key": "probe"}, "policy": {"source": "x", "trusted_keys": ["k"]}}), "gitleaks")
needs_gitleaks = pytest.mark.skipif(GITLEAKS is None, reason="pinned gitleaks not installed in .tools")


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "harness.yaml").write_text(CONFIG % "true")
    script = tmp_path / "fake_agent.py"
    script.write_text(FAKE_AGENT)
    return root, [sys.executable, str(script)]


def review(root, command, mode, monkeypatch, packet="# packet\n\nnothing secret here\n", network="allow",
           budget=Budget(), marker=None):
    monkeypatch.setenv("FAKE_AGENT_MODE", mode)
    if marker:
        monkeypatch.setenv("FAKE_AGENT_MARKER", str(marker))
    return run_agent_review(load_config(root), "fake", packet, "d" * 64, budget, network, command=command,
                            spec=FAKE_SPEC)


@needs_gitleaks
def test_a_valid_reply_is_advisory_and_records_provider_usage(project, monkeypatch):
    root, cmd = project
    r = review(root, cmd, "pass", monkeypatch)
    assert r.status == AdvisoryStatus.ADVISORY_PASS, r.message
    assert (r.input_tokens, r.output_tokens, r.token_source) == (1500, 50, "provider_reported")
    assert (r.cost_usd, r.cost_source) == (0.01, "provider_reported")
    assert r.to_dict()["authoritative"] is False
    r = review(root, cmd, "concerns", monkeypatch)
    assert r.status == AdvisoryStatus.ADVISORY_WARN and r.findings[0].rule_id == "SEC-INJ-001"
    assert "ghp_" + "A" * 36 not in r.findings[0].message  # an echoed secret is scrubbed before storage


@needs_gitleaks
@pytest.mark.parametrize("mode, budget, expected", [
    ("sleep", Budget(timeout_seconds=2), "time budget"),
    ("flood", Budget(max_output_tokens=100), "output budget exceeded"),
    ("overspend", Budget(max_cost_usd=0.5), "cost cap exceeded"),
    ("many-tokens", Budget(max_output_tokens=4000), "output budget exceeded"),
    ("budget-stop", Budget(), "cost budget reached (claude stopped)"),
    ("prose", Budget(), "not a single JSON object"),
    ("exit1", Budget(), "exited 1"),
])
def test_budget_overruns_and_bad_replies_are_check_errors(project, monkeypatch, mode, budget, expected):
    root, cmd = project
    r = review(root, cmd, mode, monkeypatch, budget=budget)
    assert r.status == AdvisoryStatus.CHECK_ERROR and expected in r.message, r.message
    assert not r.findings
    assert "supersecretvalue123" not in r.to_dict()["message"]
    if mode == "sleep":
        assert r.duration_ms < 20_000  # the process tree was killed, not waited for


def test_an_oversized_packet_is_refused_before_anything_starts(project, monkeypatch, tmp_path):
    root, cmd = project
    marker = tmp_path / "started"
    r = review(root, cmd, "pass", monkeypatch, packet="x" * 50_000, budget=Budget(max_input_tokens=1000),
               marker=marker)
    assert r.status == AdvisoryStatus.NOT_RUN and "input budget" in r.message
    assert r.token_source == CHAR_ESTIMATE and r.input_tokens > 1000
    assert not marker.exists()


@needs_gitleaks
def test_a_packet_with_a_secret_is_never_sent(project, monkeypatch, tmp_path):
    root, cmd = project
    marker = tmp_path / "started"
    import secrets as pysecrets
    import string

    token = "ghp_" + "".join(pysecrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    r = review(root, cmd, "pass", monkeypatch, packet=f"diff\n+GITHUB_TOKEN = \"{token}\"\n", marker=marker)
    assert r.status == AdvisoryStatus.NOT_RUN and "potential secret" in r.message
    assert not marker.exists() and token not in str(r.to_dict())


def test_no_secret_scan_means_no_review(project, monkeypatch, tmp_path):
    root, cmd = project
    missing = tmp_path / "elsewhere" / ("gitleaks.exe" if sys.platform == "win32" else "gitleaks")
    (root / "harness.yaml").write_text(CONFIG % "true" + f"tools: {{gitleaks: '{missing.as_posix()}'}}\n")
    marker = tmp_path / "started"
    r = review(root, cmd, "pass", monkeypatch, marker=marker)
    assert r.status == AdvisoryStatus.NOT_RUN and "could not confirm the packet is free of secrets" in r.message
    assert not marker.exists()


def test_network_access_needs_the_project_setting_too(project, monkeypatch, tmp_path):
    root, cmd = project
    (root / "harness.yaml").write_text(CONFIG % "false")
    marker = tmp_path / "started"
    r = review(root, cmd, "pass", monkeypatch, network="allow", marker=marker)
    assert r.status == AdvisoryStatus.NOT_RUN and "remote_model_allowed" in r.message and not marker.exists()


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="Linux may support network namespaces")
def test_no_network_mode_is_refused_where_it_cannot_be_enforced(project, monkeypatch, tmp_path):
    root, cmd = project
    marker = tmp_path / "started"
    prefix, label, problem = network_isolation("none")
    assert prefix is None and label == "unavailable" and "not supported" in problem
    r = review(root, cmd, "pass", monkeypatch, network="none", marker=marker)
    assert r.status == AdvisoryStatus.NOT_RUN and "no-network mode is unavailable" in r.message
    assert r.network_isolation == "unavailable" and not marker.exists()


@needs_gitleaks
@pytest.mark.skipif(not sys.platform.startswith("linux") or network_isolation("none")[0] is None,
                    reason="needs Linux with unprivileged user namespaces (unshare -rn)")
def test_no_network_mode_really_blocks_the_network_on_linux(project, monkeypatch):
    root, cmd = project
    r = review(root, cmd, "netprobe", monkeypatch, network="none")
    assert r.network_isolation.startswith("linux network namespace")
    assert r.status == AdvisoryStatus.ADVISORY_PASS, r.message  # the fake agent could not connect out


def test_agent_binary_must_be_absolute_and_never_from_the_project(monkeypatch, tmp_path):
    spec = agent_runner.RUNNERS["claude"]
    monkeypatch.setenv("UESH_AGENT_CLAUDE_BIN", "claude")  # relative: refused
    assert agent_runner.resolve_agent(spec) is None
    real = tmp_path / "claude-bin"
    real.write_text("")
    monkeypatch.setenv("UESH_AGENT_CLAUDE_BIN", str(real))
    assert agent_runner.resolve_agent(spec) == [str(real)]


def test_claude_command_line_disables_tools_and_caps_spend():
    argv = agent_runner.RUNNERS["claude"].args(Budget(max_cost_usd=0.25))
    assert argv[:3] == ["-p", "--output-format", "json"]
    assert argv[argv.index("--tools") + 1] == "" and "--safe-mode" in argv and "--strict-mcp-config" in argv
    assert argv[argv.index("--max-budget-usd") + 1] == "0.25" and "--no-session-persistence" in argv
    assert agent_runner.RUNNERS["codex"].verified is False  # honest: not checked against a real codex install


@needs_gitleaks
def test_results_persist_in_session_db_and_can_never_be_authoritative(project, monkeypatch):
    root, cmd = project
    r = review(root, cmd, "concerns", monkeypatch)
    store = SessionStore(root / ".harness" / "session.db")
    sid = store.start("demo", "r1")
    store.record_agent_run(sid, r.to_dict(), "run_x")
    row = store.agent_runs(1)[0]
    assert row["status"] == "ADVISORY_WARN" and row["authoritative"] == 0 and row["token_source"] == "provider_reported"
    assert "ghp_" not in (row["findings"] + row["message"])
    usage = store.db.execute("SELECT stage, provider, input_tokens, measurement_source FROM token_usage").fetchall()
    assert usage == [("ai_review", "fake", 1500, "provider_reported")]
    with pytest.raises(sqlite3.IntegrityError):
        store.db.execute("UPDATE agent_runs SET authoritative = 1")
    store.close()


def test_tools_folder_is_the_harness_own(tmp_path):
    assert BUNDLED_TOOLS_DIR.name == ".tools" and BUNDLED_TOOLS_DIR.parent == Path(agent_runner.__file__).parents[2]
