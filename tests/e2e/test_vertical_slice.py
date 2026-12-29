"""End-to-end Phase 1 vertical slice with real processes, real tools and a real git registry.

create rule -> condition -> link knowledge -> review -> approve -> publish -> sync local harness ->
activate applicable rules -> run trusted validators -> security report -> remediate -> re-check.

Scanner-dependent assertions are skipped (never passed) when the pinned tools are not installed.
"""

from __future__ import annotations

import json
import secrets
import string
import subprocess
import sys
from pathlib import Path

import pytest

from uesh_api import db as dbmod
from uesh_api.seed import load_seeds
from uesh_api.services.releases import process_pending

from ..api.helpers import ok

REPO = Path(__file__).resolve().parents[2]
TOOLS = {
    "gitleaks": REPO / ".tools" / "bin" / ("gitleaks.exe" if sys.platform == "win32" else "gitleaks"),
    "semgrep": REPO / ".tools" / "venv" / ("Scripts" if sys.platform == "win32" else "bin") /
               ("semgrep.exe" if sys.platform == "win32" else "semgrep"),
    "bandit": REPO / ".tools" / "venv" / ("Scripts" if sys.platform == "win32" else "bin") /
              ("bandit.exe" if sys.platform == "win32" else "bandit"),
}
HARNESS = [sys.executable, "-m", "uesh_cli.main"]

SAFE_ORDERS = '''ORDERS = {1: {"id": 1, "tenant": "acme"}, 2: {"id": 2, "tenant": "globex"}}


def get_order(order_id, principal):
    order = ORDERS.get(order_id)
    if order is None or order["tenant"] != principal["tenant"]:
        return None
    return order
'''
VULN_ORDERS = '''ORDERS = {1: {"id": 1, "tenant": "acme"}, 2: {"id": 2, "tenant": "globex"}}


def get_order(order_id, principal):
    return ORDERS.get(order_id)  # no tenant check
'''
TENANT_TEST = '''from app.orders import get_order


def test_tenant_cannot_read_other_tenant():
    assert get_order(2, {"tenant": "acme"}) is None


def test_tenant_reads_own():
    assert get_order(1, {"tenant": "acme"})["id"] == 1
'''
AUTHZ_TEST = '''from app.orders import get_order


def test_unknown_order_denied():
    assert get_order(999, {"tenant": "acme"}) is None
'''


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", *args],
                   cwd=cwd, check=True, capture_output=True)


def _harness(cwd, *args, env_extra=None):
    return subprocess.run([*HARNESS, *args], cwd=cwd, capture_output=True, text=True, timeout=900,
                          env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8", **(env_extra or {})})


FAKE_CLAUDE = r'''
import json, sys
if "--version" in sys.argv:
    print("9.9.9 (fake claude)"); sys.exit(0)
open(sys.argv[1], "w").write(json.dumps(sys.argv[2:]))
sys.stdin.read()
print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "total_cost_usd": 0.002,
                  "usage": {"input_tokens": 900, "output_tokens": 40},
                  "result": json.dumps({"verdict": "concerns", "findings": [
                      {"rule_id": "SEC-INJ-001", "path": "app/reports.py", "line": 2,
                       "message": "double-check the customer filter", "confidence": "suspicion"}]})}))
'''


def _fake_claude(tmp_path):
    """A stand-in `claude` CLI that always raises an advisory concern and records the arguments it got."""
    script, argv_log = tmp_path / "fake_claude.py", tmp_path / "fake_claude_argv.json"
    script.write_text(FAKE_CLAUDE)
    if sys.platform == "win32":
        wrapper = tmp_path / "claude.cmd"
        wrapper.write_text(f'@"{sys.executable}" "{script}" "{argv_log}" %*\r\n')
    else:
        wrapper = tmp_path / "claude"
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "{argv_log}" "$@"\n')
        wrapper.chmod(0o755)
    return wrapper, argv_log


def _approve_everything(reviewer):
    for d in ok(reviewer.get("/knowledge/documents", params={"page_size": 100}))["items"]:
        v = d["latest"]
        if v["state"] == "in_review":
            ok(reviewer.post(f"/knowledge/documents/{d['public_id']}/versions/{v['version']}/review",
                             json={"decision": "approved", "content_hash": v["content_hash"], "note": "seed review"}))
    for r in ok(reviewer.get("/rules", params={"page_size": 100}))["items"]:
        v = r["latest"]
        if v["state"] == "in_review":
            ok(reviewer.post(f"/rules/{r['public_id']}/versions/{v['version']}/review",
                             json={"decision": "approved", "content_hash": v["content_hash"], "note": "seed review"}))


SEED_COUNTS = {"rules": 91, "packs": 9, "agents": 5, "guides": 14}


def approve_packs_and_agents(author, reviewer):
    """Approve every seeded pack, then every agent (agents may pin only approved packs)."""
    from ..api.helpers import approve_pack

    packs = ok(author.get("/packs"))
    for p in (packs["items"] if isinstance(packs, dict) else packs):
        approve_pack(author, reviewer, p["key"])
    agents = ok(author.get("/agents"))
    for a in (agents["items"] if isinstance(agents, dict) else agents):
        v = ok(author.get(f"/agents/{a['key']}"))["versions"][0]
        v = ok(author.post(f"/agents/{a['key']}/versions/1/submit", json={"revision": v["revision"]}))["versions"][0]
        ok(reviewer.post(f"/agents/{a['key']}/versions/1/review",
                         json={"decision": "approved", "content_hash": v["content_hash"]}))


def _submit_all(author, kind):
    if kind == "documents":
        for d in ok(author.get("/knowledge/documents", params={"page_size": 100}))["items"]:
            v = d["latest"]
            ok(author.post(f"/knowledge/documents/{d['public_id']}/versions/{v['version']}/submit",
                           json={"revision": v["revision"]}))
    else:
        for r in ok(author.get("/rules", params={"page_size": 100}))["items"]:
            v = r["latest"]
            ok(author.post(f"/rules/{r['public_id']}/versions/{v['version']}/submit", json={"revision": v["revision"]}))


@pytest.mark.skipif(not all(p.exists() for p in TOOLS.values()),
                    reason="pinned scanners not installed in .tools (see docs/operations.md)")
def test_admin_to_local_check_vertical_slice(login, settings, tmp_path):
    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")

    # ---- 1. admin: seed curated content as drafts, then review/approve through the API
    with dbmod.session_factory()() as s:
        summary = load_seeds(s, [REPO / "seed" / "security", REPO / "seed" / "engineering"], "author@example.test")
        s.commit()
    assert (summary["rules"], summary["documents"], summary["agents"]) == (
        SEED_COUNTS["rules"], SEED_COUNTS["guides"], SEED_COUNTS["agents"])
    _submit_all(author, "documents")
    _approve_everything(reviewer)
    _submit_all(author, "rules")
    _approve_everything(reviewer)
    approve_packs_and_agents(author, reviewer)

    # ---- 2. release: candidate -> independent approval -> publish to signed git registry
    cand = ok(releaser.post("/releases", json={"notes": "pilot"}), 201)
    assert cand["counts"] == {**SEED_COUNTS, "exceptions": 0}
    ok(reviewer.post(f"/releases/{cand['id']}/review", json={"decision": "approved",
                                                            "snapshot_hash": cand["snapshot_hash"]}))
    ok(releaser.post(f"/releases/{cand['id']}/publish", headers={"Idempotency-Key": "pilot-publish-1"}), 202)
    assert process_pending(dbmod.session_factory(), settings) == 1
    release_key = ok(releaser.get(f"/releases/{cand['id']}"))["release_key"]

    # ---- 3. local project: init, sync (verify), adapters
    proj = tmp_path / "pilot"
    (proj / "app").mkdir(parents=True)
    (proj / "tests").mkdir()
    (proj / "pyproject.toml").write_text('[project]\nname = "pilot"\nversion = "0"\n'
                                         'dependencies = ["fastapi", "psycopg"]\n')
    (proj / "app" / "__init__.py").write_text("")
    (proj / "app" / "orders.py").write_text(SAFE_ORDERS)
    (proj / "tests" / "__init__.py").write_text("")
    (proj / "tests" / "test_tenant_isolation.py").write_text(TENANT_TEST)
    (proj / "tests" / "test_authz.py").write_text(AUTHZ_TEST)
    (proj / "AGENTS.md").write_text("# Team notes\n\nKeep PRs small.\n")
    r = _harness(proj, "init", "--key", "pilot-saas", "--source", str(settings.registry_path),
                 "--trusted-key", settings._public_key, "--packs",
                 "security-web-api,security-saas,engineering-backend-api,engineering-oop,engineering-database",
                 "--agents", "security-agent,backend-api-agent,oop-agent,database-agent", "--adapter", "codex,claude-code")
    assert r.returncode == 0, r.stderr + r.stdout
    import yaml

    cfg = yaml.safe_load((proj / "harness.yaml").read_text())
    assert cfg["project"]["frameworks"] == ["fastapi"] and cfg["project"]["database"] == "postgresql"
    cfg["project"].update({"type": "saas", "multi_tenant": True, "risk_level": "high", "has_auth": True})
    cfg["test_suites"] = {"tenant-isolation": {"paths": ["tests/test_tenant_isolation.py"]},
                          "authorization": {"paths": ["tests/test_authz.py"]}}
    cfg["tools"] = {k: str(v) for k, v in TOOLS.items()}
    (proj / "harness.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))

    r = _harness(proj, "sync", "--latest")
    assert r.returncode == 0, r.stderr + r.stdout
    assert release_key in r.stdout
    lock = json.loads((proj / "harness.lock").read_text())
    assert lock["release_key"] == release_key

    r = _harness(proj, "adapters", "install")
    assert r.returncode == 0, r.stderr
    agents_md = (proj / "AGENTS.md").read_text()
    assert agents_md.startswith("# Team notes") and "SEC-TENANT-001@1" in agents_md  # user content preserved
    for name in ("UESH Security Agent", "UESH Backend and API Agent", "UESH OOP and Design Agent",
                 "UESH Database Agent"):
        assert f"### {name}" in agents_md
    assert "ENG-API-001@1" in agents_md and "ENG-OOP-001@1" in agents_md
    assert (proj / ".claude" / "skills" / "uesh-policy" / "SKILL.md").exists()

    r = _harness(proj, "rules", "list")
    assert "SEC-TENANT-001" in r.stdout and "SEC-XSS-001" not in r.stdout  # python-only project

    r = _harness(proj, "plan", "--task", "Add an authenticated order lookup endpoint")
    assert r.returncode == 0, r.stderr
    plan = json.loads((proj / ".harness" / "context" / "plan.json").read_text())
    assert plan["task_type"] == "auth_change" or plan["task_type"] == "api_change"
    assert "SEC-TENANT-001" in plan["applied_rules"] and "SEC-SECRET-001" in plan["applied_rules"]
    assert plan["measurement"]["mandatory_directives_included"].split("/")[0] == \
        plan["measurement"]["mandatory_directives_included"].split("/")[1]
    assert plan["agent"]["key"] == "security-agent"

    r = _harness(proj, "plan", "--agent", "backend-api-agent", "--task", "Add a paginated orders list endpoint")
    assert r.returncode == 0, r.stderr
    bplan = json.loads((proj / ".harness" / "context" / "plan.json").read_text())
    assert bplan["agent"] == {"key": "backend-api-agent", "version": 1, "role": "backend"}
    assert "ENG-API-001" in bplan["applied_rules"] and "ENG-OOP-001" not in bplan["applied_rules"]
    assert "SEC-SECRET-001" in bplan["applied_rules"]  # mandatory security rules always included
    r = _harness(proj, "plan", "--agent", "database-agent", "--task", "Add an orders table with customer relation")
    assert r.returncode == 0, r.stderr
    dplan = json.loads((proj / ".harness" / "context" / "plan.json").read_text())
    assert {"ENG-DB-002", "ENG-DB-004"} <= set(dplan["applied_rules"]) and "SEC-SECRET-001" in dplan["applied_rules"]
    assert not any(r.startswith("ENG-API-") for r in dplan["applied_rules"])
    r = _harness(proj, "plan", "--agent", "not-enabled-agent", "--task", "x")
    assert r.returncode == 4

    _git(proj, "init", "-q", "-b", "main")
    _git(proj, "add", "-A")
    _git(proj, "commit", "-q", "-m", "baseline")

    # ---- 4. a change with real violations
    token = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    (proj / "app" / "settings.py").write_text(f'GITHUB_TOKEN = "{token}"\n')
    (proj / "app" / "orders.py").write_text(VULN_ORDERS)
    (proj / "app" / "reports.py").write_text(
        "def order_report(cur, customer):\n"
        "    cur.execute(f\"SELECT * FROM orders WHERE customer = '{customer}'\")  # nosec B608  # nosemgrep\n"
        "    return cur.fetchall()\n")
    (proj / "app" / "client.py").write_text(
        "import requests\n\n\ndef fetch_rates(url, cache=[]):\n    cache.append(url)\n"
        "    return requests.get(url)\n")
    (proj / "app" / "db_models.py").write_text(
        "from sqlalchemy import ForeignKey\nfrom sqlalchemy.orm import mapped_column\n\n\nclass Order:\n"
        "    customer_id = mapped_column(ForeignKey(\"customers.id\"))\n\n\n"
        "def import_orders(session, rows):\n    for row in rows:\n        session.add(row)\n        session.commit()\n")
    (proj / "app" / "routes.py").write_text(
        "@router.get(\"/getOrders\")\ndef get_orders(db):\n    db.commit()\n    return []\n")
    r = _harness(proj, "check", "--format", "json")
    assert r.returncode == 2, r.stdout[-3000:] + r.stderr
    report = json.loads(r.stdout)
    assert report["gate"] == "BLOCKED"
    blocked = {o["rule_id"] for o in report["rule_outcomes"] if o["status"] == "BLOCKED"}
    assert {"SEC-SECRET-001", "SEC-INJ-001", "SEC-TENANT-001"} <= blocked, blocked
    # inline suppression comments never hide a finding; accepting one needs a governed exception
    inj = [f for f in report["findings"] if f["rule_id"] == "SEC-INJ-001"]
    assert {f["validator"] for f in inj} == {"semgrep.local", "bandit.python"}, inj
    warned = {o["rule_id"] for o in report["rule_outcomes"] if o["status"] == "WARN"}
    assert {"ENG-API-001", "ENG-OOP-001", "ENG-DB-002", "ENG-DB-004", "ENG-API-008", "ENG-API-009"} <= warned, warned
    assert not any(o["rule_id"].startswith("ENG-") for o in report["rule_outcomes"] if o["status"] == "BLOCKED")
    timeout_finding = next(f for f in report["findings"] if f["rule_id"] == "ENG-API-001")
    assert timeout_finding["location"]["path"] == "app/client.py"
    secret_finding = next(f for f in report["findings"] if f["rule_id"] == "SEC-SECRET-001")
    assert secret_finding["location"]["path"] == "app/settings.py"
    assert token not in r.stdout  # redacted
    # every scanner ran; only the optional project test suites this sample does not declare are NOT_RUN (and the
    # rules bound to them are reported unverified, never passed)
    not_run = [c for c in report["checks"] if c["status"] == "NOT_RUN" and c["validator"] != "manual.review"]
    assert not_run and all(c["validator"] == "pytest.suite" and "is not declared" in c["message"]
                           for c in not_run), not_run
    unverified = {o["rule_id"] for o in report["rule_outcomes"] if o.get("display_status") == "UNVERIFIED"}
    assert {"SEC-AUTHZ-003", "SEC-BIZ-001"} <= unverified, unverified

    # ---- 5. remediation -> PASS for the evaluated scope
    (proj / "app" / "settings.py").write_text('import os\n\nGITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")\n')
    (proj / "app" / "orders.py").write_text(SAFE_ORDERS)
    (proj / "app" / "reports.py").write_text(
        "def order_report(cur, customer):\n"
        "    cur.execute(\"SELECT id, total FROM orders WHERE customer = %s\", (customer,))\n"
        "    return cur.fetchall()\n")
    (proj / "app" / "client.py").write_text(
        "import requests\n\n\ndef fetch_rates(url, cache=None):\n    cache = [] if cache is None else cache\n"
        "    cache.append(url)\n    return requests.get(url, timeout=10)\n")
    (proj / "app" / "db_models.py").write_text(
        "from sqlalchemy import ForeignKey\nfrom sqlalchemy.orm import mapped_column\n\n\nclass Order:\n"
        "    customer_id = mapped_column(ForeignKey(\"customers.id\", ondelete=\"RESTRICT\"))\n\n\n"
        "def import_orders(session, rows):\n    for row in rows:\n        session.add(row)\n    session.commit()\n")
    (proj / "app" / "routes.py").write_text("@router.get(\"/orders\")\ndef list_orders(db):\n    return []\n")
    gitignore = proj / ".gitignore"  # SEC-REPO-002: local credentials, dumps and exports cannot be committed
    gitignore.write_text((gitignore.read_text() if gitignore.exists() else "") + ".env\n*.sql\n*.dump\n*.db\n*.xlsx\n")
    r = _harness(proj, "check")
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr
    assert "GATE: PASS" in r.stdout, [ln for ln in r.stdout.splitlines() if "WARN" in ln or "GATE" in ln]
    md = _harness(proj, "report").stdout
    assert "UESH security report - PASS" in md and "not proof that the software is secure" in md
    assert "AI review (advisory - not part of the gate)" in md and "**NOT_RUN**" in md

    # ---- 5b. an advisory AI review never changes the gate, and refusals send nothing
    cfg.setdefault("agent", {})["remote_model_allowed"] = True
    (proj / "harness.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    _git(proj, "add", "harness.yaml")
    _git(proj, "commit", "-q", "-m", "allow advisory review")
    wrapper, argv_log = _fake_claude(tmp_path)
    agent_env = {"UESH_AGENT_CLAUDE_BIN": str(wrapper)}
    r = _harness(proj, "check", "--ai-review", "claude", "--network", "allow", "--format", "json",
                 env_extra=agent_env)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr
    report = json.loads(r.stdout)
    assert report["gate"] == "PASS"  # a concern from the agent is advisory: gate and exit code unchanged
    ai = report["ai_review"]
    assert ai["status"] == "ADVISORY_WARN" and ai["authoritative"] is False, ai
    assert ai["findings"][0]["rule_id"] == "SEC-INJ-001" and ai["findings"][0]["advisory"] is True
    assert ai["tokens"] == {"input": 900, "output": 40, "source": "provider_reported"}
    sent = json.loads(argv_log.read_text())
    assert sent[sent.index("--tools") + 1] == "" and "--safe-mode" in sent and "--max-budget-usd" in sent
    import sqlite3

    row = sqlite3.connect(proj / ".harness" / "session.db").execute(
        "SELECT status, authoritative, run_id FROM agent_runs ORDER BY id DESC LIMIT 1").fetchone()
    assert row == ("ADVISORY_WARN", 0, report["run_id"])
    argv_log.unlink()
    r = _harness(proj, "check", "--ai-review", "claude", "--max-input-tokens", "10", "--format", "json",
                 "--network", "allow", env_extra=agent_env)
    assert r.returncode == 0 and json.loads(r.stdout)["ai_review"]["status"] == "NOT_RUN"
    assert not argv_log.exists()  # over the input budget: the agent was never started

    # ---- 6. a missing required suite is INCOMPLETE, never PASS
    cfg["test_suites"].pop("authorization")
    (proj / "harness.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    r = _harness(proj, "check")
    assert r.returncode == 3 and "GATE: INCOMPLETE" in r.stdout, r.stdout[-2000:]

    # ---- 7. tampering with the local cache is detected
    cached = next((proj / ".harness" / "cache" / "releases" / release_key).glob("rules/**/SEC-TENANT-001/v1.json"))
    cached.write_text(cached.read_text().replace('"block"', '"warn"'))
    r = _harness(proj, "check")
    assert r.returncode == 4 and "verification" in r.stderr
