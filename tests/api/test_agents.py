"""Specialist agents: available roles, planned roles refused, coverage from approved packs, permissions."""

from __future__ import annotations

from .helpers import approve_pack, build_approved_policy, ok

BACKEND = {
    "key": "backend-api-agent", "name": "Backend and API Agent", "role": "backend",
    "instructions": "Design and review service code: typed contracts, timeouts, pagination, transactions.",
    "pack_keys": ["security-baseline", "security-saas"], "collection_keys": ["security"],
    "allowed_tools": ["read_diff", "run_registered_checks", "write_report"],
}


def test_backend_and_oop_agents_can_be_created_but_planned_roles_cannot(login):
    author = login("author")
    build_approved_policy(author, login("reviewer"))
    meta = ok(author.get("/agents/meta"))
    assert meta["roles_available"] == ["security", "backend", "oop", "database", "system_design"]
    assert "frontend" in meta["roles_planned"] and "system_design" not in meta["roles_planned"]

    ok(author.post("/agents", json=BACKEND), 201)
    ok(author.post("/agents", json={**BACKEND, "key": "oop-agent", "name": "OOP Agent", "role": "oop",
                                    "pack_keys": ["security-baseline"]}), 201)
    r = author.post("/agents", json={**BACKEND, "key": "fe-agent", "name": "Frontend Agent", "role": "frontend"})
    assert r.status_code == 422 and "later phase" in r.json()["error"]["message"]
    r = author.post("/agents", json={**BACKEND, "key": "x-agent", "role": "security", "allowed_tools": ["shell"]})
    assert r.status_code == 422  # tools outside the allowlist are refused
    r = author.post("/agents", json={**BACKEND, "key": "y-agent", "pack_keys": ["no-such-pack"]})
    assert r.status_code == 422
    keys = {a["key"]: a["role"] for a in ok(author.get("/agents"))}
    assert keys == {"security-agent": "security", "backend-api-agent": "backend", "oop-agent": "oop"}


def test_coverage_lists_rules_from_approved_pack_versions_only(login):
    author, reviewer = login("author"), login("reviewer")
    build_approved_policy(author, reviewer)
    ok(author.post("/packs", json={"key": "draft-pack", "name": "Draft", "layer": "domain",
                                   "items": [{"rule_id": "SEC-TENANT-001", "version": 1}]}), 201)
    ok(author.post("/agents", json={**BACKEND, "pack_keys": ["security-baseline", "security-saas", "draft-pack"]}),
       201)
    cov = ok(author.get("/agents/backend-api-agent/coverage"))
    assert [p["key"] for p in cov["packs"]] == ["security-baseline", "security-saas"]
    assert cov["packs_without_approved_version"] == ["draft-pack"]
    assert [r["rule_id"] for r in cov["rules"]] == ["SEC-SECRET-001", "SEC-TENANT-001"]
    assert cov["rules"][1]["packs"] == ["security-saas"]
    approve_pack(author, reviewer, "draft-pack")
    cov = ok(author.get("/agents/backend-api-agent/coverage"))
    assert cov["packs_without_approved_version"] == []
    assert next(r for r in cov["rules"] if r["rule_id"] == "SEC-TENANT-001")["packs"] == ["security-saas",
                                                                                           "draft-pack"]
    assert author.get("/agents/backend-api-agent/coverage", params={"version": 9}).status_code == 404
    assert author.get("/agents/nope/coverage").status_code == 404


def test_agent_changes_need_agents_write_and_independent_review(login):
    author, reviewer, auditor = login("author"), login("reviewer"), login("auditor")
    build_approved_policy(author, reviewer)
    assert auditor.post("/agents", json=BACKEND).status_code == 403
    agent = ok(author.post("/agents", json=BACKEND), 201)
    v = agent["versions"][0]
    agent = ok(author.post("/agents/backend-api-agent/versions/1/submit", json={"revision": v["revision"]}))
    h = agent["versions"][0]["content_hash"]
    assert author.post("/agents/backend-api-agent/versions/1/review",
                       json={"decision": "approved", "content_hash": h}).status_code == 403
    ok(reviewer.post("/agents/backend-api-agent/versions/1/review", json={"decision": "approved", "content_hash": h}))
    cand = ok(login("releaser").post("/releases", json={"notes": "agents"}), 201)
    assert cand["counts"]["agents"] == 2


def test_created_resources_carry_a_dereferenceable_location(login):
    author, owner = login("author"), login("owner")
    build_approved_policy(author, login("reviewer"))
    r = author.post("/agents", json=BACKEND)
    assert r.status_code == 201 and r.headers["location"] == "/api/v1/agents/backend-api-agent"
    assert author.client.get(r.headers["location"]).status_code == 200
    r = owner.post("/users", json={"email": "new.person@example.com", "display_name": "New", "password":
                                   "a-long-enough-passphrase", "roles": ["auditor"]})
    assert r.status_code == 201, r.text
    assert owner.client.get(r.headers["location"]).json()["email"] == "new.person@example.com"
    r = author.post("/exceptions", json={"rule_id": "SEC-TENANT-001", "rule_version": 1, "project_key": "pilot",
                                         "reason": "Legacy endpoint scheduled for removal next sprint",
                                         "expires_in_days": 14})
    assert r.status_code == 201, r.text
    assert author.client.get(r.headers["location"]).json()["state"] == "requested"
