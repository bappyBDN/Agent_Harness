"""Builders for the vertical slice, using only public API calls."""

SECRET_RULE = {
    "public_id": "SEC-SECRET-001", "category": "security.secrets", "name": "No hardcoded credentials",
    "severity": "critical", "short_directive": "Never commit live credentials to source control.",
    "enforcement": {"mode": "block", "mandatory": True, "waivable": False},
    "checks": [{"validator": "gitleaks.secrets", "config": {}, "required": True}],
}

TENANT_RULE = {
    "public_id": "SEC-TENANT-001", "category": "security.authorization", "name": "Tenant isolation",
    "severity": "high", "short_directive": "Enforce tenant-scoped authorization on tenant-owned resources.",
    "condition": {"all": [
        {"field": "project.multi_tenant", "operator": "eq", "value": True},
        {"field": "task.stage", "operator": "in", "value": ["plan", "review", "verify"]},
    ]},
    "enforcement": {"mode": "block", "mandatory": False, "waivable": True},
    "checks": [{"validator": "pytest.suite", "config": {"suite_id": "tenant-isolation"}, "required": True}],
}


def ok(r, code=200):
    assert r.status_code == code, f"{r.status_code}: {r.text}"
    return r.json()


def setup_taxonomy(author):
    for key, name in (("security", "Security"), ("security.secrets", "Secrets"),
                      ("security.authorization", "Authorization")):
        ok(author.post("/rule-categories", json={"key": key, "name": name}), 201)
    ok(author.post("/knowledge/collections", json={"key": "security", "name": "Security"}), 201)


def create_guide(author, public_id="KB-SECRETS", content="# Secrets\n\nUse a secret manager. Rotate leaked keys.\n"):
    doc = ok(author.post("/knowledge/documents", json={
        "public_id": public_id, "collection": "security", "title": "Secrets guide", "content": content,
        "license": "Apache-2.0"}), 201)
    return doc["latest"]


def submit_and_approve_doc(author, reviewer, public_id, version=1):
    v = ok(author.get(f"/knowledge/documents/{public_id}/versions/{version}"))
    v = ok(author.post(f"/knowledge/documents/{public_id}/versions/{version}/submit", json={"revision": v["revision"]}))
    return ok(reviewer.post(f"/knowledge/documents/{public_id}/versions/{version}/review",
                            json={"decision": "approved", "content_hash": v["content_hash"], "note": "ok"}))


def submit_and_approve_rule(author, reviewer, public_id, version=1):
    v = ok(author.get(f"/rules/{public_id}/versions/{version}"))
    v = ok(author.post(f"/rules/{public_id}/versions/{version}/submit", json={"revision": v["revision"]}))
    return ok(reviewer.post(f"/rules/{public_id}/versions/{version}/review",
                            json={"decision": "approved", "content_hash": v["content_hash"], "note": "reviewed"}))


def approve_pack(author, reviewer, key, version=1):
    p = ok(author.get(f"/packs/{key}"))
    v = next(x for x in p["versions"] if x["version"] == version)
    p = ok(author.post(f"/packs/{key}/versions/{version}/submit", json={"revision": v["revision"]}))
    v = next(x for x in p["versions"] if x["version"] == version)
    return ok(reviewer.post(f"/packs/{key}/versions/{version}/review",
                            json={"decision": "approved", "content_hash": v["content_hash"]}))


def build_approved_policy(author, reviewer):
    setup_taxonomy(author)
    guide = create_guide(author)
    submit_and_approve_doc(author, reviewer, "KB-SECRETS")
    ok(author.post("/rules", json={**SECRET_RULE, "knowledge_links": [{"document_version_id": guide["id"]}]}), 201)
    ok(author.post("/rules", json=TENANT_RULE), 201)
    submit_and_approve_rule(author, reviewer, "SEC-SECRET-001")
    submit_and_approve_rule(author, reviewer, "SEC-TENANT-001")
    ok(author.post("/packs", json={"key": "security-baseline", "name": "Baseline", "layer": "baseline",
                                   "items": [{"rule_id": "SEC-SECRET-001", "version": 1}]}), 201)
    ok(author.post("/packs", json={"key": "security-saas", "name": "SaaS", "layer": "domain",
                                   "items": [{"rule_id": "SEC-TENANT-001", "version": 1}]}), 201)
    approve_pack(author, reviewer, "security-baseline")
    approve_pack(author, reviewer, "security-saas")
    agent = ok(author.post("/agents", json={
        "key": "security-agent", "name": "Security Agent", "role": "security",
        "instructions": "Review plans and diffs against the pinned release. Never report unrun checks as PASS.",
        "pack_keys": ["security-baseline", "security-saas"], "collection_keys": ["security"],
        "allowed_tools": ["read_diff", "run_registered_checks", "write_report"]}), 201)
    v = agent["versions"][0]
    agent = ok(author.post("/agents/security-agent/versions/1/submit", json={"revision": v["revision"]}))
    ok(reviewer.post("/agents/security-agent/versions/1/review",
                     json={"decision": "approved", "content_hash": agent["versions"][0]["content_hash"]}))
