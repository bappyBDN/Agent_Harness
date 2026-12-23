"""Vertical slice: author -> review -> pack -> release -> publish -> signed Git registry."""

import subprocess

from uesh_api import db as dbmod
from uesh_api.services.releases import process_pending
from uesh_core.release import ReleaseError, verify_release_dir

from .helpers import build_approved_policy, ok


def _publish(releaser, rid, key="idem-key-0001"):
    return releaser.post(f"/releases/{rid}/publish", headers={"Idempotency-Key": key})


def test_release_publish_verify_and_rollback(login, settings):
    author, reviewer, releaser, auditor = login("author"), login("reviewer"), login("releaser"), login("auditor")
    build_approved_policy(author, reviewer)

    cand = ok(releaser.post("/releases", json={"notes": "first"}), 201)
    assert cand["state"] == "candidate" and cand["counts"]["rules"] == 2 and cand["counts"]["guides"] == 1
    assert _publish(releaser, cand["id"]).status_code == 409  # not yet approved
    assert releaser.post(f"/releases/{cand['id']}/review",
                         json={"decision": "approved", "snapshot_hash": cand["snapshot_hash"]}).status_code == 403
    ok(reviewer.post(f"/releases/{cand['id']}/review",
                     json={"decision": "approved", "snapshot_hash": cand["snapshot_hash"]}))

    job = ok(_publish(releaser, cand["id"]), 202)
    replay = ok(_publish(releaser, cand["id"]), 200)
    assert replay["id"] == job["id"] and replay["replayed"]  # idempotent

    assert process_pending(dbmod.session_factory(), settings) == 1
    rel = ok(auditor.get(f"/releases/{cand['id']}"))
    assert rel["state"] == "published", rel
    assert rel["git_commit"] and rel["git_tag"] == f"release/{rel['release_key']}"

    verified = verify_release_dir(settings.registry_path, [settings._public_key])
    assert {r.id for r in verified.snapshot.rules} == {"SEC-SECRET-001", "SEC-TENANT-001"}
    tags = subprocess.run(["git", "tag"], cwd=settings.registry_path, capture_output=True, text=True).stdout
    assert rel["git_tag"] in tags

    status = ok(auditor.get("/integrations/registry/status"))
    assert status["latest_published"] == rel["release_key"] and status["signing_key_present"]
    dash = ok(auditor.get("/dashboard"))
    assert dash["releases"]["latest_published"] == rel["release_key"]
    assert dash["rules"]["by_state"] == {"approved": 2}

    # second release after a rule change, then rollback to the first
    nv = ok(author.post("/rules/SEC-TENANT-001/versions", json={"change_reason": "stricter"}), 201)
    edit = {k: nv[k] for k in ("name", "severity", "priority", "short_directive", "rationale", "guide_markdown",
                               "condition", "technologies", "examples", "enforcement", "checks", "sources", "tags")}
    nv = ok(author.patch("/rules/SEC-TENANT-001/versions/2", json={**edit, "severity": "critical",
                                                                    "enforcement": {"mode": "block", "mandatory": True,
                                                                                    "waivable": False},
                                                                    "revision": nv["revision"]}))
    from .helpers import submit_and_approve_rule

    submit_and_approve_rule(author, reviewer, "SEC-TENANT-001", version=2)
    pack = ok(author.post("/packs/security-saas/versions", json={"change_reason": "use v2"}), 201)
    pv = pack["versions"][-1]
    ok(author.patch("/packs/security-saas/versions/2", json={"revision": pv["revision"],
                                                            "items": [{"rule_id": "SEC-TENANT-001", "version": 2}]}))
    from .helpers import approve_pack

    approve_pack(author, reviewer, "security-saas", version=2)
    c2 = ok(releaser.post("/releases", json={}), 201)
    assert "rule:SEC-TENANT-001@2" in c2["diff"]["added"] and "rule:SEC-TENANT-001@1" in c2["diff"]["removed"]
    ok(reviewer.post(f"/releases/{c2['id']}/review", json={"decision": "approved", "snapshot_hash": c2["snapshot_hash"]}))
    ok(_publish(releaser, c2["id"], "idem-key-0002"), 202)
    process_pending(dbmod.session_factory(), settings)
    assert ok(auditor.get(f"/releases/{cand['id']}"))["state"] == "superseded"

    rb = ok(releaser.post(f"/releases/{cand['id']}/rollback-candidates", json={}), 201)
    assert rb["state"] == "candidate" and "rule:SEC-TENANT-001@1" in rb["diff"]["added"]
    assert rb["snapshot_hash"] == cand["snapshot_hash"]  # same vetted content, new release key


def test_publish_failure_is_visible_and_retryable(login, settings):
    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    build_approved_policy(author, reviewer)
    cand = ok(releaser.post("/releases", json={}), 201)
    ok(reviewer.post(f"/releases/{cand['id']}/review", json={"decision": "approved", "snapshot_hash": cand["snapshot_hash"]}))
    key = settings.signing_key_path.read_bytes()
    settings.signing_key_path.unlink()
    ok(_publish(releaser, cand["id"]), 202)
    process_pending(dbmod.session_factory(), settings)
    rel = ok(releaser.get(f"/releases/{cand['id']}"))
    assert rel["state"] == "publishing" and "signing key" in rel["jobs"][0]["last_error"]
    assert rel["jobs"][0]["state"] == "queued" and rel["jobs"][0]["attempts"] == 1  # backoff, not success
    settings.signing_key_path.write_bytes(key)


def test_tampered_registry_is_rejected(login, settings):
    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    build_approved_policy(author, reviewer)
    cand = ok(releaser.post("/releases", json={}), 201)
    ok(reviewer.post(f"/releases/{cand['id']}/review", json={"decision": "approved", "snapshot_hash": cand["snapshot_hash"]}))
    ok(_publish(releaser, cand["id"]), 202)
    process_pending(dbmod.session_factory(), settings)
    target = next(settings.registry_path.glob("rules/**/SEC-SECRET-001/v1.json"))
    target.write_text(target.read_text().replace('"block"', '"warn"'), encoding="utf-8")
    try:
        verify_release_dir(settings.registry_path, [settings._public_key])
        raise AssertionError("tampered release verified")
    except ReleaseError as exc:
        assert "hash mismatch" in str(exc)


def test_exceptions_governance(login):
    author, reviewer, owner = login("author"), login("reviewer"), login("owner")
    build_approved_policy(author, reviewer)
    r = author.post("/exceptions", json={"rule_id": "SEC-SECRET-001", "rule_version": 1, "project_key": "demo",
                                         "reason": "fixture contains fake key", "expires_in_days": 7})
    assert r.status_code == 422 and r.json()["error"]["code"] == "NON_WAIVABLE"
    exc = ok(author.post("/exceptions", json={"rule_id": "SEC-TENANT-001", "rule_version": 1, "project_key": "demo",
                                              "path_globs": ["tests/fixtures/**"], "reason": "legacy fixture module",
                                              "expires_in_days": 7}), 201)
    approved = ok(reviewer.post(f"/exceptions/{exc['id']}/review", json={"decision": "approved", "note": "fixture only"}))
    assert approved["effective"] is True
    # a requester can never approve their own exception, even an owner
    exc2 = ok(owner.post("/exceptions", json={"rule_id": "SEC-TENANT-001", "rule_version": 1, "project_key": "other",
                                              "reason": "temporary migration window", "expires_in_days": 3}), 201)
    assert owner.post(f"/exceptions/{exc2['id']}/review", json={"decision": "approved", "note": "self"}).status_code == 403
    cand = ok(login("releaser").post("/releases", json={}), 201)
    assert cand["counts"]["exceptions"] == 1
    ok(reviewer.post(f"/exceptions/{exc['id']}/revoke"))
    cand2 = ok(login("releaser").post("/releases", json={}), 201)
    assert cand2["counts"]["exceptions"] == 0


def test_audit_chain_detects_tampering(login):
    author = login("author")
    from .helpers import setup_taxonomy

    setup_taxonomy(author)
    owner = login("owner")
    assert ok(owner.get("/audit-logs/verify"))["ok"] is True
    from sqlalchemy import update

    from uesh_api.models import AuditLog

    with dbmod.session_factory()() as s:
        s.execute(update(AuditLog).where(AuditLog.id == 2).values(action="nothing.to.see"))
        s.commit()
    res = ok(owner.get("/audit-logs/verify"))
    assert res["ok"] is False and res["first_broken_id"] == 2
