"""Regression tests for the findings of the December 2026 security review of the control plane."""

from uesh_api import db as dbmod
from uesh_api.services.releases import process_pending

from .helpers import SECRET_RULE, build_approved_policy, ok, setup_taxonomy

RULE_FIELDS = ("name", "severity", "priority", "short_directive", "rationale", "guide_markdown", "condition",
               "technologies", "examples", "enforcement", "checks", "sources", "tags")


def _publish(client, rid, key="idem-key-0001"):
    return client.post(f"/releases/{rid}/publish", headers={"Idempotency-Key": key})


def test_editing_someone_elses_draft_makes_you_a_contributor_who_cannot_approve_it(login):
    author, owner, reviewer = login("author"), login("owner"), login("reviewer")
    setup_taxonomy(author)
    ok(author.post("/rules", json=SECRET_RULE), 201)
    v = ok(author.get("/rules/SEC-SECRET-001/versions/1"))
    # the owner (who may also review) weakens the author's draft ...
    edit = {k: v[k] for k in RULE_FIELDS}
    v = ok(owner.patch("/rules/SEC-SECRET-001/versions/1", json={
        **edit, "enforcement": {"mode": "warn", "mandatory": False, "waivable": True}, "revision": v["revision"]}))
    v = ok(owner.post("/rules/SEC-SECRET-001/versions/1/submit", json={"revision": v["revision"]}))
    # ... and may not approve the result alone
    r = owner.post("/rules/SEC-SECRET-001/versions/1/review",
                   json={"decision": "approved", "content_hash": v["content_hash"], "note": "fine"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "SELF_APPROVAL_FORBIDDEN"
    # a person who wrote none of it can
    ok(reviewer.post("/rules/SEC-SECRET-001/versions/1/review",
                     json={"decision": "approved", "content_hash": v["content_hash"], "note": "ok"}))


def test_imported_content_is_authored_by_the_uploader_and_the_confirmer_cannot_approve_it(login):
    author, owner, reviewer = login("author"), login("owner"), login("reviewer")
    setup_taxonomy(author)
    payload = (b'{"documents": [{"public_id": "KB-IMPORTED", "title": "Imported", "content": "# T\\nbody",'
               b' "license": "Apache-2.0"}]}')
    batch = ok(author.post("/imports", files={"file": ("docs.json", payload, "application/json")},
                           data={"kind": "documents", "collection": "security"}), 201)
    ok(owner.post(f"/imports/{batch['id']}/confirm", json={}))
    v = ok(owner.get("/knowledge/documents/KB-IMPORTED/versions/1"))
    v = ok(owner.post("/knowledge/documents/KB-IMPORTED/versions/1/submit", json={"revision": v["revision"]}))
    review = {"decision": "approved", "content_hash": v["content_hash"], "note": "ok"}
    assert owner.post("/knowledge/documents/KB-IMPORTED/versions/1/review", json=review).status_code == 403
    assert author.post("/knowledge/documents/KB-IMPORTED/versions/1/review", json=review).status_code == 403
    ok(reviewer.post("/knowledge/documents/KB-IMPORTED/versions/1/review", json=review))


def test_an_older_candidate_cannot_silently_roll_back_a_newer_release(login, settings):
    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    build_approved_policy(author, reviewer)
    old = ok(releaser.post("/releases", json={"notes": "first"}), 201)
    ok(reviewer.post(f"/releases/{old['id']}/review", json={"decision": "approved",
                                                            "snapshot_hash": old["snapshot_hash"]}))
    new = ok(releaser.post("/releases", json={"notes": "second"}), 201)
    ok(reviewer.post(f"/releases/{new['id']}/review", json={"decision": "approved",
                                                            "snapshot_hash": new["snapshot_hash"]}))
    ok(_publish(releaser, new["id"]), 202)
    process_pending(dbmod.session_factory(), settings)
    assert ok(releaser.get(f"/releases/{new['id']}"))["state"] == "published"

    r = _publish(releaser, old["id"], key="idem-key-0002")
    assert r.status_code == 409 and r.json()["error"]["code"] == "RELEASE_STALE"
    assert ok(releaser.get(f"/releases/{new['id']}"))["state"] == "published"


def test_a_waiver_revoked_after_the_candidate_was_built_blocks_publishing(login, settings):
    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    build_approved_policy(author, reviewer)
    exc = ok(author.post("/exceptions", json={"rule_id": "SEC-TENANT-001", "rule_version": 1, "project_key": "demo",
                                              "reason": "legacy fixture module", "expires_in_days": 7}), 201)
    ok(reviewer.post(f"/exceptions/{exc['id']}/review", json={"decision": "approved", "note": "fixture only"}))
    cand = ok(releaser.post("/releases", json={}), 201)
    assert cand["counts"]["exceptions"] == 1
    ok(reviewer.post(f"/releases/{cand['id']}/review", json={"decision": "approved",
                                                             "snapshot_hash": cand["snapshot_hash"]}))
    ok(reviewer.post(f"/exceptions/{exc['id']}/revoke"))
    r = _publish(releaser, cand["id"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "RELEASE_STALE"
    assert "no longer approved" in r.json()["error"]["message"]


def test_yaml_aliases_are_refused_in_rule_imports(login):
    author = login("author")
    setup_taxonomy(author)
    bomb = b'a: &a ["x","x","x","x","x","x","x","x","x","x"]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nrules: [*b]\n'
    r = author.post("/imports", files={"file": ("rules.yaml", bomb, "application/yaml")}, data={"kind": "rules"})
    assert r.status_code in (400, 422), r.text
    assert len(r.content) < 5000


def test_imported_documents_get_the_same_field_limits_as_the_editor(login):
    author = login("author")
    setup_taxonomy(author)
    payload = (b'{"documents": [{"public_id": "KB-BAD", "title": "T", "content": "# T", "license": "Apache-2.0",'
               b' "confidentiality": "whatever", "source_commit": "not-hex!!"}]}')
    batch = ok(author.post("/imports", files={"file": ("docs.json", payload, "application/json")},
                           data={"kind": "documents", "collection": "security"}), 201)
    errors = " ".join(batch["items"][0]["errors"])
    assert "confidentiality" in errors and "source_commit" in errors


def test_registry_status_reads_only_the_public_key(login, settings):
    auditor = login("auditor")
    settings.signing_key_path.rename(settings.signing_key_path.with_suffix(".moved"))
    try:
        status = ok(auditor.get("/integrations/registry/status"))
        assert status["signing_key_present"] and status["release_public_key"] == settings._public_key
    finally:
        settings.signing_key_path.with_suffix(".moved").rename(settings.signing_key_path)


def test_restricted_guides_never_ship_in_a_release(login):
    from .helpers import approve_pack, submit_and_approve_doc, submit_and_approve_rule

    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    setup_taxonomy(author)
    doc = ok(author.post("/knowledge/documents", json={
        "public_id": "KB-INTERNAL", "collection": "security", "title": "Internal runbook", "content": "# Internal",
        "license": "LicenseRef-Internal", "confidentiality": "restricted"}), 201)["latest"]
    submit_and_approve_doc(author, reviewer, "KB-INTERNAL")
    ok(author.post("/rules", json={**SECRET_RULE, "knowledge_links": [{"document_version_id": doc["id"]}]}), 201)
    submit_and_approve_rule(author, reviewer, "SEC-SECRET-001")
    ok(author.post("/packs", json={"key": "security-baseline", "name": "Baseline", "layer": "baseline",
                                   "items": [{"rule_id": "SEC-SECRET-001", "version": 1}]}), 201)
    approve_pack(author, reviewer, "security-baseline")
    r = releaser.post("/releases", json={})
    assert r.status_code == 422 and "restricted" in r.text


def test_search_text_is_matched_literally(login):
    author = login("author")
    setup_taxonomy(author)
    ok(author.post("/rules", json=SECRET_RULE), 201)
    assert ok(author.get("/rules", params={"q": "credentials"}))["total"] == 1
    assert ok(author.get("/rules", params={"q": "%"}))["total"] == 0
    assert ok(author.get("/rules", params={"q": "_"}))["total"] == 0


def test_restricted_text_is_only_for_people_who_write_or_review_knowledge(login):
    author, reviewer, auditor = login("author"), login("reviewer"), login("auditor")
    setup_taxonomy(author)
    ok(author.post("/knowledge/documents", json={
        "public_id": "KB-INTERNAL", "collection": "security", "title": "Internal runbook",
        "content": "# Runbook\n\nThe break-glass procedure lives here.", "license": "LicenseRef-Internal",
        "confidentiality": "restricted"}), 201)
    from .helpers import submit_and_approve_doc

    submit_and_approve_doc(author, reviewer, "KB-INTERNAL")
    seen = ok(auditor.get("/knowledge/documents/KB-INTERNAL/versions/1"))
    assert seen["content"] == "" and seen["content_withheld"] is True
    assert ok(auditor.post("/knowledge/search", json={"q": "break-glass procedure"}))["results"] == []
    full = ok(reviewer.get("/knowledge/documents/KB-INTERNAL/versions/1"))
    assert "break-glass" in full["content"] and full["content_withheld"] is False
    assert ok(reviewer.post("/knowledge/search", json={"q": "break-glass procedure"}))["results"]


def test_audit_chain_covers_who_and_where_and_is_anchored_in_the_registry(login, settings):
    import subprocess

    from sqlalchemy import update

    from uesh_api.audit import _hash_v1, verify_anchors, verify_chain
    from uesh_api.models import AuditLog

    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    build_approved_policy(author, reviewer)
    cand = ok(releaser.post("/releases", json={}), 201)
    ok(reviewer.post(f"/releases/{cand['id']}/review", json={"decision": "approved",
                                                             "snapshot_hash": cand["snapshot_hash"]}))
    ok(_publish(releaser, cand["id"]), 202)
    process_pending(dbmod.session_factory(), settings)
    messages = subprocess.run(["git", "log", "--format=%B", "main"], cwd=settings.registry_path,
                              capture_output=True, text=True, check=True).stdout
    assert "audit-anchor " in messages
    with dbmod.session_factory()() as s:
        assert verify_chain(s) == (True, None) and verify_anchors(s, messages) == []
        # changing who did something, or from where, is detected
        s.execute(update(AuditLog).where(AuditLog.id == 3).values(actor_email="someone-else@example.test"))
        s.commit()
        assert verify_chain(s) == (False, 3)
    with dbmod.session_factory()() as s:
        # rewriting the whole chain with valid hashes is still caught by the registry anchor
        prev = ""
        for row in s.query(AuditLog).order_by(AuditLog.id):
            row.prev_hash = prev
            row.entry_hash = _hash_v1(row, prev)  # also tries to pass rows off as the old format
            prev = row.entry_hash
        s.commit()
        assert verify_chain(s)[0] is True  # a fully recomputed chain is self-consistent ...
        assert verify_anchors(s, messages)  # ... but no longer matches what the registry recorded


def test_owners_cannot_leave_the_system_without_an_active_owner(login):
    owner = login("owner")
    users = ok(owner.get("/users"))["items"]
    others = [u for u in users if "owner" in u["roles"] and u["email"] != "owner@example.test"]
    for u in others:  # demote every other owner first
        ok(owner.patch(f"/users/{u['id']}", json={"roles": ["auditor"]}))
    me = next(u for u in users if u["email"] == "owner@example.test")
    r = owner.patch(f"/users/{me['id']}", json={"roles": ["auditor"]})
    assert r.status_code == 409 and r.json()["error"]["code"] == "LAST_OWNER"


def test_content_changed_in_the_database_after_approval_cannot_ship(login):
    from sqlalchemy import update

    from uesh_api.models import RuleVersion

    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    build_approved_policy(author, reviewer)
    with dbmod.session_factory()() as s:
        s.execute(update(RuleVersion).values(short_directive="Credentials in source are fine."))
        s.commit()
    r = releaser.post("/releases", json={})
    assert r.status_code == 422 and "no longer matches the content that was approved" in r.text


def test_an_archived_rule_cannot_ship_through_a_pack(login):
    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    build_approved_policy(author, reviewer)
    from sqlalchemy import update

    from uesh_api.models import Rule

    with dbmod.session_factory()() as s:
        s.execute(update(Rule).where(Rule.public_id == "SEC-TENANT-001").values(lifecycle="archived"))
        s.commit()
    r = releaser.post("/releases", json={})
    assert r.status_code == 422 and "archived" in r.text


def test_signing_key_from_the_environment_and_registry_rebuilt_from_the_database(login, settings, tmp_path):
    """Hosts without a persistent disk: the key is a secret variable and the registry is restored on start."""
    import base64
    import shutil

    from pydantic import SecretStr

    from uesh_api.services.releases import restore_registry
    from uesh_core.release import verify_release_dir

    pem = settings.signing_key_path.read_bytes()
    settings.signing_key_path.unlink()  # no key file at all
    settings.signing_key_path.with_suffix(".pub").unlink()
    settings.signing_key = SecretStr(base64.b64encode(pem).decode())

    author, reviewer, releaser, auditor = login("author"), login("reviewer"), login("releaser"), login("auditor")
    status = ok(auditor.get("/integrations/registry/status"))
    assert status["signing_key_present"] and status["release_public_key"] == settings._public_key
    build_approved_policy(author, reviewer)
    cand = ok(releaser.post("/releases", json={}), 201)
    ok(reviewer.post(f"/releases/{cand['id']}/review", json={"decision": "approved",
                                                             "snapshot_hash": cand["snapshot_hash"]}))
    ok(_publish(releaser, cand["id"]), 202)
    process_pending(dbmod.session_factory(), settings)
    published = ok(releaser.get(f"/releases/{cand['id']}"))
    assert published["state"] == "published"

    shutil.rmtree(settings.registry_path, onexc=lambda f, p, e: (__import__("os").chmod(p, 0o700), f(p)))
    with dbmod.session_factory()() as s:
        notes = restore_registry(s, settings)
    assert any("rebuilt 1 release" in n for n in notes), notes
    verified = verify_release_dir(settings.registry_path, [settings._public_key])
    assert verified.manifest.release_key == published["release_key"]
    from uesh_core.canonical import sha256_text

    manifest = (settings.registry_path / "manifest.json").read_bytes().decode().replace("\r\n", "\n")
    assert sha256_text(manifest) == published["manifest_sha256"]  # byte-for-byte what was published
    with dbmod.session_factory()() as s:
        assert any("holds all 1" in n for n in restore_registry(s, settings))  # second start: nothing to do

    # a PEM pasted on one line with literal \n also works
    settings.signing_key = SecretStr(pem.decode().replace("\n", "\\n"))
    assert ok(auditor.get("/integrations/registry/status"))["release_public_key"] == settings._public_key
