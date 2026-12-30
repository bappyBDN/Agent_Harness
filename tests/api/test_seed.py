"""Curated seed content is authored by a disabled system account, so the owner can review it."""

from __future__ import annotations

from pathlib import Path

from uesh_api import db as dbmod
from uesh_api.seed import SEED_AUTHOR_EMAIL, ensure_seed_author, load_seeds

from .helpers import ok

REPO = Path(__file__).resolve().parents[2]


def test_owner_can_approve_curated_drafts_but_nobody_can_sign_in_as_the_seed_author(app, login):
    with dbmod.session_factory()() as s:
        author = ensure_seed_author(s)
        assert ensure_seed_author(s) == author == SEED_AUTHOR_EMAIL  # idempotent
        summary = load_seeds(s, [REPO / "seed" / "security", REPO / "seed" / "engineering"], author)
        s.commit()
    assert summary["rules"] == 91 and summary["agents"] == 5

    owner = login("owner")
    rule = ok(owner.get("/rules/SEC-SECRET-001"))
    v = rule["latest"]
    detail = ok(owner.get(f"/rules/SEC-SECRET-001/versions/{v['version']}"))
    assert detail["authored_by"]["display_name"] == "UESH curated content (system)"
    ok(owner.post(f"/rules/SEC-SECRET-001/versions/{v['version']}/submit", json={"revision": v["revision"]}))
    v = ok(owner.get("/rules/SEC-SECRET-001"))["latest"]
    r = owner.post(f"/rules/SEC-SECRET-001/versions/{v['version']}/review",
                   json={"decision": "approved", "content_hash": v["content_hash"], "note": "owner review"})
    assert r.status_code == 200, r.text
    assert ok(owner.get("/rules/SEC-SECRET-001"))["latest"]["state"] == "approved"

    agent = ok(owner.get("/agents/database-agent"))["versions"][0]
    assert agent["authored_by"]["display_name"] == "UESH curated content (system)"

    from fastapi.testclient import TestClient

    r = TestClient(app).post("/api/v1/auth/login", json={"email": SEED_AUTHOR_EMAIL, "password": "anything-at-all"})
    assert r.status_code == 401


def test_reassign_moves_only_untouched_unreviewed_seed_drafts(app, login):
    from sqlalchemy import select

    from uesh_api.models import Rule, RuleVersion, User
    from uesh_api.seed import reassign_seed_drafts

    owner = login("owner")
    with dbmod.session_factory()() as s:  # an instance bootstrapped the old way: the owner authored the seed
        load_seeds(s, [REPO / "seed" / "security"], "owner@example.test")
        s.commit()
    from uesh_api.routers.rules import EDITABLE_FIELDS

    d = ok(owner.get("/rules/SEC-CRYPTO-001/versions/1"))
    body = {f: d[f] for f in EDITABLE_FIELDS if f in d}
    ok(owner.patch("/rules/SEC-CRYPTO-001/versions/1", json={**body, "revision": d["revision"],
                                                             "rationale": "Owner edited this draft by hand."}))

    with dbmod.session_factory()() as s:
        moved = reassign_seed_drafts(s)
        s.commit()
        assert moved["rule"] > 0
        authors = dict(s.execute(select(Rule.public_id, User.email).join(RuleVersion, RuleVersion.rule_id == Rule.id)
                                 .join(User, User.id == RuleVersion.authored_by)).all())
    assert authors["SEC-SECRET-001"] == SEED_AUTHOR_EMAIL
    assert authors["SEC-CRYPTO-001"] == "owner@example.test"  # a person changed it, so it stays theirs
    assert ok(owner.get("/audit-logs", params={"action": "seed.drafts_reassigned"}))["total"] == 1


def test_audit_filter_matches_underscores_and_wildcards_literally(app, login):
    owner = login("owner")
    from uesh_api import audit

    with dbmod.session_factory()() as s:
        audit.record(s, action="rule.review_denied", entity_type="rule", entity_id="X")
        audit.record(s, action="rule.reviewXdenied", entity_type="rule", entity_id="Y")
        s.commit()
    rows = ok(owner.get("/audit-logs", params={"action": "rule.review_"}))["items"]
    assert [r["action"] for r in rows] == ["rule.review_denied"]
    assert ok(owner.get("/audit-logs", params={"action": "%"}))["total"] == 0


def test_approve_curated_approves_untouched_seed_content_and_publishes_it(app, login, settings):
    from sqlalchemy import select

    from uesh_api.models import Approval, Release
    from uesh_api.routers.rules import EDITABLE_FIELDS
    from uesh_api.seed import approve_curated
    from uesh_api.services.releases import process_pending

    with dbmod.session_factory()() as s:
        load_seeds(s, [REPO / "seed" / "security", REPO / "seed" / "engineering"], ensure_seed_author(s))
        s.commit()
    owner = login("owner")
    d = ok(owner.get("/rules/SEC-CORS-001/versions/1"))  # a person edits one draft: it must keep needing review
    ok(owner.patch("/rules/SEC-CORS-001/versions/1", json={**{f: d[f] for f in EDITABLE_FIELDS if f in d},
                                                           "revision": d["revision"], "rationale": "Edited by hand."}))
    with dbmod.session_factory()() as s:
        try:
            approve_curated(s, "author@example.test")
            raise AssertionError("a rule author must not be able to approve")
        except ValueError as exc:
            assert "owner or security_reviewer" in str(exc)
        result = approve_curated(s, "owner@example.test")
        s.commit()
    assert result["approved"]["rule"] == 90 and result["approved"]["document"] == 14
    assert any("SEC-CORS-001" in line for line in result["skipped"])
    assert any("security-web-api" in line for line in result["skipped"])  # it holds the edited rule
    assert ok(owner.get("/rules/SEC-CORS-001"))["latest"]["state"] == "draft"
    assert ok(owner.get("/agents/system-design-agent"))["versions"][0]["state"] == "approved"
    assert any(line.startswith("agent security-agent (uses packs that are not approved: security-web-api")
               for line in result["skipped"])

    process_pending(dbmod.session_factory(), settings)
    with dbmod.session_factory()() as s:
        rel = s.execute(select(Release).where(Release.release_key == result["release"])).scalar_one()
        assert rel.state == "published" and rel.created_by != rel.approvals[-1].reviewer_id
        assert s.execute(select(Approval).where(Approval.release_id == rel.id)).scalar_one().decision == "approved"
        assert len(rel.snapshot["agents"]) == 3 and len(rel.snapshot["packs"]) == 8
    with dbmod.session_factory()() as s:  # running it again changes nothing and makes no empty release
        again = approve_curated(s, "owner@example.test")
        s.commit()
    assert sum(again["approved"].values()) == 0 and again["release"] is None


def test_set_superadmin_leaves_one_active_owner(app, monkeypatch):
    from sqlalchemy import select
    from typer.testing import CliRunner

    from uesh_api import manage
    from uesh_api.models import User

    monkeypatch.setattr(manage, "_db", lambda: dbmod.session_factory()())
    with dbmod.session_factory()() as s:
        ensure_seed_author(s)
        s.commit()
    r = CliRunner().invoke(manage.app, ["set-superadmin", "--email", "Boss@Example.test"],
                           env={"UESH_SUPERADMIN_PASSWORD": "a-long-test-passphrase-1"})
    assert r.exit_code == 0, r.output
    assert "a-long-test-passphrase-1" not in r.output
    with dbmod.session_factory()() as s:
        users = {u.email: (u.status, u.role_keys) for u in s.execute(select(User)).scalars()}
    assert users.pop("boss@example.test") == ("active", ["owner"])
    assert users.pop("curated-content@uesh.system") == ("disabled", ["rule_author"])  # still authors seed content
    assert all(v == ("disabled", []) for v in users.values()), users

    from fastapi.testclient import TestClient

    client = TestClient(app)
    assert client.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": "x" * 12}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": "boss@example.test",
                                                   "password": "a-long-test-passphrase-1"}).status_code == 200
    r = CliRunner().invoke(manage.app, ["set-superadmin", "--email", "boss@example.test"],
                           env={"UESH_SUPERADMIN_PASSWORD": "short"})
    assert r.exit_code == 1 and "12 characters" in r.output


def test_changed_curated_content_becomes_a_new_version_but_local_changes_are_kept(app, login, settings, tmp_path):
    import shutil

    import yaml

    from uesh_api.seed import approve_curated
    from uesh_api.services.releases import process_pending

    seed = tmp_path / "seed"
    shutil.copytree(REPO / "seed", seed)
    roots = [seed / "security", seed / "engineering"]
    with dbmod.session_factory()() as s:
        author = ensure_seed_author(s)
        load_seeds(s, roots, author)
        approve_curated(s, "owner@example.test")
        s.commit()
        again = load_seeds(s, roots, author)  # unchanged seed: nothing new, on every restart
        s.commit()
    assert again["updated"] == 0 and again["rules"] == 0
    process_pending(dbmod.session_factory(), settings)

    owner = login("owner")  # a person takes over SEC-XSS-001: later seed changes must not touch it
    ok(owner.post("/rules/SEC-XSS-001/versions", json={"change_reason": "Our own wording"}), 201)

    path = seed / "security" / "rules.yaml"
    rules = yaml.safe_load(path.read_text(encoding="utf-8"))
    for r in rules:
        if r["public_id"] in ("SEC-SSRF-001", "SEC-XSS-001"):
            r["short_directive"] = r["short_directive"] + " Changed in a later UESH version."
    path.write_text(yaml.safe_dump(rules, sort_keys=False, allow_unicode=True), encoding="utf-8")

    with dbmod.session_factory()() as s:
        summary = load_seeds(s, roots, author)
        s.commit()
    assert summary["updated"] == 2  # SEC-SSRF-001 and the pack that holds it (security-web-api)
    assert ok(owner.get("/rules/SEC-SSRF-001"))["latest"]["version"] == 2
    xss = ok(owner.get("/rules/SEC-XSS-001"))
    assert xss["latest"]["version"] == 2 and xss["latest"]["state"] == "draft"  # the owner's draft, untouched
    detail = ok(owner.get("/rules/SEC-XSS-001/versions/2"))
    assert "Changed in a later UESH version" not in detail["short_directive"]

    with dbmod.session_factory()() as s:
        result = approve_curated(s, "owner@example.test")
        s.commit()
    assert result["approved"]["rule"] == 1 and result["approved"]["pack"] == 1 and result["release"]
    process_pending(dbmod.session_factory(), settings)
    with dbmod.session_factory()() as s:
        from sqlalchemy import select

        from uesh_api.models import Release

        rel = s.execute(select(Release).where(Release.release_key == result["release"])).scalar_one()
        assert rel.state == "published"
        ssrf = next(r for r in rel.snapshot["rules"] if r["id"] == "SEC-SSRF-001")
        assert ssrf["version"] == 2 and "Changed in a later UESH version" in ssrf["short_directive"]


def test_a_pack_a_person_resaved_unchanged_still_follows_curated_rules_but_a_changed_one_does_not(app, login, tmp_path):
    import shutil

    import yaml

    from uesh_api.seed import approve_curated

    seed = tmp_path / "seed"
    shutil.copytree(REPO / "seed", seed)
    roots = [seed / "security", seed / "engineering"]
    with dbmod.session_factory()() as s:
        author = ensure_seed_author(s)
        load_seeds(s, roots, author)
        approve_curated(s, "owner@example.test")
        s.commit()
    owner, reviewer = login("owner"), login("reviewer")

    def resave(key, drop=None):
        p = ok(owner.post(f"/packs/{key}/versions", json={"change_reason": "re-saved"}), 201)
        v = p["versions"][-1]
        items = [i for i in v["items"] if i["rule_id"] != drop]
        p = ok(owner.patch(f"/packs/{key}/versions/{v['version']}", json={
            "revision": v["revision"], "items": [{"rule_id": i["rule_id"], "version": i["version"]} for i in items]}))
        v = p["versions"][-1]
        p = ok(owner.post(f"/packs/{key}/versions/{v['version']}/submit", json={"revision": v["revision"]}))
        v = p["versions"][-1]
        ok(reviewer.post(f"/packs/{key}/versions/{v['version']}/review",
                         json={"decision": "approved", "content_hash": v["content_hash"]}))

    resave("security-web-api")  # same rules, same pins
    resave("security-baseline", drop="SEC-PATH-001")  # the owner removed a rule: their pack now

    path = seed / "security" / "rules.yaml"
    rules = yaml.safe_load(path.read_text(encoding="utf-8"))
    for r in rules:
        if r["public_id"] in ("SEC-SSRF-001", "SEC-SECRET-001"):
            r["short_directive"] += " Updated."
    path.write_text(yaml.safe_dump(rules, sort_keys=False, allow_unicode=True), encoding="utf-8")
    with dbmod.session_factory()() as s:
        summary = load_seeds(s, roots, author)
        s.commit()
    assert summary["updated"] == 3  # two rules and security-web-api; security-baseline is left alone
    web = ok(owner.get("/packs/security-web-api"))["versions"][-1]
    assert web["state"] == "draft" and {"rule_id": "SEC-SSRF-001", "version": 2} in [
        {"rule_id": i["rule_id"], "version": i["version"]} for i in web["items"]]
    assert ok(owner.get("/packs/security-baseline"))["versions"][-1]["state"] == "approved"


def test_new_curated_rules_reach_a_pack_a_person_resaved_unchanged(app, login, tmp_path):
    """Adding a rule to a shipped pack must not make a person-saved (but unchanged) pack look edited by hand."""
    import shutil

    import yaml

    from uesh_api.seed import approve_curated

    seed = tmp_path / "seed"
    shutil.copytree(REPO / "seed", seed)
    roots = [seed / "security", seed / "engineering"]
    with dbmod.session_factory()() as s:
        author = ensure_seed_author(s)
        load_seeds(s, roots, author)
        approve_curated(s, "owner@example.test")
        s.commit()
    owner, reviewer = login("owner"), login("reviewer")

    def resave(key, drop=None):
        p = ok(owner.post(f"/packs/{key}/versions", json={"change_reason": "re-saved"}), 201)
        v = p["versions"][-1]
        items = [i for i in v["items"] if i["rule_id"] != drop]
        p = ok(owner.patch(f"/packs/{key}/versions/{v['version']}", json={
            "revision": v["revision"], "items": [{"rule_id": i["rule_id"], "version": i["version"]} for i in items]}))
        v = p["versions"][-1]
        p = ok(owner.post(f"/packs/{key}/versions/{v['version']}/submit", json={"revision": v["revision"]}))
        v = p["versions"][-1]
        ok(reviewer.post(f"/packs/{key}/versions/{v['version']}/review",
                         json={"decision": "approved", "content_hash": v["content_hash"]}))

    resave("security-web-api")  # same rules, same pins
    resave("security-baseline", drop="SEC-PATH-001")  # the owner removed a rule: their pack now

    rules_path = seed / "security" / "rules.yaml"
    rules = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    template = next(r for r in rules if r["public_id"] == "SEC-HEADERS-001")
    rules.append({**template, "public_id": "SEC-TEST-900", "name": "A rule added in a later UESH version"})
    rules_path.write_text(yaml.safe_dump(rules, sort_keys=False, allow_unicode=True), encoding="utf-8")
    packs_path = seed / "security" / "packs.yaml"
    packs = yaml.safe_load(packs_path.read_text(encoding="utf-8"))
    for p in packs:
        if p["key"] in ("security-web-api", "security-baseline"):
            p["rules"].append("SEC-TEST-900")
    packs_path.write_text(yaml.safe_dump(packs, sort_keys=False, allow_unicode=True), encoding="utf-8")

    with dbmod.session_factory()() as s:
        summary = load_seeds(s, roots, author)
        s.commit()
    assert summary["rules"] == 1 and summary["updated"] == 1  # the new rule, and security-web-api only
    web = ok(owner.get("/packs/security-web-api"))["versions"][-1]
    assert web["state"] == "draft" and "SEC-TEST-900" in {i["rule_id"] for i in web["items"]}
    baseline = ok(owner.get("/packs/security-baseline"))["versions"][-1]
    assert baseline["state"] == "approved" and "SEC-TEST-900" not in {i["rule_id"] for i in baseline["items"]}
    with dbmod.session_factory()() as s:
        result = approve_curated(s, "owner@example.test")
        s.commit()
    assert result["approved"]["rule"] == 1 and result["approved"]["pack"] == 1


def test_an_approved_new_rule_still_reaches_a_resaved_pack_on_the_next_start(app, login, tmp_path):
    """The rule was approved before the pack followed it (e.g. by an older seeder): the next start adds it."""
    import shutil

    import yaml

    from uesh_api.seed import approve_curated

    seed = tmp_path / "seed"
    shutil.copytree(REPO / "seed", seed)
    roots = [seed / "security", seed / "engineering"]
    with dbmod.session_factory()() as s:
        author = ensure_seed_author(s)
        load_seeds(s, roots, author)
        approve_curated(s, "owner@example.test")
        s.commit()
    owner, reviewer = login("owner"), login("reviewer")
    p = ok(owner.post("/packs/security-web-api/versions", json={"change_reason": "re-saved"}), 201)
    v = p["versions"][-1]
    p = ok(owner.post(f"/packs/security-web-api/versions/{v['version']}/submit", json={"revision": v["revision"]}))
    v = p["versions"][-1]
    ok(reviewer.post(f"/packs/security-web-api/versions/{v['version']}/review",
                     json={"decision": "approved", "content_hash": v["content_hash"]}))

    rules_path = seed / "security" / "rules.yaml"
    rules = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    template = next(r for r in rules if r["public_id"] == "SEC-HEADERS-001")
    rules.append({**template, "public_id": "SEC-TEST-901", "name": "A rule approved before its pack followed"})
    rules_path.write_text(yaml.safe_dump(rules, sort_keys=False, allow_unicode=True), encoding="utf-8")
    with dbmod.session_factory()() as s:  # first start: the rule only (the pack list does not name it yet)
        load_seeds(s, roots, author)
        approve_curated(s, "owner@example.test")
        s.commit()
    assert ok(owner.get("/rules/SEC-TEST-901"))["latest"]["state"] == "approved"

    packs_path = seed / "security" / "packs.yaml"
    packs = yaml.safe_load(packs_path.read_text(encoding="utf-8"))
    next(p for p in packs if p["key"] == "security-web-api")["rules"].append("SEC-TEST-901")
    packs_path.write_text(yaml.safe_dump(packs, sort_keys=False, allow_unicode=True), encoding="utf-8")
    with dbmod.session_factory()() as s:
        summary = load_seeds(s, roots, author)
        s.commit()
    assert summary["updated"] == 1
    web = ok(owner.get("/packs/security-web-api"))["versions"][-1]
    assert web["state"] == "draft" and "SEC-TEST-901" in {i["rule_id"] for i in web["items"]}
