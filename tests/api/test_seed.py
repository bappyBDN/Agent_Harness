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
    assert summary["rules"] == 68 and summary["agents"] == 5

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
    assert result["approved"]["rule"] == 67 and result["approved"]["document"] == 13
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
