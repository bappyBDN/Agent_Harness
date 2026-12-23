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
    assert summary["rules"] == 43 and summary["agents"] == 4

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
