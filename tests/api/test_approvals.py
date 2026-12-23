"""Every review decision, whatever was reviewed, is one append-only row in a normalized `approvals` table."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import func, inspect, select, text
from sqlalchemy.exc import IntegrityError

from uesh_api import db as dbmod
from uesh_api.models import Approval, PolicyException, Release, User
from uesh_api.services.artifacts import exception_hash

from .helpers import build_approved_policy, ok

REPO = Path(__file__).resolve().parents[2]
TARGETS = ("rule_version_id", "document_version_id", "pack_version_id", "agent_version_id", "release_id",
           "exception_id")


def _review_everything(login):
    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    build_approved_policy(author, reviewer)
    cand = ok(releaser.post("/releases", json={"notes": "first"}), 201)
    ok(reviewer.post(f"/releases/{cand['id']}/review",
                     json={"decision": "approved", "snapshot_hash": cand["snapshot_hash"], "note": "looks right"}))
    exc = ok(author.post("/exceptions", json={"rule_id": "SEC-TENANT-001", "rule_version": 1, "project_key": "pilot",
                                              "reason": "Legacy endpoint scheduled for removal", "expires_in_days": 14}),
             201)
    ok(reviewer.post(f"/exceptions/{exc['id']}/review", json={"decision": "approved", "note": "two weeks only"}))
    return reviewer, cand["id"], exc["id"]


def _counts(s) -> dict[str, int]:
    return {c: s.execute(select(func.count()).select_from(Approval).where(getattr(Approval, c).is_not(None)))
            .scalar_one() for c in TARGETS}


def test_every_decision_is_one_row_bound_to_what_was_reviewed(login):
    reviewer, release_id, exc_id = _review_everything(login)

    with dbmod.session_factory()() as s:
        counts = _counts(s)
        assert counts == {"rule_version_id": 2, "document_version_id": 1, "pack_version_id": 2,
                          "agent_version_id": 1, "release_id": 1, "exception_id": 1}
        release = s.get(Release, uuid.UUID(release_id))
        assert release.reviewed_by == s.execute(select(User.id).where(User.email == "reviewer@example.test")).scalar_one()
        assert release.latest_decision.content_hash == release.snapshot_hash
        exc = s.get(PolicyException, uuid.UUID(exc_id))
        assert exc.latest_decision.content_hash == exception_hash(exc) and exc.review_note == "two weeks only"

    rel = ok(reviewer.get(f"/releases/{release_id}"))
    assert [a["decision"] for a in rel["approvals"]] == ["approved"]
    assert rel["approvals"][0]["reviewer"]["display_name"] == "Reviewer" and rel["review_note"] == "looks right"
    rule = ok(reviewer.get("/rules/SEC-SECRET-001/versions/1"))
    assert rule["approvals"][0]["content_hash"] == rule["content_hash"]
    agent = ok(reviewer.get("/agents/security-agent"))["versions"][0]
    assert agent["approvals"][0]["reviewer"]["display_name"] == "Reviewer"


@pytest.mark.parametrize("targets", [(), ("rule_version_id", "release_id")])
def test_the_database_requires_exactly_one_target(app, login, targets):
    _review_everything(login)
    with dbmod.session_factory()() as s:
        reviewer = s.execute(select(User).where(User.email == "reviewer@example.test")).scalar_one()
        existing = s.execute(select(Approval)).scalars().first()
        values = {"rule_version_id": existing.rule_version_id or s.execute(
                      select(Approval.rule_version_id).where(Approval.rule_version_id.is_not(None))).scalars().first(),
                  "release_id": s.execute(select(Release.id)).scalar_one()}
        s.add(Approval(content_hash="0" * 64, decision="approved", reviewer_id=reviewer.id, note="",
                       **{t: values[t] for t in targets}))
        with pytest.raises(IntegrityError):
            s.commit()


def test_migration_carries_every_decision_down_and_back_up(app, login, settings):
    _review_everything(login)
    with dbmod.session_factory()() as s:
        before = _counts(s)
        rule_note = s.execute(select(Approval.note).where(Approval.release_id.is_not(None))).scalar_one()
    dbmod.get_engine().dispose()

    cfg = Config(str(REPO / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO / "migrations"))
    cfg.set_main_option("sqlalchemy.url", settings.database_url)
    command.stamp(cfg, "head")
    command.downgrade(cfg, "0002")

    engine = dbmod.get_engine()
    with engine.connect() as c:
        cols = {col["name"] for col in inspect(c).get_columns("releases")}
        assert {"reviewed_by", "reviewed_at", "review_note"} <= cols
        assert c.execute(text("SELECT review_note FROM releases")).scalar_one() == rule_note
        assert c.execute(text("SELECT count(*) FROM approvals WHERE entity_type = 'rule'")).scalar_one() == 2
    engine.dispose()

    command.upgrade(cfg, "head")
    with dbmod.session_factory()() as s:
        assert _counts(s) == before  # release and exception decisions were rebuilt from the restored copies
        exc = s.execute(select(PolicyException)).scalar_one()
        assert exc.latest_decision.content_hash == exception_hash(exc)
