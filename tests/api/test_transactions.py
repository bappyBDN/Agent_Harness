"""ACID guarantees the control plane relies on: database-enforced optimistic locking, atomic requests and
relational integrity (RESTRICT on history)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import StaleDataError

from uesh_api import db as dbmod
from uesh_api.models import Rule, RuleVersion, User
from uesh_api.services import lifecycle

from .helpers import SECRET_RULE, ok, setup_taxonomy


def _draft(author):
    setup_taxonomy(author)
    return ok(author.post("/rules", json=SECRET_RULE), 201)


def _version(s):
    return s.execute(select(RuleVersion).join(Rule).where(Rule.public_id == "SEC-SECRET-001")).scalar_one()


def test_concurrent_edits_cannot_silently_overwrite_each_other(login):
    _draft(login("author"))
    factory = dbmod.session_factory()
    with factory() as first, factory() as second:
        a, b = _version(first), _version(second)  # both read revision 1
        assert a.revision == b.revision == 1
        a.name = "First writer"
        lifecycle.mark_edited(a)
        first.commit()
        b.name = "Second writer"
        lifecycle.mark_edited(b)
        with pytest.raises(StaleDataError):  # UPDATE ... WHERE revision = 1 matched no row
            second.commit()
        second.rollback()
    with factory() as check:
        v = _version(check)
        assert (v.name, v.revision) == ("First writer", 2)


def test_stale_write_and_constraint_errors_are_409_not_500(app, login):
    def stale():
        raise StaleDataError("simulated")

    def constraint():
        raise IntegrityError("INSERT", {}, Exception("simulated"))

    app.add_api_route("/api/v1/__test/stale", stale, methods=["POST"])
    app.add_api_route("/api/v1/__test/constraint", constraint, methods=["POST"])
    client = TestClient(app, raise_server_exceptions=False)
    r = client.post("/api/v1/__test/stale")
    assert r.status_code == 409 and r.json()["error"]["code"] == "VERSION_CONFLICT"
    r = client.post("/api/v1/__test/constraint")
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONSTRAINT_VIOLATION"
    assert "simulated" not in r.text  # database details are never echoed


def test_referenced_history_cannot_be_deleted(login):
    _draft(login("author"))
    with dbmod.session_factory()() as s:
        author = s.execute(select(User).where(User.email == "author@example.test")).scalar_one()
        with pytest.raises(IntegrityError):  # RESTRICT: the user authored a rule and a rule version
            s.execute(delete(User).where(User.id == author.id))
            s.flush()
        s.rollback()
        with pytest.raises(IntegrityError):  # RESTRICT: a rule's versions keep it alive
            s.execute(delete(Rule).where(Rule.public_id == "SEC-SECRET-001"))
            s.flush()
        s.rollback()
        assert s.execute(select(Rule).where(Rule.public_id == "SEC-SECRET-001")).scalar_one()


def test_failed_request_leaves_no_partial_writes(login):
    author = login("author")
    setup_taxonomy(author)
    bad = {**SECRET_RULE, "public_id": "SEC-ATOMIC-001",
           "knowledge_links": [{"document_version_id": "00000000-0000-0000-0000-000000000000"}]}
    r = author.post("/rules", json=bad)
    assert r.status_code in (404, 409, 422), r.text
    assert author.get("/rules/SEC-ATOMIC-001").status_code == 404  # neither the rule nor its version was saved
