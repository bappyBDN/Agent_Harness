import os

import pytest
from fastapi.testclient import TestClient

from uesh_api import db as dbmod
from uesh_api.config import Settings
from uesh_api.db import Base
from uesh_api.main import create_app
from uesh_api.models import User, UserRole
from uesh_api.security import CSRF_HEADER, hash_password

PASSWORD = "correct-horse-battery-9"
ROLES = {
    "owner@example.test": ["owner"],
    "author@example.test": ["rule_author"],
    "reviewer@example.test": ["security_reviewer"],
    "releaser@example.test": ["release_manager"],
    "auditor@example.test": ["auditor"],
}


@pytest.fixture
def settings(tmp_path):
    from uesh_core.signing import generate_keypair

    key_path = tmp_path / "keys" / "signing.pem"
    key_path.parent.mkdir()
    pem, pub = generate_keypair()
    key_path.write_bytes(pem)
    key_path.with_suffix(".pub").write_text(pub + "\n", encoding="utf-8")
    s = Settings(environment="test", database_url=os.environ.get("UESH_TEST_DATABASE_URL") or (
                                                                 f"sqlite:///{tmp_path / 'test.db'}"),
                 cookie_secure=False, registry_path=tmp_path / "registry", signing_key_path=key_path,
                 run_worker_in_process=False, cors_origins=["http://localhost:5173"])
    s._public_key = pub  # type: ignore[attr-defined]
    return s


@pytest.fixture
def app(settings):
    application = create_app(settings)
    from uesh_api.config import get_settings

    application.dependency_overrides[get_settings] = lambda: settings
    engine = dbmod.get_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with dbmod.session_factory()() as s:
        for email, roles in ROLES.items():
            s.add(User(email=email, display_name=email.split("@")[0].title(), password_hash=hash_password(PASSWORD),
                       roles=[UserRole(role_key=r) for r in roles]))
        s.commit()
    yield application
    engine.dispose()


class Session:
    """A logged-in test client that sends the CSRF header on unsafe requests."""

    def __init__(self, app, email):
        self.client = TestClient(app, base_url="http://testserver")
        r = self.client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        self.csrf = r.json()["csrf_token"]

    def get(self, url, **kw):
        return self.client.get("/api/v1" + url, **kw)

    def _unsafe(self, method, url, **kw):
        headers = {CSRF_HEADER: self.csrf, **kw.pop("headers", {})}
        return getattr(self.client, method)("/api/v1" + url, headers=headers, **kw)

    def post(self, url, **kw):
        return self._unsafe("post", url, **kw)

    def patch(self, url, **kw):
        return self._unsafe("patch", url, **kw)


@pytest.fixture
def login(app):
    def _login(who: str) -> Session:
        return Session(app, f"{who}@example.test")

    return _login
