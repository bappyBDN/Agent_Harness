from fastapi.testclient import TestClient

from .conftest import PASSWORD


def test_login_sets_hardened_cookies(app):
    c = TestClient(app)
    r = c.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": PASSWORD})
    assert r.status_code == 200
    cookies = r.headers.get_list("set-cookie")
    session = next(x for x in cookies if x.startswith("uesh_session="))
    assert "HttpOnly" in session and "SameSite=strict" in session and "Path=/api" in session
    assert "csrf_token" in r.json() and "password_hash" not in r.text


def test_bad_password_and_unknown_user_same_error(app):
    c = TestClient(app)
    a = c.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": "wrong-password-123"})
    b = c.post("/api/v1/auth/login", json={"email": "nobody@example.test", "password": "wrong-password-123"})
    assert a.status_code == b.status_code == 401
    assert a.json()["error"]["code"] == b.json()["error"]["code"] == "INVALID_CREDENTIALS"


def test_login_rate_limited(app):
    c = TestClient(app)
    for _ in range(5):
        c.post("/api/v1/auth/login", json={"email": "author@example.test", "password": "nope-nope-nope"})
    r = c.post("/api/v1/auth/login", json={"email": "author@example.test", "password": PASSWORD})
    assert r.status_code == 429  # throttled even with the right password


def test_password_spraying_from_one_address_is_throttled(app, settings):
    settings.login_max_attempts_per_ip = 6
    c = TestClient(app)
    for i in range(6):  # a different email each time: the per-email counter never fills
        c.post("/api/v1/auth/login", json={"email": f"guess{i}@example.test", "password": "nope-nope-nope"})
    r = c.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": PASSWORD})
    assert r.status_code == 429


def test_guessing_one_account_from_many_addresses_is_throttled(app, settings):
    settings.login_max_attempts_per_account = 4
    for i in range(4):
        c = TestClient(app, client=(f"203.0.113.{i}", 50000))
        c.post("/api/v1/auth/login", json={"email": "author@example.test", "password": "nope-nope-nope"})
    r = TestClient(app).post("/api/v1/auth/login", json={"email": "author@example.test", "password": PASSWORD})
    assert r.status_code == 429


def test_login_requires_json_content_type(app):
    c = TestClient(app)
    r = c.post("/api/v1/auth/login", content=f"email=owner@example.test&password={PASSWORD}",
               headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 422  # a cross-site form post cannot log anyone in


def test_unauthenticated_and_csrf(app, login):
    assert TestClient(app).get("/api/v1/rules").status_code == 401
    s = login("author")
    r = s.client.post("/api/v1/rule-categories", json={"key": "security.x", "name": "X"})  # no CSRF header
    assert r.status_code == 403 and r.json()["error"]["code"] == "CSRF_FAILED"
    r = s.client.post("/api/v1/rule-categories", json={"key": "security.x", "name": "X"},
                      headers={"X-CSRF-Token": "forged"})
    assert r.status_code == 403


def test_logout_revokes_session(login):
    s = login("auditor")
    assert s.get("/auth/me").status_code == 200
    assert s.post("/auth/logout").status_code == 204
    s.client.cookies.clear()
    assert s.get("/auth/me").status_code == 401


def test_role_denials_are_enforced_and_audited(login):
    auditor = login("auditor")
    r = auditor.post("/rule-categories", json={"key": "security.y", "name": "Y"})
    assert r.status_code == 403
    owner = login("owner")
    logs = owner.get("/audit-logs", params={"action": "authz.denied"}).json()["items"]
    assert logs and logs[0]["outcome"] == "denied" and logs[0]["details"]["permission"] == "rules.write"
    assert login("author").get("/users").status_code == 403


def test_owner_manages_users_and_disable_revokes(app, login):
    owner = login("owner")
    r = owner.post("/users", json={"email": "new@example.test", "display_name": "New", "password": "short",
                                   "roles": ["auditor"]})
    assert r.status_code == 422
    r = owner.post("/users", json={"email": "new@example.test", "display_name": "New",
                                   "password": "a-long-enough-passphrase", "roles": ["auditor"]})
    assert r.status_code == 201
    uid = r.json()["id"]
    new = TestClient(app)
    assert new.post("/api/v1/auth/login", json={"email": "new@example.test",
                                                "password": "a-long-enough-passphrase"}).status_code == 200
    assert owner.patch(f"/users/{uid}", json={"status": "disabled"}).status_code == 200
    assert new.get("/api/v1/auth/me").status_code == 401


def test_security_headers(app):
    r = TestClient(app).get("/api/health/live")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"


HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
HIDDEN_ROUTES = {("GET", "/api/health/live"), ("GET", "/api/health/ready"), ("GET", "/{path:path}")}


def api_operations(app) -> set[tuple[str, str]]:
    """Every (method, path) the app serves, found through public contracts only.

    FastAPI >= 0.16x no longer copies included routers' routes into `app.routes` (they stay wrapped), so walking
    `app.routes` alone silently finds nothing. The OpenAPI schema lists every documented operation with prefixes
    applied; routes hidden from the schema must be top-level and on HIDDEN_ROUTES.
    """
    from fastapi.routing import APIRoute

    from uesh_api.main import API_PREFIX
    from uesh_api.routers import auth, governance, knowledge, policy, rules

    ops = {(m.upper(), path) for path, item in app.openapi()["paths"].items() for m in item if m.upper() in HTTP_METHODS}
    hidden = {(m, r.path) for r in app.routes if isinstance(r, APIRoute) and not r.include_in_schema
              for m in r.methods - {"HEAD"}}
    assert hidden <= HIDDEN_ROUTES, f"routes hidden from the schema need review: {sorted(hidden - HIDDEN_ROUTES)}"
    declared = set()
    for module in (auth, governance, knowledge, policy, rules):
        for r in module.router.routes:
            assert r.include_in_schema, f"{r.path} is hidden from the schema, so this guard would not see it"
            declared |= {(m, API_PREFIX + r.path) for m in r.methods - {"HEAD"}}
    assert declared and declared <= ops, f"routes missing from the enumeration: {sorted(declared - ops)}"
    return ops | hidden


def test_every_api_route_requires_a_session_except_allowlist(app):
    """Guards against a new endpoint shipping without an auth dependency."""
    import re

    public = {("GET", "/api/health/live"), ("GET", "/api/health/ready"), ("POST", "/api/v1/auth/login")}
    c = TestClient(app)
    checked = 0
    for method, route_path in sorted(api_operations(app)):
        if not route_path.startswith("/api/") or (method, route_path) in public:
            continue
        path = re.sub(r"\{[^}]+\}", "00000000-0000-0000-0000-000000000000", route_path)
        r = c.request(method, path, json={})
        assert r.status_code == 401, f"{method} {route_path} returned {r.status_code} without a session"
        checked += 1
    assert checked > 60


def test_provider_postgres_urls_use_the_bundled_driver():
    from uesh_api.config import Settings

    for url in ("postgres://u:p@db:5432/uesh", "postgresql://u:p@db:5432/uesh"):
        assert Settings(database_url=url).database_url == "postgresql+psycopg://u:p@db:5432/uesh"
    assert Settings(database_url="sqlite:///x.db").database_url == "sqlite:///x.db"
