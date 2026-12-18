import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from src.api import auth
from src.api.routes import admin_session


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("LANCE_ADMIN_TOKEN", "test-admin-key")
    monkeypatch.setattr(auth, "_sessions", {})
    monkeypatch.setattr(auth, "_login_attempts", {})
    app = FastAPI(dependencies=[Depends(auth.require_mutation_auth)])
    app.include_router(admin_session.router, prefix="/api/admin/session")

    @app.post("/api/action")
    def action():
        return {"ok": True}

    return TestClient(app, base_url="https://testserver")


def login(client):
    return client.post("/api/admin/session", headers={
        "Authorization": "Bearer test-admin-key",
        "X-Lance-Admin-Session": "1", "Origin": "https://testserver",
    })


def test_session_survives_page_reload_and_logout_revokes(client):
    response = login(client)
    assert response.status_code == 200
    cookie = response.headers["set-cookie"]
    for flag in ("HttpOnly", "Secure", "SameSite=strict", "Max-Age=28800", "Path=/api"):
        assert flag in cookie
    assert "test-admin-key" not in cookie + response.text
    assert client.get("/api/admin/session").json() == {"authenticated": True}
    headers = {"X-Lance-Admin-Session": "1"}
    assert client.post("/api/action", headers=headers).status_code == 200
    old_cookie = client.cookies.get(auth.SESSION_COOKIE)
    assert client.delete("/api/admin/session", headers=headers).status_code == 200
    client.cookies.set(auth.SESSION_COOKIE, old_cookie)
    assert client.post("/api/action", headers=headers).status_code == 401


def test_cookie_requires_csrf_header_and_same_origin(client):
    assert login(client).status_code == 200
    assert client.post("/api/action").status_code == 403
    assert client.post("/api/action", headers={"X-Lance-Admin-Session": "1", "Origin": "https://evil.test"}).status_code == 403
    assert client.post("/api/admin/session", headers={"X-Lance-Admin-Session": "1"}).status_code == 401


def test_expiry_and_key_rotation(client, monkeypatch):
    assert login(client).status_code == 200
    original_time = auth.time.time()
    monkeypatch.setattr(auth.time, "time", lambda: original_time + auth.SESSION_TTL + 1)
    assert client.get("/api/admin/session").json() == {"authenticated": False}
    assert login(client).status_code == 200
    monkeypatch.setenv("LANCE_ADMIN_TOKEN", "rotated-key")
    assert client.post("/api/action", headers={"X-Lance-Admin-Session": "1"}).status_code == 401


def test_invalid_key_and_missing_configuration(client, monkeypatch):
    assert client.post("/api/admin/session", headers={"Authorization": "Bearer wrong", "X-Lance-Admin-Session": "1"}).status_code == 401
    assert not auth._sessions
    monkeypatch.delenv("LANCE_ADMIN_TOKEN")
    assert login(client).status_code == 503


def test_bad_bearer_does_not_fall_back_to_cookie(client):
    login(client)
    assert client.post("/api/action", headers={"Authorization": "Bearer wrong", "X-Lance-Admin-Session": "1"}).status_code == 401


def test_login_rate_limiting_blocks_after_five_failures_and_resets_after_window(client, monkeypatch):
    now = 1_700_000_000.0
    monkeypatch.setattr(auth.time, "time", lambda: now)

    bad_headers = {"Authorization": "Bearer wrong", "X-Lance-Admin-Session": "1", "Origin": "https://testserver"}
    for _ in range(5):
        r = client.post("/api/admin/session", headers=bad_headers)
        assert r.status_code == 401

    # 6th attempt must be rate-limited with 429 + Retry-After
    r_limited = client.post("/api/admin/session", headers=bad_headers)
    assert r_limited.status_code == 429
    assert int(r_limited.headers.get("Retry-After", "0")) >= 1

    # Even valid key is blocked until the sliding window expires
    assert login(client).status_code == 429

    # After window elapses, valid login succeeds and resets failure counter
    now += auth.LOGIN_RATE_LIMIT_WINDOW + 1.0
    assert login(client).status_code == 200
    assert not auth._login_attempts


def test_login_rate_limit_ignores_503_and_resets_on_success(client, monkeypatch):
    bad_headers = {"Authorization": "Bearer wrong", "X-Lance-Admin-Session": "1", "Origin": "https://testserver"}
    for _ in range(4):
        assert client.post("/api/admin/session", headers=bad_headers).status_code == 401
    # Successful login resets attempts
    assert login(client).status_code == 200
    assert not auth._login_attempts

    # 503 (unconfigured server) must NOT increment failure counter
    monkeypatch.delenv("LANCE_ADMIN_TOKEN")
    for _ in range(6):
        assert login(client).status_code == 503
    assert not auth._login_attempts
