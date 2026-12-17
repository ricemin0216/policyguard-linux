import json

import pytest
from fastapi.testclient import TestClient

from app.main import app

TEST_USERNAME = "admin"
TEST_PASSWORD = "Test-Admin-Password-2026"


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def login(client, username=TEST_USERNAME, password=TEST_PASSWORD):
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200
    client.headers["X-CSRF-Token"] = response.json()["user"]["csrf_token"]
    return response.json()["user"]


def test_business_pages_and_apis_require_login(client):
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"
    assert client.get("/api/v1/strategy-types").status_code == 401
    assert client.get("/healthz").status_code == 200
    assert client.get("/login").status_code == 200


def test_login_logout_and_csrf_protection(client):
    response = client.post("/api/v1/strategy-types")
    assert response.status_code in {401, 405}
    user = login(client)
    assert user["role"] == "admin"
    assert client.get("/api/v1/strategy-types").status_code == 200
    client.headers.pop("X-CSRF-Token")
    assert client.post("/api/v1/evaluate").status_code == 403
    client.headers["X-CSRF-Token"] = user["csrf_token"]
    assert client.post("/api/v1/auth/logout").status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_admin_manages_users_and_roles(client):
    login(client)
    created = client.post("/api/v1/admin/users", json={
        "username": "analyst", "password": "Analyst-Password-2026", "role": "user",
    })
    assert created.status_code == 201
    overview = client.get("/api/v1/admin/overview")
    assert overview.status_code == 200
    assert overview.json()["users"] == 2

    with TestClient(app) as ordinary:
        login(ordinary, "analyst", "Analyst-Password-2026")
        assert ordinary.get("/api/v1/strategy-types").status_code == 200
        assert ordinary.get("/api/v1/admin/users").status_code == 403
        assert ordinary.get("/admin", follow_redirects=False).status_code == 403

    disabled = client.patch("/api/v1/admin/users/analyst", json={"enabled": False})
    assert disabled.status_code == 200
    denied = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "Analyst-Password-2026"})
    assert denied.status_code == 401
    assert client.delete("/api/v1/admin/users/analyst").status_code == 200


def test_last_admin_cannot_be_disabled_or_deleted(client):
    login(client)
    response = client.patch(f"/api/v1/admin/users/{TEST_USERNAME}", json={"enabled": False})
    assert response.status_code == 422
    assert client.delete(f"/api/v1/admin/users/{TEST_USERNAME}").status_code == 422


def test_password_is_stored_only_as_a_hash(client, tmp_path):
    login(client)
    path = tmp_path / "application-data" / "auth" / "users.json"
    stored = path.read_text(encoding="utf-8")
    assert TEST_PASSWORD not in stored
    value = json.loads(stored)
    record = value["users"][TEST_USERNAME]["password"]
    assert record["algorithm"] == "pbkdf2-sha256"
    assert record["iterations"] >= 310_000


def test_first_run_setup_creates_admin(client, tmp_path, monkeypatch):
    monkeypatch.setenv("POLICY_GUARD_DATA_DIR", str(tmp_path / "first-run"))
    response = client.post("/api/v1/auth/setup", json={
        "username": "owner", "password": "Owner-Password-2026",
    })
    assert response.status_code == 200
    assert response.json()["user"]["role"] == "admin"
    assert client.get("/").status_code == 200
    assert client.post("/api/v1/auth/setup", json={
        "username": "other", "password": "Other-Password-2026",
    }).status_code == 409
