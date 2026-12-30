"""Admin runtime core-algorithm settings: switch to the Agent backend without restart."""

from __future__ import annotations

import copy
import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.core import agent_core
from app.core.finding_generation import generate_finding
from app.main import app

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "samples" / "vulns" / "sql_injection_query.json"
STATIC = ROOT / "app" / "static"
ENV_KEYS = (
    "POLICY_GUARD_CORE_BACKEND",
    "POLICY_GUARD_AGENT_URL",
    "POLICY_GUARD_AGENT_TOKEN",
    "POLICY_GUARD_AGENT_FALLBACK",
    "POLICY_GUARD_AGENT_TIMEOUT_SECONDS",
    "POLICY_GUARD_AGENT_ANALYZE_PATH",
)


@pytest.fixture(autouse=True)
def clean_core_env(monkeypatch):
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def client():
    test_client = TestClient(app)
    response = test_client.post("/api/v1/auth/login", json={
        "username": "admin", "password": "Test-Admin-Password-2026",
    })
    assert response.status_code == 200
    test_client.headers["X-CSRF-Token"] = response.json()["user"]["csrf_token"]
    return test_client


def _confirmed_inputs() -> tuple[dict, dict]:
    vuln = json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))
    scan = {
        "input_type": "vulnerability_json",
        "target_base_url": "https://app.example.com:443",
        "target_status": "bound",
        "vuln": vuln,
    }
    finding = {
        "finding_id": "f" * 20,
        "vuln_type": "sql_injection",
        "route": "/api/user/info",
        "method": "GET",
    }
    return scan, finding


@contextmanager
def _fake_agent(token: str | None = None,
                reply: Callable[[dict], tuple[int, dict]] | None = None) -> Iterator[dict[str, Any]]:
    captured: dict[str, Any] = {"posts": [], "gets": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def _authorized(self) -> bool:
            return token is None or self.headers.get("Authorization") == f"Bearer {token}"

        def _send(self, status: int, body: dict) -> None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            captured["gets"].append({"path": self.path, "auth": self.headers.get("Authorization")})
            if self.path == "/healthz":
                self._send(200, {"status": "ok", "service": "policyguard-agent", "engine": "local"})
                return
            if self.path == "/api/v1/strategy-types":
                if not self._authorized():
                    self._send(401, {"message": "unauthorized"})
                    return
                self._send(200, {"count": 32, "types": [], "vuln_strategy_map": {}})
                return
            self._send(404, {"message": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            captured["posts"].append({"path": self.path, "auth": self.headers.get("Authorization"), "json": payload})
            if not self._authorized():
                self._send(401, {"message": "unauthorized"})
                return
            if reply is not None:
                status, body = reply(payload)
                self._send(status, body)
                return
            self._send(404, {"message": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    captured["url"] = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield captured
    finally:
        server.shutdown()
        server.server_close()


def test_admin_core_backend_get_defaults_and_permissions(client):
    response = client.get("/api/v1/admin/core-backend")
    assert response.status_code == 200
    body = response.json()
    assert body["backend"] == "builtin" and body["enabled"] is False and body["ready"] is False
    assert body["agent_url"] == ""
    assert body["agent_token_configured"] is False
    assert body["agent_analyze_path"] == "/api/v1/analyze/policy"
    assert body["fallback"] == "builtin"
    assert body["timeout_seconds"] == 60
    assert body["sources"]["backend"] == "default"
    assert body["saved"] is False
    assert "agent_token" not in body

    assert TestClient(app).get("/api/v1/admin/core-backend").status_code == 401
    created = client.post("/api/v1/admin/users", json={
        "username": "analyst", "password": "Analyst-Password-2026", "role": "user",
    })
    assert created.status_code == 201
    with TestClient(app) as ordinary:
        login = ordinary.post("/api/v1/auth/login", json={
            "username": "analyst", "password": "Analyst-Password-2026",
        })
        assert login.status_code == 200
        ordinary.headers["X-CSRF-Token"] = login.json()["user"]["csrf_token"]
        assert ordinary.get("/api/v1/admin/core-backend").status_code == 403
        assert ordinary.put("/api/v1/admin/core-backend", json={"backend": "builtin"}).status_code == 403


def test_admin_core_backend_validation_and_persistence(client, tmp_path):
    missing_url = client.put("/api/v1/admin/core-backend", json={"backend": "agent", "agent_url": ""})
    assert missing_url.status_code == 422
    assert "Agent 服务地址" in missing_url.json()["detail"]
    for bad_url in ("ftp://127.0.0.1:27100", "http://user:pass@127.0.0.1:27100",
                    "http://127.0.0.1:27100/?x=1", "http://127.0.0.1:99999"):
        invalid = client.put("/api/v1/admin/core-backend", json={"backend": "agent", "agent_url": bad_url})
        assert invalid.status_code == 422, bad_url

    saved = client.put("/api/v1/admin/core-backend", json={
        "backend": "agent", "agent_url": "http://127.0.0.1:27100/", "fallback": "none", "timeout_seconds": 30,
    })
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["backend"] == "agent" and body["enabled"] is True and body["ready"] is True
    assert body["agent_url"] == "http://127.0.0.1:27100"
    assert body["fallback"] == "none" and body["timeout_seconds"] == 30
    assert body["sources"]["backend"] == "settings" and body["sources"]["agent_url"] == "settings"
    assert body["saved"] is True
    assert "agent_token" not in body
    settings_file = tmp_path / "application-data" / "settings" / "core_algorithm.json"
    assert settings_file.is_file()
    stored = json.loads(settings_file.read_text(encoding="utf-8"))
    assert stored["backend"] == "agent" and stored["agent_url"] == "http://127.0.0.1:27100"
    assert "agent_token" not in stored

    with_token = client.put("/api/v1/admin/core-backend", json={
        "backend": "agent", "agent_url": "http://127.0.0.1:27100", "agent_token": "secret-token-value",
    })
    assert with_token.status_code == 200
    assert with_token.json()["agent_token_configured"] is True
    assert "secret-token-value" not in with_token.text
    assert json.loads(settings_file.read_text(encoding="utf-8"))["agent_token"] == "secret-token-value"
    assert "secret-token-value" not in client.get("/api/v1/admin/core-backend").text

    both = client.put("/api/v1/admin/core-backend", json={
        "backend": "agent", "agent_url": "http://127.0.0.1:27100",
        "agent_token": "another-token", "clear_agent_token": True,
    })
    assert both.status_code == 422
    cleared = client.put("/api/v1/admin/core-backend", json={
        "backend": "agent", "agent_url": "http://127.0.0.1:27100", "clear_agent_token": True,
    })
    assert cleared.status_code == 200
    assert cleared.json()["agent_token_configured"] is False
    assert json.loads(settings_file.read_text(encoding="utf-8"))["agent_token"] == ""


def test_runtime_switch_to_agent_and_back_without_restart(client):
    scan, finding = _confirmed_inputs()
    baseline = generate_finding(scan, finding, {}, 72)
    proposal = copy.deepcopy(baseline["policy"])
    proposal["rules"][0]["note"] = "运行时切换的智能体策略"

    with _fake_agent(token="admin-ui-token", reply=lambda payload: (200, {
        "policy": proposal,
        "analysis": {"mode": "llm", "engine": "agent", "policy_source": "llm-proposal", "explanation": "管理后台启用"},
    })) as agent:
        response = client.put("/api/v1/admin/core-backend", json={
            "backend": "agent", "agent_url": agent["url"], "agent_token": "admin-ui-token",
            "fallback": "none", "timeout_seconds": 10,
        })
        assert response.status_code == 200, response.text
        item = generate_finding(scan, finding, {}, 72)
        assert item["generation_status"] == "success"
        assert item["policy"]["rules"][0]["note"] == "运行时切换的智能体策略"
        assert item["strategy_analysis"]["used"] is True
        assert item["strategy_analysis"]["mode"] == "llm"
        assert len(agent["posts"]) == 1
        assert agent["posts"][0]["path"] == "/api/v1/analyze/policy"
        assert agent["posts"][0]["auth"] == "Bearer admin-ui-token"

        generated = client.post("/api/v1/policies/generate", json={"vuln": scan["vuln"]})
        assert generated.status_code == 200, generated.text
        assert generated.json()["policy"]["rules"][0]["note"] == "运行时切换的智能体策略"

        switched_off = client.put("/api/v1/admin/core-backend", json={
            "backend": "builtin", "agent_url": agent["url"], "fallback": "builtin",
        })
        assert switched_off.status_code == 200
        assert switched_off.json()["enabled"] is False
        posts_before = len(agent["posts"])
        plain = generate_finding(scan, finding, {}, 72)
        assert plain["generation_status"] == "success"
        assert plain["policy"]["rules"][0]["note"] == baseline["policy"]["rules"][0]["note"]
        assert "strategy_analysis" not in plain
        assert len(agent["posts"]) == posts_before
        assert agent_core.enabled() is False


def test_runtime_settings_override_env_and_test_connection(client, monkeypatch):
    with _fake_agent(token="env-token") as agent:
        monkeypatch.setenv("POLICY_GUARD_CORE_BACKEND", "agent")
        monkeypatch.setenv("POLICY_GUARD_AGENT_URL", agent["url"])
        monkeypatch.setenv("POLICY_GUARD_AGENT_TOKEN", "env-token")
        monkeypatch.setenv("POLICY_GUARD_AGENT_TIMEOUT_SECONDS", "5")
        env_state = client.get("/api/v1/admin/core-backend").json()
        assert env_state["backend"] == "agent" and env_state["ready"] is True
        assert env_state["agent_token_configured"] is True
        assert env_state["sources"]["backend"] == "env" and env_state["sources"]["agent_url"] == "env"
        assert env_state["sources"]["agent_token"] == "env"
        assert env_state["timeout_seconds"] == 5
        assert env_state["saved"] is False

        cleared = client.put("/api/v1/admin/core-backend", json={
            "backend": "builtin", "agent_url": agent["url"], "clear_agent_token": True,
        })
        assert cleared.status_code == 200
        assert cleared.json()["backend"] == "builtin"
        assert cleared.json()["agent_token_configured"] is False
        assert cleared.json()["sources"]["backend"] == "settings"

        no_token = client.put("/api/v1/admin/core-backend", json={
            "backend": "agent", "agent_url": agent["url"], "fallback": "builtin", "timeout_seconds": 10,
        })
        assert no_token.status_code == 200
        assert no_token.json()["agent_token_configured"] is False
        scan, finding = _confirmed_inputs()
        fallback = generate_finding(scan, finding, {}, 72)
        assert fallback["generation_status"] == "success"
        assert fallback["strategy_analysis"]["used"] is False
        assert fallback["strategy_analysis"]["error"]["code"] == "AGENT_UNAUTHORIZED"
        assert agent["posts"][-1]["auth"] is None

        tested = client.post("/api/v1/admin/core-backend/test", json={
            "backend": "agent", "agent_url": agent["url"], "agent_token": "env-token",
        })
        assert tested.status_code == 200
        assert tested.json()["ok"] is True
        assert tested.json()["service"] == "policyguard-agent"
        assert tested.json()["engine"] == "local"
        assert tested.json()["strategy_types"] == 32
        assert agent["gets"][-1] == {"path": "/api/v1/strategy-types", "auth": "Bearer env-token"}

        wrong = client.post("/api/v1/admin/core-backend/test", json={
            "backend": "agent", "agent_url": agent["url"], "agent_token": "wrong-token",
        })
        assert wrong.status_code == 200
        assert wrong.json()["ok"] is False and wrong.json()["code"] == "AGENT_UNAUTHORIZED"

        unreachable = client.post("/api/v1/admin/core-backend/test", json={
            "backend": "agent", "agent_url": "http://127.0.0.1:9", "timeout_seconds": 1,
        })
        assert unreachable.status_code == 200
        assert unreachable.json()["ok"] is False and unreachable.json()["code"] == "AGENT_UNAVAILABLE"

        empty = client.post("/api/v1/admin/core-backend/test", json={
            "backend": "agent", "agent_url": "",
        })
        assert empty.status_code == 422


def test_admin_ui_exposes_core_algorithm_settings():
    html = (STATIC / "admin.html").read_text(encoding="utf-8")
    js = (STATIC / "admin.js").read_text(encoding="utf-8")
    css = (STATIC / "admin.css").read_text(encoding="utf-8")
    app_js = (STATIC / "app.js").read_text(encoding="utf-8")
    for token in (
        "核心算法设置", "测试连接", 'id="core-settings-form"', 'id="core-backend"', 'id="core-backend-badge"',
        'id="core-agent-url"', 'id="core-agent-token"', 'id="core-clear-token"',
        'id="core-fallback"', 'id="core-timeout"', 'id="core-save-button"',
        'id="core-test-button"', 'id="core-settings-meta"',
    ):
        assert token in html, token
    for token in (
        "/api/v1/admin/core-backend", "/api/v1/admin/core-backend/test",
        "loadCoreSettings", "renderCoreSettings", "coreSettingsPayload",
        "agent_token", "clear_agent_token", "连接成功",
    ):
        assert token in js, token
    assert ".core-settings-form" in css
    assert "管理后台 → 核心算法设置" in app_js
