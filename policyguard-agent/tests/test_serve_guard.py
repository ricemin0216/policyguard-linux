"""HTTP-level security for pg-agent serve: bearer auth, route-bucket rate limiting, TLS."""

from __future__ import annotations

import shutil
import subprocess

import httpx
import pytest

from policyguard_agent.cli import build_parser
from policyguard_agent.config import AgentConfig
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_agent.serve_guard import ServeGuard, parse_http_route_limits, route_bucket
from policyguard_agent.tools import ToolRegistry

TOKEN = "test-token-0123456789"


def _start(tmp_path, **overrides):
    values = dict(
        engine="local",
        engine_data_dir=tmp_path / "engine",
        output_dir=tmp_path / "out",
        workers=1,
        poll_initial=0.05,
        poll_max=0.1,
        task_timeout=20,
        retries=0,
    )
    values.update(overrides)
    config = AgentConfig(**values)
    server, url, _thread = start_local_api(config, host="127.0.0.1", port=0, work_dir=tmp_path / "api")
    return server, url


def test_buckets_and_parse_route_limits():
    assert route_bucket("POST", "/api/v1/run") == "run"
    assert route_bucket("POST", "/api/v1/scan") == "scan"
    assert route_bucket("POST", "/api/v1/code/scan") == "scan"
    assert route_bucket("POST", "/api/v1/code/patches") == "generate"
    assert route_bucket("POST", "/api/v1/project/upload") == "task"
    assert route_bucket("POST", "/api/v1/task/P1/create") == "task"
    assert route_bucket("GET", "/api/v1/task/T1/status") == "read"
    assert route_bucket("GET", "/api/v1/tools") == "tools"
    assert route_bucket("POST", "/api/v1/tools/pg_health") == "tools"
    assert parse_http_route_limits("scan=20, run=10") == {"scan": 20, "run": 10}
    with pytest.raises(ValueError):
        parse_http_route_limits("nope=1")
    with pytest.raises(ValueError):
        parse_http_route_limits("run")


def test_config_validation_and_env(monkeypatch, tmp_path):
    with pytest.raises(ValueError):
        AgentConfig(http_route_limits="bad=1")
    with pytest.raises(ValueError):
        AgentConfig(http_rate_window=0)
    assert AgentConfig(serve_token="   ").serve_token is None
    monkeypatch.setenv("PG_AGENT_SERVE_TOKEN", TOKEN)
    monkeypatch.setenv("PG_AGENT_HTTP_RATE_LIMIT", "42")
    monkeypatch.setenv("PG_AGENT_HTTP_RATE_WINDOW", "30")
    monkeypatch.setenv("PG_AGENT_HTTP_ROUTE_LIMITS", "scan=5")
    monkeypatch.setenv("PG_AGENT_ENGINE_DATA", str(tmp_path / "engine"))
    config = AgentConfig.from_env()
    assert config.serve_token == TOKEN
    assert config.http_rate_limit == 42
    assert config.http_rate_window == 30.0
    assert config.http_route_limits == "scan=5"


def test_serve_guard_window_reset_with_fake_clock():
    now = {"t": 100.0}
    guard = ServeGuard(token=None, rate_limit=1, rate_window=10.0, clock=lambda: now["t"])
    assert guard.check_rate("GET", "/api/v1/tools") is None
    limited = guard.check_rate("GET", "/api/v1/tools")
    assert limited is not None
    assert limited["scope"] == "global"
    assert limited["windowSeconds"] == 10.0
    assert limited["retryAfterSeconds"] == 10.0
    now["t"] += 10.5
    assert guard.check_rate("GET", "/api/v1/tools") is None


def test_serve_bearer_auth(tmp_path):
    server, url = _start(tmp_path, serve_token=TOKEN)
    try:
        with httpx.Client(base_url=url, timeout=10.0, trust_env=False) as client:
            # /healthz stays open for probes
            assert client.get("/healthz").status_code == 200
            missing = client.get("/api/v1/tools")
            assert missing.status_code == 401
            assert "bearer" in missing.headers.get("www-authenticate", "").lower()
            assert missing.json()["message"] == "unauthorized"
            wrong = client.get("/api/v1/tools", headers={"Authorization": "Bearer wrong-token"})
            assert wrong.status_code == 401
            ok = client.get("/api/v1/tools", headers={"Authorization": f"Bearer {TOKEN}"})
            assert ok.status_code == 200
            denied_post = client.post("/api/v1/run", json={})
            assert denied_post.status_code == 401
            authed_post = client.post("/api/v1/run", json={}, headers={"Authorization": f"Bearer {TOKEN}"})
            assert authed_post.status_code == 400
    finally:
        stop_local_api(server)


def test_http_global_rate_limit(tmp_path):
    server, url = _start(tmp_path, http_rate_limit=3, http_rate_window=60.0)
    try:
        with httpx.Client(base_url=url, timeout=10.0, trust_env=False) as client:
            for _ in range(3):
                assert client.get("/api/v1/tools").status_code == 200
            limited = client.get("/api/v1/tools")
            assert limited.status_code == 429
            payload = limited.json()
            assert payload["type"] == "RateLimited"
            assert payload["scope"] == "global"
            assert payload["bucket"] == "tools"
            assert payload["limit"] == 3
            assert payload["retryAfterSeconds"] > 0
            assert int(limited.headers["retry-after"]) >= 1
            # healthz is exempt from auth and rate limiting
            assert client.get("/healthz").status_code == 200
    finally:
        stop_local_api(server)


def test_http_bucket_rate_limit(tmp_path):
    server, url = _start(tmp_path, http_rate_limit=0, http_route_limits="run=1,tools=3")
    try:
        with httpx.Client(base_url=url, timeout=10.0, trust_env=False) as client:
            first = client.post("/api/v1/run", json={})
            assert first.status_code == 400
            second = client.post("/api/v1/run", json={})
            assert second.status_code == 429
            payload = second.json()
            assert payload["bucket"] == "run"
            assert payload["scope"] == "bucket"
            assert payload["limit"] == 1
            for _ in range(3):
                assert client.get("/api/v1/tools").status_code == 200
            read_limited = client.get("/api/v1/tools")
            assert read_limited.status_code == 429
            assert read_limited.json()["bucket"] == "tools"
            assert client.get("/healthz").status_code == 200
    finally:
        stop_local_api(server)


def test_serve_tls_https(tmp_path):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl not available")
    cert = tmp_path / "tls.crt"
    key = tmp_path / "tls.key"
    proc = subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not cert.is_file():
        pytest.skip("openssl failed to create a certificate")
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    server, url, _thread = start_local_api(
        config, host="127.0.0.1", port=0, work_dir=tmp_path / "api", certfile=cert, keyfile=key
    )
    try:
        assert url.startswith("https://")
        with httpx.Client(base_url=url, timeout=10.0, verify=False, trust_env=False) as client:
            health = client.get("/healthz")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"
    finally:
        stop_local_api(server)


def test_monitor_exposes_serve_policy(tmp_path):
    config = AgentConfig(
        engine="local",
        engine_data_dir=tmp_path / "engine",
        output_dir=tmp_path / "out",
        serve_token=TOKEN,
        http_rate_limit=77,
        http_route_limits="scan=5",
    )
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        data = registry.call("pg_monitor", {"include_service": False})["data"]
        policy = data["servePolicy"]
        assert policy["authEnabled"] is True
        assert policy["rateLimit"]["globalPerWindow"] == 77
        assert policy["rateLimit"]["perBucket"] == {"scan": 5}
    finally:
        registry.close()


def test_cli_serve_security_flags():
    parser = build_parser()
    args = parser.parse_args(
        [
            "serve", "--api-token", "tok", "--http-rate-limit", "50", "--http-rate-window", "30",
            "--http-route-limits", "scan=5,run=5", "--tls-cert", "a.crt", "--tls-key", "a.key",
        ]
    )
    assert args.serve_token == "tok"
    assert args.http_rate_limit == 50
    assert args.http_rate_window == 30.0
    assert args.http_route_limits == "scan=5,run=5"
    assert args.tls_cert == "a.crt" and args.tls_key == "a.key"
