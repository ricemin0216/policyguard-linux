"""Stateless HTTP MCP endpoint (POST /mcp, JSON-RPC 2.0) on pg-agent serve."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx

from policyguard_agent.config import AgentConfig
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_agent.serve_guard import route_bucket


@contextmanager
def _server(tmp_path: Path, *, work_dir: Path | None = None, **overrides: Any) -> Iterator[httpx.Client]:
    values: dict[str, Any] = {
        "engine": "local",
        "engine_data_dir": tmp_path / "engine",
        "output_dir": tmp_path / "out",
        "workers": 1,
        "poll_initial": 0.05,
        "poll_max": 0.1,
        "task_timeout": 10,
        "retries": 0,
    }
    values.update(overrides)
    config = AgentConfig(**values)
    server, url, _thread = start_local_api(
        config, host="127.0.0.1", port=0, work_dir=work_dir or (tmp_path / "api"),
    )
    try:
        with httpx.Client(base_url=url, timeout=30.0, trust_env=False) as client:
            yield client
    finally:
        stop_local_api(server)


def test_mcp_http_initialize_list_call_notification_and_alias(tmp_path):
    with _server(tmp_path) as client:
        init = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init.status_code == 200
        assert init.headers["content-type"].startswith("application/json")
        body = init.json()
        assert body["jsonrpc"] == "2.0"
        assert body["id"] == 1
        assert body["result"]["protocolVersion"] == "2024-11-05"
        assert body["result"]["serverInfo"]["name"] == "policyguard-agent"

        listing = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {tool["name"] for tool in listing.json()["result"]["tools"]}
        assert len(names) == 21
        assert "pg_analyze_policy" in names

        call = client.post("/mcp", json={
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "pg_strategy_types", "arguments": {}},
        })
        result = call.json()["result"]
        assert result["isError"] is False
        assert result["structuredContent"]["ok"] is True
        data = result["structuredContent"]["data"]
        assert "types" in data and "vuln_strategy_map" in data

        note = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert note.status_code == 202
        assert note.content == b""

        alias = client.post("/api/v1/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "ping"})
        assert alias.status_code == 200
        assert alias.json()["result"] == {}

        missing_name = client.post("/mcp", json={
            "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"arguments": {}},
        })
        assert missing_name.json()["error"]["code"] == -32602
        bad_json = client.post("/mcp", content=b"{not-json", headers={"Content-Type": "application/json"})
        assert bad_json.status_code == 400


def test_mcp_http_batch_errors_and_get_method(tmp_path):
    with _server(tmp_path) as client:
        batch = client.post("/mcp", json=[
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/cancelled"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ])
        assert batch.status_code == 200
        responses = batch.json()
        assert [item["id"] for item in responses] == [1, 2]
        assert len(responses[1]["result"]["tools"]) == 21

        notifications = client.post("/mcp", json=[{"jsonrpc": "2.0", "method": "notifications/initialized"}])
        assert notifications.status_code == 202
        assert notifications.content == b""

        empty_batch = client.post("/mcp", json=[])
        assert empty_batch.status_code == 400
        bad_type = client.post("/mcp", json="nope")
        assert bad_type.status_code == 400

        unknown = client.post("/mcp", json={"jsonrpc": "2.0", "id": 9, "method": "nope"})
        assert unknown.status_code == 200
        assert unknown.json()["error"]["code"] == -32601

        invalid_item = client.post("/mcp", json=["not-a-request"])
        assert invalid_item.status_code == 200
        assert invalid_item.json()[0]["error"]["code"] == -32600

        get_response = client.get("/mcp")
        assert get_response.status_code == 405
        assert get_response.headers.get("allow") == "POST"
        assert "POST" in get_response.json()["message"]


def test_mcp_http_sse_response_and_content_negotiation(tmp_path):
    with _server(tmp_path) as client:
        headers = {"Accept": "text/event-stream"}
        response = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 11, "method": "ping"})
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert response.headers.get("cache-control") == "no-cache"
        lines = response.text.splitlines()
        assert lines[0] == "event: message"
        assert lines[1].startswith("data: ")
        payload = json.loads(lines[1][len("data: "):])
        assert payload == {"jsonrpc": "2.0", "id": 11, "result": {}}

        batch = client.post("/mcp", headers=headers, json=[
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ])
        assert batch.status_code == 200
        events = [block for block in batch.text.split("\n\n") if block.strip()]
        assert len(events) == 2
        assert all(block.startswith("event: message\ndata: ") for block in events)
        ids = [json.loads(block.split("data: ", 1)[1])["id"] for block in events]
        assert ids == [1, 2]

        both = client.post(
            "/mcp", headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 12, "method": "ping"},
        )
        assert both.status_code == 200
        assert both.headers["content-type"].startswith("application/json")
        assert both.json()["result"] == {}

        notification = client.post(
            "/mcp", headers=headers,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert notification.status_code == 202
        assert notification.content == b""

        call = client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": {"name": "pg_strategy_types", "arguments": {}},
        })
        assert call.status_code == 200
        event = call.text.strip().split("\n")
        tool_result = json.loads(event[1][len("data: "):])["result"]
        assert tool_result["isError"] is False
        assert tool_result["structuredContent"]["ok"] is True


def test_mcp_http_route_bucket_auth_and_rate_limit(tmp_path):
    assert route_bucket("POST", "/mcp") == "tools"
    assert route_bucket("POST", "/api/v1/mcp") == "tools"
    assert route_bucket("GET", "/mcp") == "tools"
    with _server(tmp_path, serve_token="mcp-secret") as client:
        denied = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert denied.status_code == 401
        allowed = client.post(
            "/mcp", headers={"Authorization": "Bearer mcp-secret"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert allowed.status_code == 200
        assert allowed.json()["result"] == {}
    with _server(tmp_path, http_route_limits="tools=1") as client:
        first = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert first.status_code == 200
        limited = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert limited.status_code == 429
        assert limited.json()["bucket"] == "tools"


def test_mcp_http_respects_path_sandbox(tmp_path):
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()

    def call(client: httpx.Client, out_path: str) -> dict[str, Any]:
        response = client.post("/mcp", json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "pg_plan_binding",
                "arguments": {
                    "project_id": "P1", "target_base_url": "https://demo.internal",
                    "out_path": out_path,
                },
            },
        })
        return response.json()["result"]

    with _server(
        tmp_path,
        work_dir=allowed / "api",
        allowed_roots=str(allowed),
        output_dir=allowed / "out",
        engine_data_dir=allowed / "engine",
    ) as client:
        ok = call(client, str(allowed / "ok.json"))
        assert ok["isError"] is False
        assert ok["structuredContent"]["ok"] is True
        assert (allowed / "ok.json").is_file()
        denied = call(client, str(outside / "bad.json"))
        assert denied["isError"] is True
        assert denied["structuredContent"]["error"]["code"] == "PATH_NOT_ALLOWED"
        assert not (outside / "bad.json").exists()
