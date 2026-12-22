"""MCP tool permissions (scopes / allow-deny lists) and sliding-window rate limiting."""

from __future__ import annotations

import io
import json

import pytest

from policyguard_agent.config import AgentConfig
from policyguard_agent.mcp_server import McpServer
from policyguard_agent.tool_policy import (
    ALL_SCOPES,
    SCOPE_BY_TOOL,
    RateLimiter,
    ToolPolicy,
    parse_scopes,
    parse_tool_names,
    parse_tool_rate_limits,
)
from policyguard_agent.tools import TOOL_SPECS, ToolRegistry


def _config(tmp_path, **overrides):
    values = dict(
        engine="local",
        engine_data_dir=tmp_path / "engine",
        output_dir=tmp_path / "runs",
        workers=1,
        poll_initial=0.05,
        poll_max=0.1,
        task_timeout=20,
        retries=0,
    )
    values.update(overrides)
    return AgentConfig(**values)


def test_every_tool_has_a_known_scope():
    names = {spec["name"] for spec in TOOL_SPECS}
    assert names == set(SCOPE_BY_TOOL)
    assert set(SCOPE_BY_TOOL.values()) <= set(ALL_SCOPES)


def test_parse_scopes_profiles_and_lists():
    assert parse_scopes("") == ALL_SCOPES
    assert parse_scopes("readonly") == ("read",)
    assert parse_scopes("standard") == ("read", "scan", "task")
    assert parse_scopes("full") == ALL_SCOPES
    assert parse_scopes("read, task") == ("read", "task")
    with pytest.raises(ValueError):
        parse_scopes("admin")
    assert parse_tool_names("pg_health,pg_runs") == ("pg_health", "pg_runs")
    assert parse_tool_names("") == ()
    with pytest.raises(ValueError):
        parse_tool_names("pg_nope")
    assert parse_tool_rate_limits("pg_run=4, pg_scan_source=6") == {"pg_run": 4, "pg_scan_source": 6}
    with pytest.raises(ValueError):
        parse_tool_rate_limits("pg_run")
    with pytest.raises(ValueError):
        parse_tool_rate_limits("pg_nope=2")


def test_config_rejects_invalid_policy_settings(tmp_path):
    with pytest.raises(ValueError):
        _config(tmp_path, tool_scopes="everything")
    with pytest.raises(ValueError):
        _config(tmp_path, denied_tools="pg_nope")
    with pytest.raises(ValueError):
        _config(tmp_path, tool_rate_limits="pg_nope=2")
    with pytest.raises(ValueError):
        _config(tmp_path, tool_rate_window=0)


def test_config_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("PG_AGENT_TOOL_SCOPES", "readonly")
    monkeypatch.setenv("PG_AGENT_TOOL_ALLOW", "pg_health,pg_runs")
    monkeypatch.setenv("PG_AGENT_TOOL_DENY", "pg_advise")
    monkeypatch.setenv("PG_AGENT_TOOL_RATE_LIMIT", "7")
    monkeypatch.setenv("PG_AGENT_TOOL_RATE_WINDOW", "30")
    monkeypatch.setenv("PG_AGENT_TOOL_RATE_LIMITS", "pg_health=2")
    monkeypatch.setenv("PG_AGENT_ENGINE_DATA", str(tmp_path / "engine"))
    config = AgentConfig.from_env()
    assert config.tool_scopes == "readonly"
    assert config.allowed_tools == "pg_health,pg_runs"
    assert config.denied_tools == "pg_advise"
    assert config.tool_rate_limit == 7
    assert config.tool_rate_window == 30.0
    assert config.tool_rate_limits == "pg_health=2"


def test_readonly_profile_blocks_task_scan_and_llm_tools(tmp_path):
    registry = ToolRegistry(_config(tmp_path, tool_scopes="readonly"), work_dir=tmp_path / "mcp")
    try:
        assert registry.call("pg_health", {})["ok"] is True
        assert registry.call("pg_runs", {})["ok"] is True
        assert registry.call("pg_monitor", {"include_service": False})["ok"] is True
        for tool, scope in (
            ("pg_upload_project", "task"),
            ("pg_run", "task"),
            ("pg_scan_source", "scan"),
            ("pg_advise", "llm"),
            ("pg_analyze_policy", "llm"),
        ):
            result = registry.call(tool, {})
            assert result["ok"] is False, tool
            error = result["error"]
            assert error["type"] == "PermissionDenied"
            assert error["requiredScope"] == scope
            assert error["allowedScopes"] == ["read"]
            assert "read" in error["message"]
    finally:
        registry.close()


def test_allow_and_deny_lists(tmp_path):
    registry = ToolRegistry(
        _config(tmp_path, allowed_tools="pg_health,pg_monitor,pg_advise"),
        work_dir=tmp_path / "mcp1",
    )
    try:
        assert registry.call("pg_health", {})["ok"] is True
        denied = registry.call("pg_runs", {})
        assert denied["ok"] is False
        assert denied["error"]["type"] == "PermissionDenied"
        assert denied["error"]["reason"] == "not_allowlisted"
    finally:
        registry.close()

    registry = ToolRegistry(_config(tmp_path, denied_tools="pg_health,pg_advise"), work_dir=tmp_path / "mcp2")
    try:
        denied = registry.call("pg_health", {})
        assert denied["ok"] is False and denied["error"]["reason"] == "denied"
        assert registry.call("pg_monitor", {"include_service": False})["ok"] is True
    finally:
        registry.close()

    registry = ToolRegistry(
        _config(tmp_path, allowed_tools="pg_health", denied_tools="pg_health"),
        work_dir=tmp_path / "mcp3",
    )
    try:
        assert registry.call("pg_health", {})["error"]["reason"] == "denied"
    finally:
        registry.close()


def test_global_rate_limit_and_window_reset(tmp_path):
    now = {"t": 1000.0}
    limiter = RateLimiter(limit=2, window=10.0, clock=lambda: now["t"])
    policy = ToolPolicy(scopes=ALL_SCOPES, limiter=limiter)
    registry = ToolRegistry(_config(tmp_path), work_dir=tmp_path / "mcp", policy=policy)
    try:
        assert registry.call("pg_health", {})["ok"] is True
        assert registry.call("pg_health", {})["ok"] is True
        limited = registry.call("pg_health", {})
        assert limited["ok"] is False
        error = limited["error"]
        assert error["type"] == "RateLimited"
        assert error["scope"] == "global"
        assert error["limit"] == 2
        assert error["windowSeconds"] == 10.0
        assert error["retryAfterSeconds"] == 10.0
        now["t"] += 10.5
        assert registry.call("pg_health", {})["ok"] is True
    finally:
        registry.close()


def test_per_tool_limit_is_independent(tmp_path):
    now = {"t": 500.0}
    limiter = RateLimiter(limit=0, window=60.0, per_tool={"pg_health": 2}, clock=lambda: now["t"])
    policy = ToolPolicy(scopes=ALL_SCOPES, limiter=limiter)
    registry = ToolRegistry(_config(tmp_path), work_dir=tmp_path / "mcp", policy=policy)
    try:
        assert registry.call("pg_health", {})["ok"] is True
        assert registry.call("pg_health", {})["ok"] is True
        limited = registry.call("pg_health", {})
        assert limited["ok"] is False
        assert limited["error"]["type"] == "RateLimited"
        assert limited["error"]["scope"] == "tool"
        assert limited["error"]["limit"] == 2
        assert registry.call("pg_monitor", {"include_service": False})["ok"] is True
        now["t"] += 60.5
        assert registry.call("pg_health", {})["ok"] is True
    finally:
        registry.close()


def test_permission_and_rate_limit_through_mcp_server(tmp_path):
    config = _config(tmp_path, tool_scopes="readonly", tool_rate_limit=3, tool_rate_window=60.0)
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    out = io.StringIO()
    server = McpServer(registry, stdout=out)
    try:
        server.handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "pg_upload_project",
                    "arguments": {"project_id": "P", "zip_path": "x.zip"},
                },
            }
        )
        denied = json.loads(out.getvalue().splitlines()[-1])["result"]
        assert denied["isError"] is True
        assert denied["structuredContent"]["error"]["type"] == "PermissionDenied"

        out.truncate(0)
        out.seek(0)
        for index in range(4):
            server.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 10 + index,
                    "method": "tools/call",
                    "params": {"name": "pg_health", "arguments": {}},
                }
            )
        results = [
            json.loads(line)["result"]["structuredContent"]
            for line in out.getvalue().splitlines()
            if line.strip()
        ]
        assert [item["ok"] for item in results] == [True, True, True, False]
        assert results[3]["error"]["type"] == "RateLimited"
    finally:
        registry.close()


def test_monitor_exposes_tool_policy(tmp_path):
    registry = ToolRegistry(
        _config(tmp_path, tool_scopes="readonly", tool_rate_limit=5, tool_rate_limits="pg_health=2"),
        work_dir=tmp_path / "mcp",
    )
    try:
        data = registry.call("pg_monitor", {"include_service": False})["data"]
        policy = data["toolPolicy"]
        assert policy["scopes"] == ["read"]
        assert policy["rateLimit"]["globalPerWindow"] == 5
        assert policy["rateLimit"]["windowSeconds"] == 60.0
        assert policy["rateLimit"]["perTool"] == {"pg_health": 2}
        assert registry.policy_summary() == policy
    finally:
        registry.close()
