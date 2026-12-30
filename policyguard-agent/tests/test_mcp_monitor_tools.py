"""MCP monitoring and reporting tools: pg_monitor / pg_runs / pg_run_report."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from policyguard_agent.config import AgentConfig
from policyguard_agent.tools import ToolRegistry


@pytest.fixture
def local_registry(tmp_path):
    config = AgentConfig(
        engine="local",
        engine_data_dir=tmp_path / "engine",
        output_dir=tmp_path / "runs",
        workers=1,
        poll_initial=0.05,
        poll_max=0.1,
        task_timeout=20,
        retries=0,
    )
    reg = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        yield reg, tmp_path
    finally:
        reg.close()


def _run_batch(registry, assets, project_id: str) -> dict:
    zip_path, _ = assets
    result = registry.call(
        "pg_run",
        {
            "project_id": project_id,
            "source_path": str(zip_path),
            "workers": 1,
            "defects": [
                {"defectId": "M1", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection", "cweId": "CWE-89"},
                {"defectId": "M2", "filePath": "app.py", "lineNum": 13, "ruleName": "unsupported-demo", "cweId": "CWE-9999"},
            ],
        },
    )
    assert result["ok"] is True
    return result["data"]


def test_monitor_report_tools_are_listed(local_registry):
    registry, _ = local_registry
    names = {spec["name"] for spec in registry.specs()}
    assert {"pg_monitor", "pg_runs", "pg_run_report"} <= names


def test_pg_runs_lists_and_filters_history(local_registry, assets):
    registry, _ = local_registry
    first = _run_batch(registry, assets, "PM-A")
    _run_batch(registry, assets, "PM-B")

    runs = registry.call("pg_runs", {})
    assert runs["ok"] is True
    data = runs["data"]
    assert data["total"] == 2
    assert {item["projectId"] for item in data["runs"]} == {"PM-A", "PM-B"}
    assert all(Path(item["summaryPath"]).is_file() for item in data["runs"])
    assert first["runDir"] in {item["runDir"] for item in data["runs"]}

    filtered = registry.call("pg_runs", {"project_id": "PM-A"})
    assert filtered["ok"] is True
    assert filtered["data"]["total"] == 1
    assert filtered["data"]["runs"][0]["projectId"] == "PM-A"

    limited = registry.call("pg_runs", {"limit": 1})
    assert len(limited["data"]["runs"]) == 1
    assert limited["data"]["total"] == 2


def test_pg_run_report_groups_and_markdown(local_registry, assets):
    registry, _ = local_registry
    first = _run_batch(registry, assets, "PM-REPORT")
    second = _run_batch(registry, assets, "PM-REPORT-2")

    by_dir = registry.call("pg_run_report", {"run_dir": first["runDir"]})
    assert by_dir["ok"] is True
    report = by_dir["data"]
    assert report["projectId"] == "PM-REPORT"
    assert report["counts"]["TEMPLATE"] == 1
    assert report["counts"]["FAILED"] == 1
    assert [item["defectId"] for item in report["templates"]] == ["M1"]
    assert report["templates"][0]["missingFields"] == ["targetBaseUrl"]
    assert report["failures"][0]["defectId"] == "M2"
    assert report["failures"][0]["errorKind"] == "permanent"
    assert len(report["needsAttention"]) == 2
    assert report["packageCount"] == 1
    assert Path(report["markdownPath"]).is_file()
    assert "运行报告" in report["markdown"]

    by_id = registry.call("pg_run_report", {"run_id": first["runId"]})
    assert by_id["ok"] is True
    assert by_id["data"]["runId"] == first["runId"]
    assert by_id["data"]["runDir"] == first["runDir"]

    no_markdown = registry.call(
        "pg_run_report", {"run_dir": second["runDir"], "include_markdown": False}
    )
    assert no_markdown["ok"] is True
    assert "markdown" not in no_markdown["data"]


def test_pg_run_report_rejects_bad_input(local_registry):
    registry, tmp_path = local_registry
    neither = registry.call("pg_run_report", {})
    assert neither["ok"] is False
    missing = registry.call("pg_run_report", {"run_dir": str(tmp_path / "nope")})
    assert missing["ok"] is False
    missing_id = registry.call("pg_run_report", {"run_id": "does-not-exist"})
    assert missing_id["ok"] is False


def test_pg_monitor_snapshot_local(local_registry, assets):
    registry, tmp_path = local_registry
    _run_batch(registry, assets, "PM-MON")

    monitor = registry.call("pg_monitor", {})
    assert monitor["ok"] is True
    data = monitor["data"]
    assert data["agentVersion"]
    assert data["engine"]["mode"] == "local"
    assert data["engine"]["version"] == "0.5.7"
    assert data["service"]["available"] is True
    assert data["service"]["alive"] is True
    assert data["engineData"]["projects"] >= 1
    assert data["engineData"]["tasks"]["total"] >= 2
    assert data["engineData"]["tasks"]["byStatus"].get("SUCCESS", 0) >= 1
    assert data["engineData"]["bindings"] == []
    assert data["runs"]["total"] == 1
    assert data["runs"]["latest"]["projectId"] == "PM-MON"

    bindings = tmp_path / "engine" / "bindings.json"
    bindings.write_text(
        json.dumps({"PM-MON": {"targetBaseUrl": "https://demo.internal", "routes": {}}}),
        encoding="utf-8",
    )
    again = registry.call("pg_monitor", {})
    assert again["ok"] is True
    assert again["data"]["engineData"]["bindings"] == ["PM-MON"]

    no_probe = registry.call("pg_monitor", {"include_service": False})
    assert no_probe["ok"] is True
    assert no_probe["data"]["service"] == {"available": True}


def test_pg_monitor_remote_stub(stub, tmp_path):
    config = AgentConfig(
        base_url=stub,
        engine="remote",
        engine_data_dir=tmp_path / "engine",
        output_dir=tmp_path / "runs",
    )
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        monitor = registry.call("pg_monitor", {})
        assert monitor["ok"] is True
        data = monitor["data"]
        assert data["engine"]["mode"] == "remote"
        assert data["service"]["alive"] is True
        assert data["service"]["probeStatus"] == 404
    finally:
        registry.close()
