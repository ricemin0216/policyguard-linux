import io
import json
import time

from policyguard_agent.config import AgentConfig
from policyguard_agent.mcp_server import McpServer
from policyguard_agent.tools import ToolRegistry


def _server(stub, tmp_path):
    config = AgentConfig(base_url=stub, timeout=5)
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    out = io.StringIO()
    return McpServer(registry, stdout=out), out, registry


def _last(out):
    lines = [line for line in out.getvalue().splitlines() if line.strip()]
    return json.loads(lines[-1])


def test_initialize_and_tools_list(stub, tmp_path):
    server, out, registry = _server(stub, tmp_path)
    try:
        server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        init = _last(out)
        assert init["result"]["protocolVersion"] == "2024-11-05"

        server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listing = _last(out)
        names = {tool["name"] for tool in listing["result"]["tools"]}
        assert {"pg_health", "pg_upload_project", "pg_create_task", "pg_download_package", "pg_advise"} <= names
    finally:
        registry.close()


def test_unknown_tool_is_error(stub, tmp_path):
    server, out, registry = _server(stub, tmp_path)
    try:
        server.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nope"}})
        result = _last(out)["result"]
        assert result["isError"] is True
    finally:
        registry.close()


def test_mcp_full_flow(stub, assets, tmp_path):
    zip_path, _ = assets
    server, out, registry = _server(stub, tmp_path)
    try:
        server.handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "pg_upload_project",
                    "arguments": {"project_id": "PM", "zip_path": str(zip_path)},
                },
            }
        )
        assert _last(out)["result"]["structuredContent"]["ok"] is True

        server.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "pg_create_task",
                    "arguments": {
                        "project_id": "PM",
                        "defect": {
                            "defectId": "D1",
                            "filePath": "app.py",
                            "lineNum": 13,
                            "ruleName": "sql_injection",
                            "cweId": "CWE-89",
                        },
                    },
                },
            }
        )
        created = _last(out)["result"]["structuredContent"]
        task_id = created["data"]["taskId"]

        deadline = time.monotonic() + 3
        state = None
        while time.monotonic() < deadline:
            server.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "pg_task_status", "arguments": {"task_id": task_id}},
                }
            )
            state = _last(out)["result"]["structuredContent"]["data"]["status"]
            if state == "SUCCESS":
                break
            time.sleep(0.05)
        assert state == "SUCCESS"

        server.handle(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "pg_download_package", "arguments": {"task_id": task_id}},
            }
        )
        download = _last(out)["result"]["structuredContent"]
        assert download["ok"] is True
        assert download["data"]["package"]["fileCount"] >= 3
    finally:
        registry.close()
