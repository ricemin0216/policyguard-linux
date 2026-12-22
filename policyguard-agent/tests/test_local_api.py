"""Local HTTP API (pg-agent serve): drop-in integration routes + convenience endpoints."""

from __future__ import annotations

import io
import zipfile

import httpx
import pytest

from policyguard_agent.cli import build_parser
from policyguard_agent.config import AgentConfig
from policyguard_agent.demo import build_demo_assets
from policyguard_agent.local_api import start_local_api, stop_local_api


@pytest.fixture
def api(tmp_path):
    config = AgentConfig(
        engine="local",
        engine_data_dir=tmp_path / "engine",
        output_dir=tmp_path / "out",
        workers=2,
        poll_initial=0.05,
        poll_max=0.1,
        task_timeout=20,
        retries=0,
    )
    server, url, _thread = start_local_api(config, host="127.0.0.1", port=0, work_dir=tmp_path / "api")
    try:
        with httpx.Client(base_url=url, timeout=30.0, trust_env=False) as client:
            yield url, client, tmp_path
    finally:
        stop_local_api(server)


def _wait_status(client, task_id, attempts=200):
    for _ in range(attempts):
        response = client.get(f"/api/v1/task/{task_id}/status")
        assert response.status_code == 200
        if response.json()["status"] in ("SUCCESS", "FAILED", "CANCELED"):
            return response.json()
        import time

        time.sleep(0.05)
    raise AssertionError("task did not finish")


def test_healthz_reports_local_engine(api):
    _url, client, _tmp = api
    response = client.get("/healthz")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["alive"] is True
    assert data["engine"] == "local"
    assert data["engineVersion"] == "0.5.7"
    assert data["service"] == "policyguard-agent"
    assert data["instanceId"] == ""
    scheduler = data["scanScheduler"]
    assert scheduler["maxConcurrency"] >= 1
    assert scheduler["autoJobs"] >= 1
    assert scheduler["active"] == 0 and scheduler["waiting"] == 0


def test_five_integration_routes_end_to_end(api):
    _url, client, _tmp = api
    zip_path, defects_path = build_demo_assets(_tmp / "assets")
    with open(zip_path, "rb") as handle:
        upload = client.post(
            "/api/v1/project/upload",
            data={"externalProjectId": "PA"},
            files={"file": ("source.zip", handle, "application/zip")},
        )
    assert upload.status_code == 200
    assert upload.json() == {"projectId": "PA"}

    defect = {
        "defectId": "D-API-001",
        "filePath": "app.py",
        "lineNum": 13,
        "ruleName": "sql_injection",
        "cweId": "CWE-89",
    }
    created = client.post("/api/v1/task/PA/create", json=defect)
    assert created.status_code == 200
    task_id = created.json()["taskId"]

    status = _wait_status(client, task_id)
    assert status["status"] == "SUCCESS"
    assert status["data"]["generationStatus"] == "TEMPLATE"
    assert status["data"]["missingFields"] == ["targetBaseUrl"]

    package = client.get(f"/api/v1/task/{task_id}/package")
    assert package.status_code == 200
    with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
        names = set(archive.namelist())
        assert {"配置包清单.json", "防护策略.json", "防护报告.md"} <= names

    finished_cancel = client.post(f"/api/v1/task/{task_id}/cancel")
    assert finished_cancel.status_code == 409
    assert "message" in finished_cancel.json()

    missing = client.get("/api/v1/task/T00000000000000000000000000000000/status")
    assert missing.status_code == 404


def test_run_endpoint_one_shot(api):
    _url, client, _tmp = api
    zip_path, defects_path = build_demo_assets(_tmp / "assets")
    with open(zip_path, "rb") as source, open(defects_path, "rb") as defects:
        response = client.post(
            "/api/v1/run",
            data={"project_id": "P-RUN", "workers": "2"},
            files={
                "source": ("source.zip", source, "application/zip"),
                "defects": ("defects.json", defects, "application/json"),
            },
        )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["ok"] is True
    assert data["projectId"] == "P-RUN"
    assert data["counts"]["total"] == 5
    assert data["counts"]["TEMPLATE"] == 4
    assert data["counts"]["FAILED"] == 1
    assert data["config"]["engine"] == "local"
    from pathlib import Path

    assert Path(data["summaryPath"]).is_file()


def test_tools_routes_expose_registry(api):
    _url, client, _tmp = api
    listing = client.get("/api/v1/tools")
    assert listing.status_code == 200
    names = {tool["name"] for tool in listing.json()["tools"]}
    assert {"pg_health", "pg_upload_project", "pg_inspect_package", "pg_advise", "pg_scan_source"} <= names

    health = client.post("/api/v1/tools/pg_health", json={})
    assert health.status_code == 200
    payload = health.json()
    assert payload["ok"] is True
    assert payload["data"]["engine"] == "local"

    unknown = client.post("/api/v1/tools/pg_nope", json={})
    assert unknown.status_code == 200
    assert unknown.json()["ok"] is False


def test_unknown_route_and_bad_upload(api):
    _url, client, _tmp = api
    assert client.get("/nope").status_code == 404
    assert client.post("/api/v1/project/upload", json={}).status_code == 400
    assert client.post("/api/v1/run", json={}).status_code == 400


def test_serve_parser_defaults():
    parser = build_parser()
    args = parser.parse_args(["serve"])
    assert args.command == "serve"
    assert args.host == "127.0.0.1"
    assert args.port == 27100
    assert args.engine is None

def test_request_id_header_is_echoed(api):
    _url, client, _tmp = api
    response = client.get("/healthz", headers={"X-Request-Id": "req-123"})
    assert response.status_code == 200
    assert response.headers.get("x-request-id") == "req-123"


def test_instance_id_from_env(monkeypatch):
    from policyguard_agent.config import AgentConfig

    monkeypatch.setenv("PG_AGENT_INSTANCE_ID", "agent-a")
    assert AgentConfig.from_env().instance_id == "agent-a"
