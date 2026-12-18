import json

import httpx
import pytest

from policyguard_agent.cli import main
from policyguard_agent.config import AgentConfig
from policyguard_agent.evaluation import evaluate_samples, strategy_types
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_agent.serve_guard import route_bucket
from policyguard_agent.tools import ToolRegistry
from policyguard_engine.core.evaluator import run_evaluation


def test_evaluation_summary():
    result = evaluate_samples(summary_only=True)
    generation = result["generation"]
    checks = result["checks"]
    assert generation["total"] == 131
    assert generation["success"] == 131
    assert generation["rate"] == 1.0
    assert checks["total"] == 113
    assert checks["correct"] == 113
    assert checks["accuracy"] == 1.0
    assert result["strategy_type_coverage"] == "8/8"
    assert "details" not in generation
    assert "details" not in checks
    for key in ("version", "evaluated_at_utc", "metric_scope", "generation_rate", "check_accuracy"):
        assert key in result


def test_evaluation_full_details():
    result = evaluate_samples()
    assert len(result["generation"]["details"]) == 131
    assert len(result["checks"]["details"]) == 113


def test_evaluation_missing_samples_dir(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_evaluation(tmp_path / "missing")


def test_strategy_types_payload():
    data = strategy_types()
    assert data["count"] == 8
    assert set(data["types"]) == {
        "block_ip", "block_uri", "param_validate", "header_validate",
        "rate_limit", "rasp_hook", "response_filter", "allowlist",
    }
    assert "sql_injection" in data["vuln_strategy_map"]
    assert "allowlist" in data["vuln_strategy_map"]["unauthorized_access"]
    assert route_bucket("GET", "/api/v1/strategy-types") == "read"
    assert route_bucket("POST", "/api/v1/evaluate") == "generate"


def test_mcp_tools_evaluate_and_strategy_types(tmp_path):
    registry = ToolRegistry(AgentConfig(), work_dir=tmp_path / "mcp")
    try:
        names = {spec["name"] for spec in registry.specs()}
        assert {"pg_evaluate", "pg_strategy_types"} <= names
        types_result = registry.call("pg_strategy_types", {})
        assert types_result["ok"] is True
        assert types_result["data"]["count"] == 8
        result = registry.call("pg_evaluate", {"summary_only": True})
        assert result["ok"] is True
        data = result["data"]
        assert data["generation"]["total"] == 131
        assert data["generation"]["success"] == 131
        assert data["checks"]["total"] == 113
        assert data["checks"]["correct"] == 113
        assert "details" not in data["generation"]
    finally:
        registry.close()


def test_local_api_evaluate_and_strategy_types(tmp_path):
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    server, url, _thread = start_local_api(config, host="127.0.0.1", port=0, work_dir=tmp_path / "api")
    try:
        with httpx.Client(base_url=url, timeout=60.0, trust_env=False) as client:
            types_response = client.get("/api/v1/strategy-types")
            assert types_response.status_code == 200
            assert types_response.json()["count"] == 8
            response = client.post("/api/v1/evaluate")
            assert response.status_code == 200, response.text
            data = response.json()
            assert data["generation"]["total"] == 131
            assert data["generation"]["success"] == 131
            assert data["checks"]["total"] == 113
            assert data["checks"]["correct"] == 113
            assert data["strategy_type_coverage"] == "8/8"
    finally:
        stop_local_api(server)


def test_cli_evaluate_and_strategy_types(capsys):
    assert main(["strategy-types"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 8
    assert main(["evaluate", "--summary-only"]) == 0
    text = capsys.readouterr().out
    assert "131/131" in text and "113/113" in text and "8/8" in text
    assert main(["evaluate", "--summary-only", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["generation"]["total"] == 131
    assert payload["checks"]["total"] == 113
    assert "details" not in payload["generation"]
