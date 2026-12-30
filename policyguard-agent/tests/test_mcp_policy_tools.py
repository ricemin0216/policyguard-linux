"""MCP tools for batch orchestration and policy generation/validation/rendering."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from policyguard_agent.config import AgentConfig
from policyguard_agent.tools import ToolRegistry

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "tests" / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"


def _vuln() -> dict:
    return json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))


def _conflicting_existing_rule() -> dict:
    return {
        "rule_id": "existing-allow-uri",
        "type": "block_uri",
        "conditions": [{"field": "uri", "op": "regex", "value": "^/api/user/info(/.*)?$"}],
        "action": "allow",
        "priority": 20,
        "ttl_hours": 72,
        "products": ["waf"],
    }


@pytest.fixture
def registry(tmp_path):
    config = AgentConfig(
        engine="local",
        engine_data_dir=tmp_path / "engine",
        output_dir=tmp_path / "runs",
        poll_initial=0.05,
        poll_max=0.1,
        task_timeout=20,
        retries=0,
    )
    reg = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        yield reg
    finally:
        reg.close()


def test_policy_tools_are_listed(registry):
    names = {spec["name"] for spec in registry.specs()}
    assert {"pg_run", "pg_generate_policy", "pg_validate_policy", "pg_render_policy"} <= names


def test_pg_generate_policy_from_dict_and_file(registry):
    result = registry.call("pg_generate_policy", {"vuln": _vuln(), "ttl_hours": 48})
    assert result["ok"] is True
    data = result["data"]
    assert data["policy"]["vuln_type"] == "sql_injection"
    assert data["policy"]["rules"]
    assert data["policy"]["ttl_hours"] == 48
    assert all(rule["ttl_hours"] == 48 for rule in data["policy"]["rules"])
    assert data["integrityPassed"] is True and data["conflictFree"] is True
    assert set(data["rendered"]) == {"abstract", "modsecurity", "openrasp", "apisix"}
    assert "SecRule" in data["rendered"]["modsecurity"]

    from_file = registry.call("pg_generate_policy", {"vuln_path": str(VULN_SAMPLE)})
    assert from_file["ok"] is True
    assert from_file["data"]["policy"]["vuln_id"] == "VULN-2026-0001"

    missing = registry.call("pg_generate_policy", {})
    assert missing["ok"] is False


def test_pg_generate_policy_targets_and_existing_rules(registry):
    subset = registry.call("pg_generate_policy", {"vuln": _vuln(), "targets": ["modsecurity", "apisix"]})
    assert subset["ok"] is True
    assert set(subset["data"]["rendered"]) == {"modsecurity", "apisix"}

    explicit_all = registry.call("pg_generate_policy", {"vuln": _vuln(), "targets": ["all"], "ttl_hours": 24})
    assert explicit_all["ok"] is True
    assert set(explicit_all["data"]["rendered"]) == {"abstract", "modsecurity", "openrasp", "apisix"}
    assert explicit_all["data"]["policy"]["ttl_hours"] == 24
    assert all(rule["ttl_hours"] == 24 for rule in explicit_all["data"]["policy"]["rules"])
    assert explicit_all["data"]["integrityPassed"] is True

    conflict = registry.call(
        "pg_generate_policy", {"vuln": _vuln(), "existing_rules": [_conflicting_existing_rule()]}
    )
    assert conflict["ok"] is True
    data = conflict["data"]
    assert data["conflictFree"] is False
    assert [c["code"] for c in data["validation"]["conflict_issues"]] == ["CONTRADICT"]
    assert set(data["rendered"]) == {"abstract", "modsecurity", "openrasp", "apisix"}

    assert registry.call("pg_generate_policy", {"vuln": _vuln(), "targets": []})["ok"] is False
    assert registry.call("pg_generate_policy", {"vuln": _vuln(), "targets": ["nope"]})["ok"] is False
    assert registry.call("pg_generate_policy", {"vuln": _vuln(), "ttl_hours": 0})["ok"] is False
    assert registry.call("pg_generate_policy", {"vuln": _vuln(), "existing_rules": "nope"})["ok"] is False


def test_pg_validate_and_render_policy_roundtrip(registry):
    generated = registry.call("pg_generate_policy", {"vuln": _vuln()})
    policy = generated["data"]["policy"]

    validated = registry.call("pg_validate_policy", {"policy": policy, "vuln": _vuln()})
    assert validated["ok"] is True
    assert validated["data"]["integrity_passed"] is True
    assert validated["data"]["conflict_free"] is True
    assert validated["data"]["policy_id"] == policy["policy_id"]

    validated_from_path = registry.call(
        "pg_validate_policy", {"policy": policy, "vuln_path": str(VULN_SAMPLE)}
    )
    assert validated_from_path["ok"] is True
    assert validated_from_path["data"] == validated["data"]

    conflicted = registry.call(
        "pg_validate_policy", {"policy": policy, "existing_rules": [_conflicting_existing_rule()]}
    )
    assert conflicted["ok"] is True
    assert conflicted["data"]["conflict_free"] is False
    assert conflicted["data"]["conflict_issues"][0]["code"] == "CONTRADICT"

    bad_rules = registry.call("pg_validate_policy", {"policy": policy, "existing_rules": "nope"})
    assert bad_rules["ok"] is False

    rendered = registry.call("pg_render_policy", {"policy": policy, "target": "modsecurity"})
    assert rendered["ok"] is True
    assert "SecRule" in rendered["data"]["rendered"]
    apisix = registry.call("pg_render_policy", {"policy": policy, "target": "apisix"})
    assert apisix["ok"] is True
    assert isinstance(apisix["data"]["rendered"], dict)

    bad_target = registry.call("pg_render_policy", {"policy": policy, "target": "nope"})
    assert bad_target["ok"] is False
    bad_policy = registry.call("pg_validate_policy", {"policy": {"policy_id": 1}})
    assert bad_policy["ok"] is False


def test_pg_run_batch_local_engine(registry, assets):
    zip_path, _ = assets
    result = registry.call(
        "pg_run",
        {
            "project_id": "PM-RUN",
            "source_path": str(zip_path),
            "workers": 2,
            "defects": [
                {"defectId": "M1", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection", "cweId": "CWE-89"},
                {"defectId": "M2", "filePath": "app.py", "lineNum": 13, "ruleName": "unsupported-demo", "cweId": "CWE-9999"},
            ],
        },
    )
    assert result["ok"] is True
    data = result["data"]
    assert data["counts"]["total"] == 2
    assert data["counts"]["TEMPLATE"] == 1
    assert data["counts"]["FAILED"] == 1
    assert data["baseUrl"] == "local://engine"
    assert Path(data["summaryPath"]).is_file()
    outcomes = {item["defectId"]: item for item in data["outcomes"]}
    assert outcomes["M1"]["status"] == "TEMPLATE"
    assert outcomes["M2"]["errorKind"] == "permanent"


def test_pg_run_accepts_defects_path_and_remote_stub(stub, assets, tmp_path):
    zip_path, defects_path = assets
    config = AgentConfig(
        base_url=stub,
        engine="remote",
        workers=2,
        poll_initial=0.05,
        poll_max=0.1,
        task_timeout=3.0,
        retries=1,
        output_dir=tmp_path / "remote-runs",
    )
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        result = registry.call(
            "pg_run",
            {
                "project_id": "PM-REMOTE",
                "source_path": str(zip_path),
                "defects_path": str(defects_path),
                "workers": 2,
            },
        )
        assert result["ok"] is True
        data = result["data"]
        assert data["counts"]["total"] == 5
        assert data["counts"]["AWAITING_APPROVAL"] == 3
        assert data["counts"]["TEMPLATE"] == 1
        assert data["counts"]["FAILED"] == 1
        assert Path(data["summaryPath"]).is_file()
    finally:
        registry.close()


def test_pg_run_rejects_bad_input(registry, assets):
    zip_path, _ = assets
    missing = registry.call("pg_run", {"project_id": "P", "source_path": str(zip_path)})
    assert missing["ok"] is False
    bad_approval = registry.call(
        "pg_run",
        {
            "project_id": "P",
            "source_path": str(zip_path),
            "defects": [{"defectId": "D", "filePath": "app.py", "lineNum": 1, "ruleName": "xss"}],
            "approval": "everything",
        },
    )
    assert bad_approval["ok"] is False
