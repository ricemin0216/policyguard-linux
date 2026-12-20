"""CLI and shared-implementation tests for policy generate / validate / render."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from policyguard_agent.cli import main
from policyguard_agent.config import AgentConfig
from policyguard_agent.policies import generate_policy_document
from policyguard_agent.tools import ToolRegistry

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "tests" / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"
CASE_DIR = ROOT / "tests" / "engine" / "data" / "samples" / "policy_cases"


def _vuln() -> dict:
    return json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))


def _case_policy(name: str) -> dict:
    return json.loads((CASE_DIR / name).read_text(encoding="utf-8"))["policy"]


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


def _write_json(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)")
_MS = re.compile(r'("expires_at_ms"\s*:\s*)\d+')


def _normalize(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _normalize(item)
            for key, item in value.items()
            if key not in {"generated_at", "expires_at_utc", "expires_at_ms"}
        }
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, str):
        return _MS.sub(r"\1<ms>", _TS.sub("<ts>", value))
    return value


@pytest.fixture
def registry(tmp_path):
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "runs")
    reg = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        yield reg
    finally:
        reg.close()


def test_cli_generate_default_options_and_errors(tmp_path, capsys):
    out = tmp_path / "generated" / "policy.json"
    policy_out = tmp_path / "generated" / "policy-ir.json"
    assert main([
        "generate", "--vuln", str(VULN_SAMPLE), "--out", str(out), "--policy-out", str(policy_out),
    ]) == 0
    stdout = capsys.readouterr().out
    assert "策略编号：POL-VULN-2026-0001" in stdout and "规则数：5" in stdout
    assert "完整性：通过" in stdout and "冲突：无" in stdout
    assert "已渲染：abstract，modsecurity，openrasp，apisix" in stdout
    assert f"结果已写入：{out}" in stdout
    assert f"策略已写入：{policy_out}" in stdout
    document = json.loads(out.read_text(encoding="utf-8"))
    assert set(document) == {"policy", "validation", "rendered"}
    assert set(document["rendered"]) == {"abstract", "modsecurity", "openrasp", "apisix"}
    assert document["validation"]["integrity_passed"] is True
    policy_ir = json.loads(policy_out.read_text(encoding="utf-8"))
    assert policy_ir == document["policy"]
    assert main(["validate", "--policy", str(policy_out), "--vuln", str(VULN_SAMPLE), "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == document["validation"]
    assert main(["render", "--policy", str(policy_out), "--target", "modsecurity"]) == 0
    assert "SecRule" in capsys.readouterr().out
    expected = generate_policy_document({"vuln": _vuln(), "targets": ["all"]})
    assert _normalize(document) == _normalize(expected)

    assert main([
        "generate", "--vuln", str(VULN_SAMPLE), "--targets", "modsecurity,apisix",
        "--ttl-hours", "48", "--json",
    ]) == 0
    subset = json.loads(capsys.readouterr().out)
    assert set(subset["rendered"]) == {"modsecurity", "apisix"}
    assert subset["policy"]["ttl_hours"] == 48
    assert all(rule["ttl_hours"] == 48 for rule in subset["policy"]["rules"])

    existing = _write_json(tmp_path / "existing.json", [_conflicting_existing_rule()])
    assert main([
        "generate", "--vuln", str(VULN_SAMPLE), "--existing-rules", str(existing),
        "--targets", "abstract", "--json",
    ]) == 0
    conflict = json.loads(capsys.readouterr().out)
    assert conflict["validation"]["conflict_free"] is False
    assert [item["code"] for item in conflict["validation"]["conflict_issues"]] == ["CONTRADICT"]

    assert main(["generate", "--vuln", str(VULN_SAMPLE), "--targets", "nope"]) == 1
    assert "不支持的渲染目标" in capsys.readouterr().err
    assert main(["generate", "--vuln", str(VULN_SAMPLE), "--ttl-hours", "0"]) == 1
    assert "ttl_hours" in capsys.readouterr().err
    assert main(["generate", "--vuln", str(tmp_path / "missing.json")]) == 1
    capsys.readouterr()


def test_cli_validate_clean_golden_cases_and_exit_codes(tmp_path, capsys):
    document = generate_policy_document({"vuln": _vuln(), "targets": ["abstract"]})
    policy_file = _write_json(tmp_path / "policy.json", document["policy"])

    assert main(["validate", "--policy", str(policy_file), "--vuln", str(VULN_SAMPLE)]) == 0
    stdout = capsys.readouterr().out
    assert "策略编号：POL-VULN-2026-0001" in stdout
    assert "完整性：通过（问题 0 项）" in stdout and "冲突：无（问题 0 项）" in stdout

    assert main([
        "validate", "--policy", str(policy_file), "--vuln", str(VULN_SAMPLE), "--json",
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report == document["validation"]

    existing = _write_json(tmp_path / "existing.json", [_conflicting_existing_rule()])
    assert main(["validate", "--policy", str(policy_file), "--existing-rules", str(existing), "--json"]) == 1
    with_existing = json.loads(capsys.readouterr().out)
    assert with_existing["conflict_free"] is False
    assert with_existing["conflict_issues"][0]["code"] == "CONTRADICT"

    case02 = _write_json(tmp_path / "case02.json", _case_policy("case02_contradict.json"))
    assert main(["validate", "--policy", str(case02)]) == 1
    stdout = capsys.readouterr().out
    assert "冲突：存在（问题 1 项）" in stdout and "[CONTRADICT]" in stdout

    case06 = _write_json(tmp_path / "case06.json", _case_policy("case06_ttl_missing.json"))
    assert main(["validate", "--policy", str(case06), "--json"]) == 1
    ttl_report = json.loads(capsys.readouterr().out)
    assert ttl_report["integrity_passed"] is False
    assert [issue["code"] for issue in ttl_report["integrity_issues"]] == ["TTL_MISSING"]

    assert main(["validate", "--policy", str(tmp_path / "missing.json")]) == 1
    assert "文件不存在" in capsys.readouterr().err


def test_cli_render_targets_to_stdout_json_and_file(tmp_path, capsys):
    policy = generate_policy_document({"vuln": _vuln()})["policy"]
    policy_file = _write_json(tmp_path / "policy.json", policy)

    assert main(["render", "--policy", str(policy_file), "--target", "modsecurity"]) == 0
    assert "SecRule" in capsys.readouterr().out

    out = tmp_path / "out" / "apisix.json"
    assert main([
        "render", "--policy", str(policy_file), "--target", "apisix", "--out", str(out), "--json",
    ]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["target"] == "apisix" and isinstance(result["rendered"], dict)
    assert json.loads(out.read_text(encoding="utf-8")) == result["rendered"]
    assert "uri-blocker" in result["rendered"]["plugins"]

    abstract_out = tmp_path / "abstract.json"
    assert main([
        "render", "--policy", str(policy_file), "--target", "abstract", "--out", str(abstract_out),
    ]) == 0
    capsys.readouterr()
    assert _normalize(json.loads(abstract_out.read_text(encoding="utf-8"))) == _normalize(
        generate_policy_document({"vuln": _vuln(), "targets": ["abstract"]})["rendered"]["abstract"]
    )

    assert main(["render", "--policy", str(policy_file), "--target", "openrasp", "--json"]) == 0
    openrasp = json.loads(capsys.readouterr().out)
    assert "sql_userinput" in json.dumps(openrasp["rendered"], ensure_ascii=False)

    bad = _write_json(tmp_path / "bad-policy.json", {"policy_id": 1})
    assert main(["render", "--policy", str(bad), "--target", "modsecurity"]) == 1
    assert "错误：" in capsys.readouterr().err


def test_mcp_and_cli_share_policy_document(tmp_path, registry, capsys):
    existing_file = _write_json(tmp_path / "existing.json", [_conflicting_existing_rule()])

    mcp_generated = registry.call("pg_generate_policy", {
        "vuln_path": str(VULN_SAMPLE),
        "targets": ["all"],
        "existing_rules": [_conflicting_existing_rule()],
        "ttl_hours": 36,
    })
    assert mcp_generated["ok"] is True, mcp_generated
    assert main([
        "generate", "--vuln", str(VULN_SAMPLE), "--targets", "all",
        "--existing-rules", str(existing_file), "--ttl-hours", "36", "--json",
    ]) == 0
    cli_generated = json.loads(capsys.readouterr().out)
    data = mcp_generated["data"]
    assert _normalize({
        "policy": data["policy"], "validation": data["validation"], "rendered": data["rendered"],
    }) == _normalize(cli_generated)
    assert data["integrityPassed"] is True and data["conflictFree"] is False
    assert data["policy"]["ttl_hours"] == 36

    policy_file = _write_json(tmp_path / "policy.json", data["policy"])
    mcp_validated = registry.call("pg_validate_policy", {
        "policy": data["policy"],
        "vuln": _vuln(),
        "existing_rules": [_conflicting_existing_rule()],
    })
    assert mcp_validated["ok"] is True
    assert main([
        "validate", "--policy", str(policy_file), "--vuln", str(VULN_SAMPLE),
        "--existing-rules", str(existing_file), "--json",
    ]) == 1
    cli_validated = json.loads(capsys.readouterr().out)
    assert mcp_validated["data"] == cli_validated == cli_generated["validation"]

    for target in ("abstract", "modsecurity", "openrasp", "apisix"):
        mcp_rendered = registry.call("pg_render_policy", {"policy": data["policy"], "target": target})
        assert mcp_rendered["ok"] is True
        assert main(["render", "--policy", str(policy_file), "--target", target, "--json"]) == 0
        cli_rendered = json.loads(capsys.readouterr().out)
        assert _normalize(mcp_rendered["data"]) == _normalize(cli_rendered)
        assert _normalize(cli_rendered["rendered"]) == _normalize(cli_generated["rendered"][target])
