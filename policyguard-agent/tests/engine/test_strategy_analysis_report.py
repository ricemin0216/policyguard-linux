"""strategy_analysis is written into protection reports and history records (vendored engine)."""

import json
import zipfile
from datetime import datetime, timezone

from policyguard_engine.core import code_workflow
from policyguard_engine.core.patch_reports import markdown_report, write_archive

ANALYSIS = {
    "engine": "agent",
    "engine_version": "0.5.7",
    "requested_mode": "auto",
    "mode": "llm",
    "policy_source": "llm-majority",
    "model": "demo-llm",
    "rounds": 2,
    "valid_rounds": 2,
    "agreement": 2,
    "stable": True,
    "explanation": "智能体分析：针对代码块 app.py:11（接口 GET /demo/run），降低利用风险。",
    "fallback_reason": None,
    "round_errors": None,
}


def _item(**extra):
    return {
        "finding_id": "f" * 20,
        "finding": {"file": "app.py", "line": 11, "vuln_type": "rce", "severity": "high"},
        "policy": {"policy_id": "CODE-demo", "vuln_type": "rce", "target_host": "demo.internal",
                   "target_path": "/demo/run", "target_method": "GET", "ttl_hours": 72},
        "generation_status": "success",
        "rendered": {"modsecurity": "", "apisix": {}, "openrasp": {}},
        **extra,
    }


def _result(item):
    return {"project_name": "demo", "revision": "r0001-abcdef12",
            "created_at": "2026-12-21T00:00:00+00:00", "policies": [item], "warnings": []}


def test_markdown_report_renders_strategy_analysis():
    report = markdown_report(_result(_item(strategy_analysis=ANALYSIS)))
    assert "### 策略分析" in report
    assert "- 分析来源：智能体 · LLM 提案（engine=agent）" in report
    assert "- 分析模式：LLM 策略提案（llm）" in report
    assert "- 策略来源：LLM 多轮多数（llm-majority）" in report
    assert "- 模型：demo-llm" in report
    assert "- 多轮结果：2 轮 / 有效 2 轮 / 一致 2 轮 / 稳定" in report
    assert "- 策略解释：智能体分析：针对代码块 app.py:11" in report
    assert report.index("### 策略分析") < report.index("### 完整性和冲突校验")


def test_markdown_report_renders_fallback_and_explanation_only_variants():
    fallback = {
        "engine": "agent", "used": False, "fallback": "builtin",
        "error": {"code": "AGENT_UNAVAILABLE", "message": "无法连接智能体核心算法服务"},
    }
    report = markdown_report(_result(_item(strategy_analysis=fallback)))
    assert "- 分析来源：智能体回退 · 内置（engine=agent）" in report
    assert "- 回退错误：AGENT_UNAVAILABLE — 无法连接智能体核心算法服务" in report

    explanation_only = {**ANALYSIS, "mode": "llm-explanation", "policy_source": "engine-baseline",
                        "valid_rounds": 0, "agreement": 0, "stable": False, "round_errors": ["llm-error"]}
    report2 = markdown_report(_result(_item(strategy_analysis=explanation_only)))
    assert "- 分析来源：智能体 · LLM 解释（engine=agent）" in report2
    assert "- 多轮结果：2 轮 / 有效 0 轮 / 一致 0 轮 / 未达严格过半" in report2
    assert "- 逐轮问题：llm-error" in report2

    engine_fallback = {**ANALYSIS, "mode": "engine-fallback", "policy_source": "engine-baseline",
                       "valid_rounds": 0, "agreement": 0, "stable": False,
                       "fallback_reason": "invalid-proposals", "round_errors": ["invalid-json", "invalid-policy"]}
    report3 = markdown_report(_result(_item(strategy_analysis=engine_fallback)))
    assert "- 分析来源：智能体 · 回退基线（engine=agent）" in report3
    assert "- 回退原因：LLM 提案未通过校验（invalid-proposals）" in report3
    assert "- 逐轮问题：invalid-json、invalid-policy" in report3


def test_markdown_report_renders_generic_draft_baseline_marker():
    generic = {**ANALYSIS, "generic_baseline": True}
    report = markdown_report(_result(_item(strategy_analysis=generic)))
    assert "- 基线类型：通用 draft（该漏洞类型无专门策略映射；规则为路由隔离 + RASP 检测点，并非类型专用防护）" in report


def test_builtin_report_without_strategy_analysis_is_unchanged():
    report = markdown_report(_result(_item()))
    assert "### 策略分析" not in report
    assert "- 分析来源：" not in report


def test_archive_report_and_policies_include_strategy_analysis(tmp_path):
    path = tmp_path / "result.zip"
    write_archive(path, _result(_item(strategy_analysis=ANALYSIS)))
    with zipfile.ZipFile(path) as archive:
        report = archive.read("防护报告.md").decode("utf-8")
        policies = json.loads(archive.read("防护策略.json"))
    assert "### 策略分析" in report
    assert "智能体 · LLM 提案" in report
    assert policies[0]["strategy_analysis"]["mode"] == "llm"
    assert policies[0]["strategy_analysis"]["explanation"].startswith("智能体分析")


def test_protection_history_includes_strategy_analysis(tmp_path):
    code_workflow.set_data_dir(tmp_path)
    try:
        project_id = "a" * 20
        folder = tmp_path / "projects" / project_id
        folder.mkdir(parents=True)
        now = datetime.now(timezone.utc).isoformat()
        base_policy = {"policy_id": "CODE-demo", "vuln_type": "rce", "generated_at": now, "ttl_hours": 72, "rules": []}
        revision = {
            "project_id": project_id, "revision": "r0001-abcdef12", "created_at": now,
            "combined_validation": {"integrity_passed": True, "conflict_free": True},
            "policies": [
                {"finding_id": "f" * 20, "policy": base_policy,
                 "validation": {"integrity_passed": True, "conflict_free": True},
                 "strategy_analysis": ANALYSIS},
                {"finding_id": "g" * 20, "policy": base_policy,
                 "validation": {"integrity_passed": True, "conflict_free": True}},
            ],
        }
        (folder / "r0001-abcdef12.json").write_text(json.dumps(revision, ensure_ascii=False), encoding="utf-8")
        records = code_workflow.protection_history(project_id)
        by_finding = {record["finding_id"]: record for record in records}
        assert by_finding["f" * 20]["strategy_analysis"] == ANALYSIS
        assert by_finding["g" * 20]["strategy_analysis"] is None
    finally:
        code_workflow.set_data_dir(None)
