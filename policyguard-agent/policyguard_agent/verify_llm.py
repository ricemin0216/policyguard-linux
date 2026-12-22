"""Live LLM endpoint verification for ``pg-agent verify-llm``.

Runs two built-in findings (a mapped XSS finding and an unmapped
``integer_overflow`` finding) through ``analyze_policy`` and checks that the
configured OpenAI-compatible endpoint responded, every proposed ``rule.type``
is a built-in ``STRATEGY_TYPES`` value, and the unmapped case kept its generic
draft baseline. API keys are never included in the report.
"""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from typing import cast

from policyguard_engine.core.registry import STRATEGY_TYPES

from .analysis import AnalysisFailure, analyze_policy
from .type_aliases import JsonDict

MAX_ROUNDS = 5

CASES: list[JsonDict] = [
    {
        "id": "supported_xss",
        "name": "有映射类型（xss）",
        "expect_generic_baseline": False,
        "payload": {
            "kind": "finding",
            "scan": {
                "project_id": "a" * 20,
                "target_base_url": "https://demo.internal",
                "target_status": "bound",
                "input_type": "source_scan",
            },
            "finding": {
                "finding_id": "b" * 20,
                "vuln_type": "xss",
                "route": "/api/login",
                "method": "POST",
                "file": "CookieExample.java",
                "line": 111,
                "severity": "high",
                "message": "外部请求数据未经 HTML 编码写入响应",
                "source_context": {
                    "file": "CookieExample.java",
                    "line": 111,
                    "start_line": 108,
                    "end_line": 114,
                    "code": " 108: String name = request.getParameter(\"name\");\n 111: out.print(name);",
                },
            },
            "override": {},
            "ttl_hours": 48,
        },
    },
    {
        "id": "unmapped_integer_overflow",
        "name": "无映射类型（integer_overflow）",
        "expect_generic_baseline": True,
        "payload": {
            "kind": "finding",
            "scan": {
                "project_id": "c" * 20,
                "target_base_url": "https://demo.internal",
                "target_status": "bound",
                "input_type": "source_scan",
            },
            "finding": {
                "finding_id": "d" * 20,
                "vuln_type": "integer_overflow",
                "route": "/api/count",
                "method": "GET",
                "file": "XByteBuffer.java",
                "line": 288,
                "severity": "medium",
                "message": "计数运算未校验溢出",
                "source_context": {
                    "file": "XByteBuffer.java",
                    "line": 288,
                    "start_line": 285,
                    "end_line": 291,
                    "code": " 288: long newAllocationSize = currentBufferCapacity * 2;",
                },
            },
            "override": {},
            "ttl_hours": 48,
        },
    },
]

_ISSUE_LABELS = {
    "llm-not-used": "LLM 未被调用",
    "llm-fallback": "LLM 调用失败并回退引擎基线",
    "missing-rules": "策略没有规则",
    "unknown-rule-type": "存在未知策略类型",
    "missing-generic-baseline": "缺少通用 draft 基线标记",
    "analysis-failed": "分析失败",
}


def _parse_rounds(value: int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_ROUNDS:
        raise ValueError("rounds 必须为 1 到 5 的整数")
    return value


def select_cases(choice: str = "all") -> list[JsonDict]:
    if choice == "all":
        return list(CASES)
    selected = [case for case in CASES if case.get("id") == choice]
    if not selected:
        raise ValueError(
            f"未找到用例 {choice!r}；可选: all, " + ", ".join(str(case.get("id")) for case in CASES)
        )
    return selected


def _llm_env() -> tuple[str, str]:
    base_url = (os.environ.get("PG_AGENT_LLM_BASE_URL") or "").strip()
    model = (os.environ.get("PG_AGENT_LLM_MODEL") or "").strip()
    if not base_url or not model:
        raise ValueError(
            "未配置 LLM：请设置 PG_AGENT_LLM_BASE_URL 与 PG_AGENT_LLM_MODEL（或写入 agent.env）"
        )
    mode = (os.environ.get("PG_AGENT_ANALYSIS_MODE") or "auto").strip().lower() or "auto"
    if mode == "engine":
        raise ValueError("PG_AGENT_ANALYSIS_MODE=engine 不会调用 LLM；请使用 auto 或 llm")
    return base_url, model


def _case_payload(case: JsonDict) -> JsonDict:
    raw = case.get("payload")
    if not isinstance(raw, dict):
        raise ValueError(f"用例 {case.get('id')!r} payload 无效")
    return dict(raw)


def _verify_case(case: JsonDict, rounds: int | None) -> JsonDict:
    payload = _case_payload(case)
    if rounds is not None:
        payload["rounds"] = rounds
    case_id = str(case.get("id"))
    started = time.perf_counter()
    try:
        result = analyze_policy(payload)
    except AnalysisFailure as exc:
        return {
            "id": case_id,
            "name": case.get("name"),
            "ok": False,
            "elapsed_s": round(time.perf_counter() - started, 2),
            "issues": ["analysis-failed"],
            "error": {"code": exc.code, "message": exc.message},
        }
    except ValueError as exc:
        return {
            "id": case_id,
            "name": case.get("name"),
            "ok": False,
            "elapsed_s": round(time.perf_counter() - started, 2),
            "issues": ["analysis-failed"],
            "error": {"message": str(exc)},
        }
    elapsed = round(time.perf_counter() - started, 2)
    raw_analysis = result.get("analysis")
    analysis: JsonDict = raw_analysis if isinstance(raw_analysis, dict) else {}
    raw_policy = result.get("policy")
    policy: JsonDict = raw_policy if isinstance(raw_policy, dict) else {}
    raw_rules = policy.get("rules")
    rules = raw_rules if isinstance(raw_rules, list) else []
    rule_types = [
        str(rule.get("type")) for rule in rules if isinstance(rule, dict)
    ]
    unknown_types = [rule_type for rule_type in rule_types if rule_type not in STRATEGY_TYPES]
    mode = analysis.get("mode")
    llm_responded = mode in {"llm", "llm-explanation"}
    generic_expected = bool(case.get("expect_generic_baseline"))
    generic_actual = analysis.get("generic_baseline") is True
    issues: list[str] = []
    if not rule_types:
        issues.append("missing-rules")
    if unknown_types:
        issues.append("unknown-rule-type")
    if not llm_responded:
        issues.append("llm-fallback" if mode == "engine-fallback" else "llm-not-used")
    if generic_expected and not generic_actual:
        issues.append("missing-generic-baseline")
    return {
        "id": case_id,
        "name": case.get("name"),
        "ok": not issues,
        "elapsed_s": elapsed,
        "mode": mode,
        "policy_source": analysis.get("policy_source"),
        "generic_baseline": analysis.get("generic_baseline"),
        "rounds": analysis.get("rounds"),
        "valid_rounds": analysis.get("valid_rounds"),
        "agreement": analysis.get("agreement"),
        "stable": analysis.get("stable"),
        "fallback_reason": analysis.get("fallback_reason"),
        "round_errors": analysis.get("round_errors"),
        "rule_types": rule_types,
        "unknown_rule_types": unknown_types,
        "type_whitelist_ok": not unknown_types,
        "explanation": analysis.get("explanation"),
        "issues": issues,
    }


def verify_llm(rounds: int | None = None, cases: str = "all") -> JsonDict:
    """Verify the configured LLM on built-in cases without ever reporting the API key."""
    checked_rounds = _parse_rounds(rounds)
    selected = select_cases(cases)
    base_url, model = _llm_env()
    results = [_verify_case(case, checked_rounds) for case in selected]
    passed = sum(1 for item in results if item.get("ok") is True)
    summary = {"total": len(results), "passed": passed, "failed": len(results) - passed}
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ok": passed == len(results),
        "llm_configured": True,
        "base_url": base_url,
        "model": model,
        "rounds_requested": checked_rounds,
        "cases": results,
        "summary": summary,
    }


def render_verify_text(report: JsonDict) -> str:
    raw_summary = report.get("summary")
    summary: JsonDict = cast(JsonDict, raw_summary) if isinstance(raw_summary, dict) else {}
    lines = [
        f"LLM 验证：{summary.get('passed', 0)}/{summary.get('total', 0)} 通过"
        f" · 模型 {report.get('model')} · {report.get('base_url')}"
    ]
    raw_cases = report.get("cases")
    cases: list[JsonDict] = cast(list[JsonDict], raw_cases) if isinstance(raw_cases, list) else []
    for item in cases:
        if not isinstance(item, dict):
            continue
        status = "通过" if item.get("ok") is True else "失败"
        raw_rule_types = item.get("rule_types")
        if isinstance(raw_rule_types, list):
            rule_types: list[object] = cast(list[object], raw_rule_types)
        else:
            rule_types = []
        rules_text = "、".join(str(rule_type) for rule_type in rule_types) or "无"
        stable = "是" if item.get("stable") is True else "否"
        lines.append(
            f"- [{status}] {item.get('id')}（{item.get('name')}）：{item.get('elapsed_s', 0)}s"
            f" mode={item.get('mode')} source={item.get('policy_source')}"
            f" rules={rules_text} 有效轮={item.get('valid_rounds', 0)}/{item.get('rounds', 0)} 稳定={stable}"
        )
        raw_errors = item.get("round_errors")
        if isinstance(raw_errors, list) and raw_errors:
            lines.append("    逐轮问题：" + "、".join(str(error) for error in raw_errors))
        raw_issues = item.get("issues")
        if isinstance(raw_issues, list) and raw_issues:
            labels = [
                f"{_ISSUE_LABELS.get(str(issue), str(issue))}({issue})" for issue in raw_issues
            ]
            lines.append("    问题：" + "、".join(labels))
        raw_error = item.get("error")
        if isinstance(raw_error, dict):
            code = f"{raw_error.get('code')} " if raw_error.get("code") else ""
            lines.append(f"    错误：{code}{raw_error.get('message', '')}")
    return "\n".join(lines)
