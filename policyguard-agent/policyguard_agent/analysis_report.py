"""Visual and textual reports for one ``analyze_policy`` result.

Builds a single-slide PPT-style HTML report (same template as the revision visual
report, so the Harness/agent thinking trace is visible at the end of an Agent run)
and a plain-text rendering used by ``pg-agent analyze``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse

from policyguard_engine.core.finding_labels import finding_information
from policyguard_engine.core.http_scope import separate_covered_alternatives
from policyguard_engine.core.patch_reports import (
    ANALYSIS_MODE_LABELS,
    FALLBACK_REASON_LABELS,
    POLICY_SOURCE_LABELS,
    THINKING_ACTOR_LABELS,
    THINKING_STATUS_LABELS,
)
from policyguard_engine.core.target_binding import resolve_target
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.core.visual_report import visual_report_html
from policyguard_engine.models.policy import Policy
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.renderers import SUPPORTED_RENDERERS, render_policy

from .analysis import _finding_vuln, _normalize_source_context
from .type_aliases import JsonDict

_ANALYSIS_REVISION = "策略分析"


def _as_dict(value: object) -> JsonDict:
    return value if isinstance(value, dict) else {}


def _item_shell(finding: JsonDict, confirmed: bool) -> JsonDict:
    item: JsonDict = {
        "finding_id": str(finding.get("finding_id") or "analysis"),
        "finding": finding,
        "vulnerability_status": "confirmed" if confirmed else "candidate",
        "generation_status": "failed",
        "download_url": None,
        "deployable": False,
        "validation_scope": (
            "structure_and_conflicts_only_dynamic_validation_required"
            if confirmed else "structure_and_conflicts_only_no_poc"
        ),
        "policy": {},
        "validation": {},
        "rendered": {},
    }
    labels = finding_information(item)
    item.update(vulnerability_label=labels["漏洞类型"], severity_label=labels["漏洞严重等级"])
    return item


def _finalize_item(item: JsonDict, policy: Policy, vuln: VulnRecord | None, missing: list[str],
                   analysis: JsonDict) -> JsonDict:
    alternatives = separate_covered_alternatives(policy)
    item["policy"] = policy.model_dump(mode="json")
    item["alternative_rules"] = alternatives
    validation = validate_policy(policy, vuln)
    item["validation"] = validation.model_dump(mode="json")
    item["missing_fields"] = missing
    item["strategy_analysis"] = {"engine": "agent", "used": True, **analysis}
    if not validation.integrity_passed or not validation.conflict_free:
        item["error"] = {"code": "VALIDATION_FAILED", "message": "策略完整性或冲突校验未通过，详见报告"}
        return item
    rendered: JsonDict = {name: render_policy(policy, name) for name in SUPPORTED_RENDERERS}
    item["rendered"] = rendered
    modsecurity = rendered.get("modsecurity")
    apisix = rendered.get("apisix")
    openrasp = rendered.get("openrasp")
    available = {
        "modsecurity": isinstance(modsecurity, str)
        and any(line.startswith("SecRule ") for line in modsecurity.splitlines()),
        "apisix": isinstance(apisix, dict) and bool(apisix.get("plugins")),
        "openrasp": isinstance(openrasp, dict) and bool(openrasp.get("plugin_source")),
    }
    item["product_results"] = {
        name: {
            "status": "generated" if exists else "unsupported",
            "message": ("已生成模板" if missing else "已生成配置") if exists
            else "该产品未生成有效配置，请参考渲染说明或选用其他支持的产品",
        }
        for name, exists in available.items()
    }
    if not any(available.values()):
        item["error"] = {"code": "NO_EFFECTIVE_CONFIGURATION", "message": "各目标产品均未产生有效防护配置"}
        return item
    item.pop("error", None)
    item.update(generation_status="template" if missing else "success", deployable=not missing)
    return item


def _vulnerability_item(payload: JsonDict, result: JsonDict) -> tuple[JsonDict, str]:
    raw = payload.get("vuln")
    if not isinstance(raw, dict):
        raise ValueError("缺少 vuln 对象（VulnRecord JSON）")
    vuln = VulnRecord.model_validate(raw)
    policy = Policy.model_validate(result["policy"])
    finding: JsonDict = {
        "finding_id": vuln.vuln_id,
        "file": vuln.vuln_id,
        "line": 1,
        "vuln_type": vuln.vuln_type,
        "severity": str(vuln.severity.value),
        "message": vuln.title,
        "route": urlparse(vuln.poc.uri).path or "/",
        "method": vuln.poc.method.upper(),
        "rule_id": vuln.vuln_id,
        "cwe": vuln.cwe,
        "vuln": vuln.model_dump(mode="json"),
    }
    missing: list[str] = []
    if not policy.target_host:
        missing.append("target_base_url")
    if not policy.target_path:
        missing.append("target_path")
    analysis = _as_dict(result.get("analysis"))
    item = _finalize_item(_item_shell(finding, True), policy, vuln, missing, analysis)
    project = payload.get("project_name")
    name = project.strip() if isinstance(project, str) and project.strip() else vuln.vuln_id
    return item, name


def _finding_item(payload: JsonDict, result: JsonDict) -> tuple[JsonDict, str]:
    scan = payload.get("scan")
    finding_raw = payload.get("finding")
    if not isinstance(scan, dict) or not isinstance(finding_raw, dict):
        raise ValueError("scan 与 finding 必须都是 JSON 对象")
    override_raw = payload.get("override")
    override: JsonDict = override_raw if isinstance(override_raw, dict) else {}
    finding: JsonDict = dict(finding_raw)
    raw_context = payload.get("source_context")
    if raw_context is None:
        raw_context = finding.get("source_context")
    if raw_context is None:
        raw_context = finding.get("code_context")
    context = _normalize_source_context(raw_context)
    if context is not None:
        finding["source_context"] = context
    policy = Policy.model_validate(result["policy"])
    confirmed = bool(finding.get("vuln")) or scan.get("input_type") == "vulnerability_json"
    vuln = _finding_vuln(scan, finding, policy) if confirmed else None
    path = override.get("path") or finding.get("route")
    _, scope = resolve_target(str(scan.get("target_base_url") or ""))
    scope = str(finding.get("target_status") or scan.get("target_status") or scope)
    missing: list[str] = ["target_base_url"] if scope == "placeholder" else []
    if not path:
        missing.append("target_path")
    analysis = _as_dict(result.get("analysis"))
    item = _finalize_item(_item_shell(finding, confirmed), policy, vuln, missing, analysis)
    project = scan.get("project_name")
    if isinstance(project, str) and project.strip():
        name = project.strip()
    else:
        line = finding.get("line")
        name = f"{finding.get('file') or item['finding_id']}:{line if line is not None else '?'}"
    return item, name


def analysis_item(payload: JsonDict, result: JsonDict) -> tuple[JsonDict, str]:
    """Return ``(visual_report_item, project_name)`` for one analyze request/result."""
    kind = payload.get("kind")
    if kind is None:
        kind = "finding" if "finding" in payload else ("vulnerability" if "vuln" in payload else "finding")
    if kind == "vulnerability":
        return _vulnerability_item(payload, result)
    return _finding_item(payload, result)


def _analysis_wrapper(payload: JsonDict, result: JsonDict) -> JsonDict:
    item, project_name = analysis_item(payload, result)
    analysis = _as_dict(result.get("analysis"))
    warnings = [
        "本报告为单条策略分析结果（/api/v1/analyze/policy 或 pg-agent analyze）：不创建任务、"
        "不修改服务端数据，也不自动下发任何设备。",
    ]
    if analysis.get("mode") == "engine":
        warnings.append(
            "分析模式为规则基线（未调用 LLM）：思考过程仅包含 Harness 确定性编排步骤"
            "（输入事实 → 基线策略 → 决策）。"
        )
    if analysis.get("generic_baseline") is True:
        warnings.append(
            "该漏洞类型无专门策略映射：策略为通用 draft 隔离（block_uri 路由隔离 + rasp_hook 检测点），"
            "并非类型专用防护。"
        )
    warnings.append(
        "部署前需在目标产品验证配置加载、实际拦截效果与正常业务影响；"
        "可视化报告同时提供 HTML 与 Agent 原生生成的 PDF，可在 harness 内直接打开或下载，无需浏览器打印。"
    )
    return {
        "project_name": project_name,
        "revision": _ANALYSIS_REVISION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "findings_count": 1,
        "policies": [item],
        "warnings": warnings,
        "combined_validation": item.get("validation") or {},
    }


def analysis_visual_report(payload: JsonDict, result: JsonDict) -> str:
    """Render one analyze result as the self-contained printable PPT-style HTML report."""
    return visual_report_html(_analysis_wrapper(payload, result))


def analysis_pdf(payload: JsonDict, result: JsonDict) -> bytes:
    """Render one analyze result as a native PDF (same slide content as the HTML report)."""
    from .report_pdf import visual_report_pdf

    return visual_report_pdf(_analysis_wrapper(payload, result))


def _clip_line(value: object, limit: int = 320) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def render_analysis_text(result: JsonDict) -> str:
    """Plain-text CLI rendering: policy summary + analysis facts + Harness/agent thinking."""
    policy = _as_dict(result.get("policy"))
    analysis = _as_dict(result.get("analysis"))
    raw_rules = policy.get("rules")
    rules = [rule for rule in raw_rules if isinstance(rule, dict)] if isinstance(raw_rules, list) else []
    types = "、".join(dict.fromkeys(str(rule.get("type")) for rule in rules if rule.get("type"))) or "无"
    mode = str(analysis.get("mode") or "engine")
    source = str(analysis.get("policy_source") or "")
    lines = [
        f"策略编号：{policy.get('policy_id') or '—'} 规则数：{len(rules)}（{types}） "
        f"有效期：{policy.get('ttl_hours') or 72} 小时",
        f"目标：{policy.get('target_host') or '待绑定'} {policy.get('target_method') or '*'} "
        f"{policy.get('target_path') or '待补充'}",
        f"分析模式：{ANALYSIS_MODE_LABELS.get(mode, mode)}（{mode}）",
    ]
    if source:
        lines.append(f"策略来源：{POLICY_SOURCE_LABELS.get(source, source)}（{source}）")
    if analysis.get("model"):
        lines.append(f"模型：{analysis['model']}")
    if mode in {"llm", "llm-explanation", "engine-fallback"} and analysis.get("rounds") is not None:
        lines.append(
            f"多轮结果：{analysis.get('rounds')} 轮 / 有效 {analysis.get('valid_rounds') or 0} 轮 / "
            f"一致 {analysis.get('agreement') or 0} 轮 / {'稳定' if analysis.get('stable') else '未达严格过半'}"
        )
    if analysis.get("generic_baseline") is True:
        lines.append(
            "基线类型：通用 draft（该漏洞类型无专门策略映射；规则为路由隔离 + RASP 检测点，并非类型专用防护）"
        )
    if analysis.get("fallback_reason"):
        reason = str(analysis["fallback_reason"])
        lines.append(f"回退原因：{FALLBACK_REASON_LABELS.get(reason, reason)}（{reason}）")
    round_errors = analysis.get("round_errors")
    if isinstance(round_errors, list) and round_errors:
        lines.append("逐轮问题：" + "、".join(str(code) for code in round_errors))
    explanation = analysis.get("explanation")
    if isinstance(explanation, str) and explanation.strip():
        lines.append("策略解释：" + " ".join(explanation.split()))
    thinking = analysis.get("thinking")
    steps = [step for step in thinking if isinstance(step, dict)] if isinstance(thinking, list) else []
    if steps:
        harness = sum(1 for step in steps if step.get("actor") == "harness")
        agent = sum(1 for step in steps if step.get("actor") == "agent")
        lines.extend(["", f"思考过程（Harness 编排 {harness} 步 · 智能体推理 {agent} 步）："])
        for index, step in enumerate(steps, start=1):
            actor_raw = str(step.get("actor") or "")
            actor = THINKING_ACTOR_LABELS.get(actor_raw, actor_raw or "步骤")
            status_raw = str(step.get("status") or "")
            status = THINKING_STATUS_LABELS.get(status_raw, status_raw)
            duration = step.get("duration_ms")
            meta = status
            if isinstance(duration, int) and not isinstance(duration, bool) and duration >= 0:
                meta = f"{meta}，{duration} ms" if meta else f"{duration} ms"
            line = f"  {index}. [{actor}] {step.get('title') or '步骤'}"
            if meta:
                line += f"（{meta}）"
            detail = _clip_line(step.get("detail"), 420)
            if detail:
                line += f" — {detail}"
            lines.append(line)
            for key, label in (("output", "输出节选"), ("reasoning", "推理节选")):
                value = step.get(key)
                if isinstance(value, str) and value.strip():
                    lines.append(f"       - {label}：{_clip_line(value)}")
    return "\n".join(lines)
