"""Deterministic Markdown and operating notes shared by HTTP and ZIP exports."""

import json
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
from policyguard_engine.type_aliases import JsonDict
from policyguard_engine.core.deployment_instructions import DEPLOYMENT_STEPS, package_inventory
from policyguard_engine.core.finding_labels import finding_information, information_lines
from policyguard_engine.core.visual_report import VISUAL_REPORT_FILENAME, visual_report_html


REPORT_TITLE = "防护报告"
REPORT_FILENAME = REPORT_TITLE + ".md"
README_TITLE = "临时防护配置使用说明"
README_FILENAME = README_TITLE + ".txt"
MANIFEST_FILENAME = '配置包清单.json'
POLICIES_FILENAME = '防护策略.json'

README_STEPS = DEPLOYMENT_STEPS
README = README_TITLE + "\n\n" + README_STEPS

ANALYSIS_SOURCE_LABELS = {
    "engine": "智能体 · 规则基线",
    "llm": "智能体 · LLM 提案",
    "llm-explanation": "智能体 · LLM 解释",
    "engine-fallback": "智能体 · 回退基线",
}
ANALYSIS_MODE_LABELS = {
    "engine": "规则基线（未调用 LLM）",
    "llm": "LLM 策略提案",
    "llm-explanation": "LLM 解释（策略沿用基线）",
    "engine-fallback": "回退引擎基线（LLM 不可用或提案未通过）",
}
POLICY_SOURCE_LABELS = {
    "engine-baseline": "0.5.7 规则引擎基线",
    "llm-proposal": "LLM 提案",
    "llm-majority": "LLM 多轮多数",
}
FALLBACK_REASON_LABELS = {
    "llm-error": "LLM 调用失败",
    "invalid-proposals": "LLM 提案未通过校验",
}
THINKING_ACTOR_LABELS = {"harness": "Harness", "agent": "智能体"}
THINKING_STATUS_LABELS = {"ok": "完成", "warn": "警告", "error": "失败", "info": "提示"}


def _thinking_lines(analysis: JsonDict) -> list[str]:
    """Render the optional ``thinking`` trace (Harness orchestration + agent rounds)."""
    thinking = analysis.get("thinking")
    if not isinstance(thinking, list) or not thinking:
        return []
    lines = ["", "#### 思考过程（Harness 编排 + 智能体推理）", ""]
    index = 0
    for raw in thinking:
        if not isinstance(raw, dict):
            continue
        index += 1
        actor = THINKING_ACTOR_LABELS.get(str(raw.get("actor") or ""), str(raw.get("actor") or "步骤"))
        status = THINKING_STATUS_LABELS.get(str(raw.get("status") or ""), "")
        duration = raw.get("duration_ms")
        meta = status
        if isinstance(duration, int) and not isinstance(duration, bool) and duration >= 0:
            meta = f"{meta}，{duration} ms" if meta else f"{duration} ms"
        line = f"{index}. [{actor}] {raw.get('title') or '步骤'}"
        if meta:
            line += f"（{meta}）"
        detail = " ".join(str(raw.get("detail") or "").split())
        if detail:
            line += f" — {detail}"
        lines.append(line)
        for key, label in (("output", "输出节选"), ("reasoning", "推理节选")):
            value = raw.get(key)
            if isinstance(value, str) and value.strip():
                excerpt = " ".join(value.split())
                if len(excerpt) > 320:
                    excerpt = excerpt[:319] + "…"
                lines.append(f"   - {label}：{excerpt}")
    if not index:
        return []
    return lines


def strategy_analysis_lines(analysis: JsonDict) -> list[str]:
    """Render ``strategy_analysis`` as Markdown bullets (absent for builtin results)."""
    if not isinstance(analysis, dict) or not analysis:
        return []
    engine = analysis.get("engine") or "agent"
    mode = analysis.get("mode")
    if analysis.get("used") is False:
        source_label = "智能体回退 · 内置"
    else:
        source_label = ANALYSIS_SOURCE_LABELS.get(str(mode or "engine"), "智能体分析")
    lines = ["", "### 策略分析", "", f"- 分析来源：{source_label}（engine={engine}）"]
    if mode:
        lines.append(f"- 分析模式：{ANALYSIS_MODE_LABELS.get(mode, mode)}（{mode}）")
    if analysis.get("policy_source"):
        source = str(analysis["policy_source"])
        lines.append(f"- 策略来源：{POLICY_SOURCE_LABELS.get(source, source)}（{source}）")
    if analysis.get("generic_baseline") is True:
        lines.append("- 基线类型：通用 draft（该漏洞类型无专门策略映射；规则为路由隔离 + RASP 检测点，并非类型专用防护）")
    if analysis.get("model"):
        lines.append(f"- 模型：{analysis['model']}")
    if analysis.get("rounds") is not None and mode in {"llm", "llm-explanation", "engine-fallback"}:
        stable = "稳定" if analysis.get("stable") else "未达严格过半"
        lines.append(f"- 多轮结果：{analysis.get('rounds')} 轮 / 有效 {analysis.get('valid_rounds', 0)} 轮 / "
                     f"一致 {analysis.get('agreement', 0)} 轮 / {stable}")
    if analysis.get("fallback_reason"):
        reason = str(analysis["fallback_reason"])
        lines.append(f"- 回退原因：{FALLBACK_REASON_LABELS.get(reason, reason)}（{reason}）")
    error = analysis.get("error")
    if isinstance(error, dict) and error:
        lines.append(f"- 回退错误：{error.get('code', 'ERROR')} — {error.get('message', '')}")
    round_errors = analysis.get("round_errors")
    if isinstance(round_errors, list) and round_errors:
        lines.append("- 逐轮问题：" + "、".join(str(code) for code in round_errors))
    explanation = analysis.get("explanation")
    if isinstance(explanation, str) and explanation.strip():
        lines.append(f"- 策略解释：{' '.join(explanation.split())}")
    lines.extend(_thinking_lines(analysis))
    return lines


def instructions_body(result: JsonDict) -> str:
    return package_inventory(result) + '\n\n' + README_STEPS


def instructions_text(result: JsonDict) -> str:
    return (README_TITLE + '\n\n代码漏洞信息\n' + '\n'.join(information_lines(result))
            + '\n\n' + instructions_body(result) + '\n\n验证说明\n'
            + '\n'.join(result.get('warnings', [])) + '\n')


def markdown_report(result: JsonDict) -> str:
    lines = [f"# {REPORT_TITLE}", "", f"- 项目：{result.get('project_name', '')}",
             f"- 版本：{result.get('revision', '')}", f"- 生成时间：{result.get('created_at', '')}", ""]
    lines.extend(information_lines(result))
    for item in result.get("policies", []):
        policy = item.get("policy", {})
        finding = item.get("finding", {})
        info = finding_information(item)
        lines.extend(["", f"## 缺陷 {item['finding_id']}", "",
                      f"- 位置：{finding.get('file', '')}:{finding.get('line', '')}",
                      f"- 漏洞类型：{info['漏洞类型']}",
                      f"- 漏洞严重等级：{info['漏洞严重等级']}",
                      f"- 发现来源：{finding.get('detection_source', item.get('vulnerability_status', 'candidate'))}",
                      f"- 生成状态：{item.get('generation_status', 'success')}",
                      f"- 目标：{policy.get('target_host') or '待绑定'}",
                      f"- 接口：{policy.get('target_method') or '*'} {policy.get('target_path') or '待补充'}",
                      f"- 有效期：{policy.get('ttl_hours', 72)} 小时"])
        for location in finding.get("related_locations", []):
            if location.get("role") == "sql_sink":
                lines.append(f"- SQL 执行点：{location['file']}:{location['line']}")
        if finding.get("summary_trace"):
            lines.extend(["", "### 静态调用链", ""])
            lines.extend(f"- {step}" for step in finding["summary_trace"])
        lines.extend(strategy_analysis_lines(item.get("strategy_analysis")))
        if item.get('alternative_rules'):
            lines.extend(['', '### 未激活备选规则', '',
                          '以下规则已被整条接口隔离覆盖，仅供调整策略时复核，不包含在当前生效配置中。', '',
                          '```json', json.dumps(item['alternative_rules'], ensure_ascii=False, indent=2), '```'])
        if item.get("error"):
            lines.append(f"- 失败原因：{item['error']['code']} — {item['error']['message']}")
        for pending in item.get("missing_fields", []):
            lines.append(f"- 待补字段：{pending}")
        for product, outcome in item.get("product_results", {}).items():
            lines.append(f"- {product}：{outcome['status']} — {outcome['message']}")
        validation = item.get("validation", {})
        lines.extend(["", "### 完整性和冲突校验", "",
                      "```json", json.dumps(validation, ensure_ascii=False, indent=2), "```"])
        for name, rendered in item.get("rendered", {}).items():
            value = rendered if isinstance(rendered, str) else json.dumps(rendered, ensure_ascii=False, indent=2)
            lines.extend(["", f"### {name}", "", "```", value, "```"])
    combined = result.get("combined_validation")
    if combined:
        lines.extend(["", "## 批次组合校验", "", "```json",
                      json.dumps(combined, ensure_ascii=False, indent=2), "```"])
    lines.extend(['', '## 验证说明', '', *[f'- {note}' for note in result.get('warnings', [])]])
    lines.extend(["", f"## {README_TITLE}", "", instructions_body(result),
                  "校验范围为结构、规则冲突与已知输入覆盖。请在目标产品验证加载、实际效果和正常业务。", ""])
    return "\n".join(lines)


def write_archive(path: Path, result: JsonDict) -> None:
    policies = [p for p in result["policies"] if p.get("generation_status") != "failed"]
    bound = [p for p in policies if p.get("generation_status") != "template"]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        manifest = {k: v for k, v in result.items() if k not in {'policies', 'warnings'}}
        manifest['漏洞信息'] = [finding_information(item) for item in policies]
        manifest['验证说明'] = result.get('warnings', [])
        archive.writestr(MANIFEST_FILENAME, json.dumps(manifest, ensure_ascii=False, indent=2))
        exported = [{**item, '漏洞类型': finding_information(item)['漏洞类型'],
                     '漏洞严重等级': finding_information(item)['漏洞严重等级']} for item in policies]
        archive.writestr(POLICIES_FILENAME, json.dumps(exported, ensure_ascii=False, indent=2))
        archive.writestr("waf/modsecurity.conf", "\n".join(p["rendered"]["modsecurity"] for p in bound))
        archive.writestr("gateway/apisix.json", json.dumps(
            [p["rendered"]["apisix"] for p in bound], ensure_ascii=False, indent=2))
        for item in policies:
            if item.get("generation_status") == "template":
                for name, value in item["rendered"].items():
                    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2)
                    archive.writestr(f"templates/{item['finding_id']}/{name}.template.txt", text)
                continue
            rasp = item["rendered"]["openrasp"]
            if rasp.get("plugin_source"):
                archive.writestr("rasp/" + rasp["plugin_filename"], rasp["plugin_source"])
        archive.writestr(README_FILENAME, instructions_text(result))
        archive.writestr(REPORT_FILENAME, markdown_report(result))
        archive.writestr(VISUAL_REPORT_FILENAME, visual_report_html({**result, "policies": policies}))


def write_revision_files(folder: Path, result: JsonDict) -> None:
    from policyguard_engine.core.code_workflow import _write_json

    base = f"/api/v1/code/projects/{result['project_id']}/revisions/{result['revision']}"
    result["report_url"] = base + "/report"
    result["visual_report_url"] = base + "/visual-report"
    for item in result["policies"]:
        item["report_url"] = base + f"/findings/{item['finding_id']}/report"
        item["visual_report_url"] = base + f"/findings/{item['finding_id']}/visual-report"
        item["download_url"] = (base + f"/findings/{item['finding_id']}/download"
                                if item["generation_status"] != "failed" else None)
    valid = [item for item in result["policies"] if item["generation_status"] != "failed"]
    if not valid or not result["combined_validation"]["conflict_free"]:
        result["download_url"] = None
    committed: list[Path] = []
    try:
        with TemporaryDirectory(prefix=".revision-", dir=folder) as temporary:
            staging = Path(temporary)
            assets = staging / result["revision"]
            assets.mkdir()
            for item in result["policies"]:
                single = {**result, "policies": [item], "findings_count": 1}
                report = assets / (item["finding_id"] + ".md")
                report.write_text(markdown_report(single), encoding="utf-8", newline="\n")
                visual = assets / (item["finding_id"] + ".html")
                visual.write_text(visual_report_html(single), encoding="utf-8", newline="\n")
                if item["generation_status"] == "failed":
                    continue
                try:
                    write_archive(assets / (item["finding_id"] + ".zip"), single)
                except Exception:
                    (assets / (item["finding_id"] + ".zip")).unlink(missing_ok=True)
                    item.update(generation_status="failed", download_url=None, deployable=False,
                                error={"code": "EXPORT_FAILED", "message": "该缺陷压缩包导出失败，请重试"})
                    report.write_text(markdown_report(single), encoding="utf-8", newline="\n")
                    visual.write_text(visual_report_html(single), encoding="utf-8", newline="\n")
            result["summary"] = {s: sum(p["generation_status"] == s for p in result["policies"])
                                 for s in ("success", "template", "failed")}
            valid = [p for p in result["policies"] if p["generation_status"] != "failed"]
            if not valid:
                result["download_url"] = None
            if result["download_url"]:
                try:
                    write_archive(staging / (result["revision"] + ".zip"), {**result, "policies": valid})
                except Exception:
                    (staging / (result["revision"] + ".zip")).unlink(missing_ok=True)
                    result["download_url"] = None
                    result["warnings"].append("批次合并包导出失败，请使用单条缺陷的下载入口")
            (staging / (result["revision"] + ".md")).write_text(
                markdown_report(result), encoding="utf-8", newline="\n")
            (staging / (result["revision"] + ".html")).write_text(
                visual_report_html(result), encoding="utf-8", newline="\n")
            # Publish metadata last. Download endpoints require this commit marker.
            for path in staging.iterdir():
                destination = folder / path.name
                path.replace(destination)
                committed.append(destination)
            _write_json(folder / (result["revision"] + ".json"), result)
    except Exception:
        for path in committed:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
        raise
