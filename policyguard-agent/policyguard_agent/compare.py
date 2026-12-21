"""Static rule-engine baseline vs Agent (LLM) strategy comparison.

The same inputs are evaluated twice: once with the deterministic 0.5.7 rule
engine (``generate_finding``) and once through ``analyze_policy`` (engine
baseline + optional local/intranet LLM proposal/explanation with the
validation gate and majority vote). Results include timing, rules, validation,
multi-round agreement and explanations, and can be rendered as JSON/Markdown.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse, urlunparse

from policyguard_engine.core.code_workflow import vulnerability_json_scan
from policyguard_engine.core.finding_generation import generate_finding
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.models.policy import Policy
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.paths import engine_root

from .analysis import analyze_policy
from .scan import scan_source
from .type_aliases import JsonDict

DEFAULT_CASES = (
    "sql_injection_query.json,xss_reflected.json,rce_command.json,"
    "ssrf_localhost.json,path_traversal.json"
)
MAX_LINES_BEFORE = 3
MAX_LINES_AFTER = 3
MAX_LINE_CHARS = 240
MAX_CODE_CHARS = 1200
MAX_SOURCE_BYTES = 2 * 1024 * 1024

Case = tuple[str, str, JsonDict]


def _fingerprint(policy: JsonDict) -> str:
    return hashlib.sha256(
        json.dumps(policy.get("rules", []), ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _context_from_lines(file: str, line: int, lines: list[str]) -> JsonDict | None:
    if line < 1 or not lines:
        return None
    start = max(1, line - MAX_LINES_BEFORE)
    end = min(len(lines), line + MAX_LINES_AFTER)
    kept: list[str] = []
    remaining = MAX_CODE_CHARS
    last = start - 1
    for current in range(start, end + 1):
        text = lines[current - 1]
        if len(text) > MAX_LINE_CHARS:
            text = text[:MAX_LINE_CHARS] + "…"
        row = f"{current:>4}: {text}"
        if len(row) > remaining:
            if remaining > 16:
                kept.append(row[:remaining] + "…")
                last = current
            break
        kept.append(row)
        last = current
        remaining -= len(row) + 1
    if not kept:
        return None
    return {"file": file, "line": line, "start_line": start, "end_line": last, "code": "\n".join(kept)}


def context_from_zip(zip_path: str | Path, file: str, line: int) -> JsonDict | None:
    """Read a bounded source window for ``file:line`` from a source ZIP."""
    normalized = PurePosixPath(file.replace("\\", "/"))
    if normalized.is_absolute() or ".." in normalized.parts:
        return None
    try:
        with zipfile.ZipFile(Path(zip_path)) as archive:
            infos = {
                PurePosixPath(info.filename.replace("\\", "/").lstrip("./")): info
                for info in archive.infolist()
                if not info.is_dir()
            }
            info = infos.get(normalized)
            if info is None:
                suffix = "/" + str(normalized)
                info = next((candidate for name, candidate in infos.items() if str(name).endswith(suffix)), None)
            if info is None or info.file_size > MAX_SOURCE_BYTES:
                return None
            raw = archive.read(info)
        if len(raw) > MAX_SOURCE_BYTES:
            return None
        lines = raw.decode("utf-8-sig").splitlines()
    except (OSError, ValueError, UnicodeError, zipfile.BadZipFile):
        return None
    return _context_from_lines(file, line, lines)


def build_confirmed_payload(samples_dir: Path, filename: str, case_id: str) -> Case:
    raw = json.loads((samples_dir / filename).read_text(encoding="utf-8"))
    vuln = VulnRecord.model_validate(raw)
    member = vulnerability_json_scan(vuln, "vuln.json")
    finding: JsonDict = dict(member["findings"][0])
    finding["finding_id"] = case_id
    scan: JsonDict = {
        "input_type": "vulnerability_json",
        "target_base_url": member["target_base_url"],
        "target_status": "bound",
        "vuln": vuln.model_dump(mode="json"),
    }
    payload: JsonDict = {"kind": "finding", "scan": scan, "finding": finding, "override": {}, "ttl_hours": 72}
    return case_id, "confirmed", payload


def draft_demo_payload() -> Case:
    """Deterministic draft finding with a small source snippet for explanation demos."""
    scan: JsonDict = {
        "project_id": "a" * 20,
        "target_base_url": "https://demo.internal",
        "target_status": "bound",
        "input_type": "source_scan",
        "findings": [],
    }
    finding: JsonDict = {
        "finding_id": "draft-demo-001",
        "vuln_type": "sql_injection",
        "route": "/search",
        "method": "GET",
        "file": "app.py",
        "line": 11,
        "severity": "high",
        "message": "外部请求数据流入 SQL 执行点；请确认是否采用参数化查询。",
        "status": "candidate",
        "detection_source": "semgrep",
        "source_context": {
            "file": "app.py",
            "line": 11,
            "start_line": 8,
            "end_line": 12,
            "code": (
                "   8: @app.route(\"/search\")\n"
                "   9: def search():\n"
                "  10:     q = request.args.get(\"q\", \"\")\n"
                "  11:     return db.execute(f\"SELECT * FROM items WHERE name = '{q}'\").fetchall()\n"
                "  12: "
            ),
        },
    }
    payload: JsonDict = {"kind": "finding", "scan": scan, "finding": finding, "override": {}, "ttl_hours": 72}
    return "draft_demo_sql_injection", "draft", payload


def project_cases(zip_path: str | Path, target_base_url: str = "https://demo.internal") -> tuple[list[Case], JsonDict]:
    """Scan a project ZIP with the built-in static scanner and build draft payloads."""
    path = Path(zip_path)
    if not path.is_file():
        raise FileNotFoundError(f"source zip not found: {path}")
    start = time.perf_counter()
    try:
        result = scan_source(path)
    except Exception as exc:  # noqa: BLE001 - surface scanner failures to the CLI
        raise RuntimeError(f"源码扫描失败: {type(exc).__name__}: {exc}") from exc
    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    findings = result.get("findings") or []
    project_id = hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()[:20]
    cases: list[Case] = []
    for index, raw_finding in enumerate(findings, 1):
        finding: JsonDict = dict(raw_finding)
        rule_id = str(finding.get("rule_id") or finding.get("vuln_type") or "finding")
        identity = f"{finding.get('file')}:{finding.get('line')}:{rule_id}"
        finding["finding_id"] = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]
        finding.setdefault("status", "candidate")
        try:
            line = int(finding.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        context = context_from_zip(path, str(finding.get("file") or ""), line)
        if context:
            finding["source_context"] = context
        scan: JsonDict = {
            "project_id": project_id,
            "target_base_url": target_base_url,
            "target_status": "bound" if target_base_url else "placeholder",
            "input_type": "source_scan",
        }
        payload: JsonDict = {"kind": "finding", "scan": scan, "finding": finding, "override": {}, "ttl_hours": 72}
        cases.append((f"scan-{index:03d}-{finding.get('vuln_type', 'finding')}", "draft", payload))
    info: JsonDict = {
        "path": str(path),
        "engine": result.get("engine"),
        "findings": len(findings),
        "elapsed_ms": elapsed_ms,
        "warnings": result.get("warnings") or [],
    }
    return cases, info


def _static_run(payload: JsonDict) -> tuple[JsonDict, JsonDict]:
    scan: JsonDict = payload["scan"]
    finding: JsonDict = payload["finding"]
    override: JsonDict = payload.get("override") or {}
    ttl = int(payload.get("ttl_hours", 72))
    start = time.perf_counter()
    item = generate_finding(scan, finding, override, ttl)
    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    policy: JsonDict = item.get("policy") or {}
    validation: JsonDict = item.get("validation") or {}
    summary: JsonDict = {
        "elapsed_ms": elapsed_ms,
        "generation_status": item.get("generation_status"),
        "rules": len(policy.get("rules", [])),
        "fingerprint": _fingerprint(policy),
        "integrity_passed": bool(validation.get("integrity_passed")),
        "conflict_free": bool(validation.get("conflict_free")),
        "target_path": policy.get("target_path"),
        "target_method": policy.get("target_method"),
        "error": item.get("error"),
    }
    return summary, policy


def static_baseline(payload: JsonDict) -> JsonDict:
    """Run only the deterministic 0.5.7 rule-engine generation for one payload."""
    return _static_run(payload)[0]


def _validate_policy_flexible(payload: JsonDict, policy: JsonDict) -> tuple[bool, bool]:
    try:
        parsed = Policy.model_validate(policy)
        scan: JsonDict = payload.get("scan") or {}
        finding: JsonDict = payload.get("finding") or {}
        vuln: VulnRecord | None = None
        if scan.get("input_type") == "vulnerability_json" or finding.get("vuln"):
            vuln = VulnRecord.model_validate(finding.get("vuln") or scan.get("vuln"))
            path = parsed.target_path or urlparse(vuln.poc.uri).path or "/"
            vuln.poc.uri = urlunparse(urlparse(vuln.poc.uri)._replace(path=path))
            vuln.poc.method = parsed.target_method or "*"
        report = validate_policy(parsed, vuln)
        return report.integrity_passed, report.conflict_free
    except Exception:  # noqa: BLE001 - any malformed policy counts as invalid
        return False, False


def _agent_run(payload: JsonDict, rounds: int) -> tuple[JsonDict, JsonDict]:
    request: JsonDict = {**payload, "rounds": rounds}
    start = time.perf_counter()
    result: JsonDict | None = None
    error: str | None = None
    try:
        result = analyze_policy(request)
    except Exception as exc:  # noqa: BLE001 - record analyzer failures in the comparison
        error = f"{type(exc).__name__}: {exc}"
    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    finding: JsonDict = payload.get("finding") or {}
    summary: JsonDict = {
        "elapsed_ms": elapsed_ms,
        "error": error,
        "source_context_used": bool(payload.get("source_context") or finding.get("source_context")),
    }
    policy: JsonDict = {}
    if result is not None:
        analysis: JsonDict = result.get("analysis") or {}
        policy = result.get("policy") or {}
        integrity, conflict_free = _validate_policy_flexible(payload, policy)
        summary.update({
            "analysis": analysis,
            "rules": len(policy.get("rules", [])),
            "fingerprint": _fingerprint(policy),
            "integrity_passed": integrity,
            "conflict_free": conflict_free,
            "mode": analysis.get("mode"),
            "policy_source": analysis.get("policy_source"),
            "rounds": analysis.get("rounds"),
            "valid_rounds": analysis.get("valid_rounds"),
            "agreement": analysis.get("agreement"),
            "stable": analysis.get("stable"),
            "fallback_reason": analysis.get("fallback_reason"),
            "round_errors": analysis.get("round_errors"),
            "model": analysis.get("model"),
            "explanation": analysis.get("explanation"),
        })
    return summary, policy


def _rule_diff(baseline_policy: JsonDict, proposed_policy: JsonDict) -> JsonDict:
    base_rules = {str(rule.get("rule_id")): rule for rule in baseline_policy.get("rules", [])}
    new_rules = {str(rule.get("rule_id")): rule for rule in proposed_policy.get("rules", [])}
    changed = [rule_id for rule_id in sorted(set(base_rules) | set(new_rules))
               if base_rules.get(rule_id) != new_rules.get(rule_id)]
    return {
        "same_as_baseline": _fingerprint(baseline_policy) == _fingerprint(proposed_policy),
        "baseline_rules": len(base_rules),
        "proposed_rules": len(new_rules),
        "changed_rule_ids": changed,
    }


def _summarize(results: list[JsonDict], rounds: int) -> JsonDict:
    count = len(results)
    static_total = round(sum(float(item["static"]["elapsed_ms"]) for item in results), 3)
    agent_total = round(sum(float(item["agent"]["elapsed_ms"]) for item in results), 3)
    modes: dict[str, int] = {}
    sources: dict[str, int] = {}
    static_valid = 0
    agent_valid = 0
    agent_errors = 0
    stable_calls = 0
    valid_rounds = 0
    llm_rounds = 0
    explanation_calls = 0
    changed_cases = 0
    source_context_cases = 0
    for item in results:
        static: JsonDict = item["static"]
        agent: JsonDict = item["agent"]
        if static.get("integrity_passed") and static.get("conflict_free"):
            static_valid += 1
        if agent.get("error"):
            agent_errors += 1
        if agent.get("integrity_passed") and agent.get("conflict_free"):
            agent_valid += 1
        mode = str(agent.get("mode") or ("error" if agent.get("error") else "?"))
        modes[mode] = modes.get(mode, 0) + 1
        source = str(agent.get("policy_source") or "unknown")
        sources[source] = sources.get(source, 0) + 1
        if agent.get("stable") is True:
            stable_calls += 1
        valid_rounds += int(agent.get("valid_rounds") or 0)
        if agent.get("rounds"):
            llm_rounds += int(agent["rounds"])
        elif not agent.get("error"):
            llm_rounds += rounds
        if agent.get("explanation"):
            explanation_calls += 1
        if item.get("source_context_used"):
            source_context_cases += 1
        diff: JsonDict = agent.get("diff") or {}
        if diff and not diff.get("same_as_baseline"):
            changed_cases += 1
    return {
        "cases": count,
        "rounds": rounds,
        "static_total_ms": static_total,
        "static_avg_ms": round(static_total / count, 3) if count else None,
        "agent_total_ms": agent_total,
        "agent_avg_ms": round(agent_total / count, 3) if count else None,
        "agent_per_round_avg_ms": round(agent_total / llm_rounds, 3) if llm_rounds else None,
        "speed_ratio_avg": round(agent_total / static_total, 1) if static_total > 0 else None,
        "static_valid_cases": static_valid,
        "agent_valid_cases": agent_valid,
        "agent_errors": agent_errors,
        "mode_counts": dict(sorted(modes.items())),
        "policy_source_counts": dict(sorted(sources.items())),
        "stable_calls": stable_calls,
        "valid_rounds": valid_rounds,
        "llm_rounds": llm_rounds,
        "explanation_calls": explanation_calls,
        "changed_cases": changed_cases,
        "source_context_cases": source_context_cases,
    }


def compare_payloads(cases: list[Case], *, rounds: int = 3, project_info: JsonDict | None = None) -> JsonDict:
    """Compare static rule-engine baseline and Agent analysis for each case."""
    if not cases:
        raise ValueError("至少需要一个对比用例")
    if not 1 <= rounds <= 5:
        raise ValueError("rounds 必须为 1 到 5 的整数")
    results: list[JsonDict] = []
    for case_id, kind, payload in cases:
        static_summary, baseline_policy = _static_run(payload)
        agent_summary, agent_policy = _agent_run(payload, rounds)
        agent_summary["diff"] = _rule_diff(baseline_policy, agent_policy)
        results.append({
            "case": case_id,
            "kind": kind,
            "source_context_used": agent_summary.get("source_context_used", False),
            "static": static_summary,
            "agent": agent_summary,
        })
    llm_configured = bool(os.environ.get("PG_AGENT_LLM_BASE_URL") and os.environ.get("PG_AGENT_LLM_MODEL"))
    report: JsonDict = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": os.environ.get("PG_AGENT_LLM_MODEL"),
        "base_url": os.environ.get("PG_AGENT_LLM_BASE_URL"),
        "llm_configured": llm_configured,
        "rounds": rounds,
        "results": results,
        "summary": _summarize(results, rounds),
    }
    if project_info is not None:
        report["project"] = project_info
    return report


def render_markdown(report: JsonDict) -> str:
    summary: JsonDict = report.get("summary") or {}
    model = report.get("model") or "（未配置）"
    base_url = report.get("base_url") or "（未配置）"
    lines = [
        "# 静态分析 vs 智能体对比",
        "",
        f"- 生成时间（UTC）：{report.get('generated_at')}",
        f"- 模型：`{model}`；端点：`{base_url}`；LLM 是否配置：{report.get('llm_configured')}",
        f"- 轮次（rounds）：{report.get('rounds')}；用例数：{summary.get('cases')}",
    ]
    project: JsonDict | None = report.get("project")
    if project:
        lines.append(
            f"- 源码项目：`{project.get('path')}`；静态扫描发现 {project.get('findings')} 条，"
            f"扫描耗时 {project.get('elapsed_ms')} ms（engine={project.get('engine')}）"
        )
    if not report.get("llm_configured"):
        lines.append("- ⚠ 未配置 `PG_AGENT_LLM_BASE_URL` / `PG_AGENT_LLM_MODEL`：智能体侧将只走 0.5.7 规则引擎基线（无 LLM 增量）。")
    lines.extend([
        "",
        "## 总览",
        "",
        "| 指标 | 静态分析（规则引擎基线） | 智能体（Agent + LLM） |",
        "| --- | --- | --- |",
        f"| 用例数 | {summary.get('cases')} | {summary.get('cases')} |",
        f"| 生成且校验通过 | {summary.get('static_valid_cases')}/{summary.get('cases')} | {summary.get('agent_valid_cases')}/{summary.get('cases')}（错误 {summary.get('agent_errors')}） |",
        f"| 与基线不同策略 | — | {summary.get('changed_cases')}/{summary.get('cases')} |",
        f"| 总耗时 (ms) | {summary.get('static_total_ms')} | {summary.get('agent_total_ms')} |",
        f"| 平均耗时 (ms) | {summary.get('static_avg_ms')} | {summary.get('agent_avg_ms')}（每 LLM 轮 {summary.get('agent_per_round_avg_ms')}） |",
        f"| 耗时倍数（智能体/静态） | — | {summary.get('speed_ratio_avg')}× |",
        f"| 模式分布 | — | `{summary.get('mode_counts')}` |",
        f"| 策略来源分布 | — | `{summary.get('policy_source_counts')}` |",
        f"| 多轮一致（stable） | — | {summary.get('stable_calls')}/{summary.get('cases')} 次调用 |",
        f"| 有效提案轮/总轮 | — | {summary.get('valid_rounds')}/{summary.get('llm_rounds')} |",
        f"| 含策略解释 | —（规则引擎不输出解释） | {summary.get('explanation_calls')}/{summary.get('cases')} |",
        f"| 使用源码片段 source_context | — | {summary.get('source_context_cases')}/{summary.get('cases')} |",
        "",
        "## 逐例对比",
        "",
        "| 用例 | 类型 | 静态规则数 | 静态校验 | 静态耗时(ms) | 智能体模式 | 来源 | 有效/总轮 | 一致轮 | stable | 智能体规则数 | 校验 | 与基线相同 | 变更规则 | 智能体耗时(ms) | 源码片段 |",
        "| --- | --- | ---: | --- | ---: | --- | --- | --- | ---: | --- | ---: | --- | --- | --- | ---: | --- |",
    ])
    for item in report.get("results", []):
        static: JsonDict = item.get("static") or {}
        agent: JsonDict = item.get("agent") or {}
        diff: JsonDict = agent.get("diff") or {}
        static_valid = "通过" if static.get("integrity_passed") and static.get("conflict_free") else "未通过"
        agent_valid = "通过" if agent.get("integrity_passed") and agent.get("conflict_free") else ("错误" if agent.get("error") else "未通过")
        changed = "、".join(str(rule_id) for rule_id in (diff.get("changed_rule_ids") or [])) or "—"
        lines.append(
            f"| {item.get('case')} | {item.get('kind')} | {static.get('rules')} | {static_valid} | {static.get('elapsed_ms')} | "
            f"{agent.get('mode') or 'error'} | {agent.get('policy_source') or '—'} | "
            f"{agent.get('valid_rounds', 0)}/{agent.get('rounds', report.get('rounds'))} | {agent.get('agreement', 0)} | "
            f"{agent.get('stable')} | {agent.get('rules', 0)} | {agent_valid} | {diff.get('same_as_baseline')} | {changed} | "
            f"{agent.get('elapsed_ms')} | {item.get('source_context_used')} |"
        )
    lines.extend(["", "## 智能体策略解释", ""])
    explained = False
    for item in report.get("results", []):
        agent_result: JsonDict = item.get("agent") or {}
        explanation = agent_result.get("explanation")
        if not explanation:
            continue
        explained = True
        fallback = f"；fallback_reason={agent_result.get('fallback_reason')}" if agent_result.get("fallback_reason") else ""
        lines.append(f"- **{item.get('case')}**（mode={agent_result.get('mode')} / source={agent_result.get('policy_source')}{fallback}）：{explanation}")
    if not explained:
        lines.append("- （无策略解释输出）")
    lines.extend([
        "",
        "## 结论摘要",
        "",
        f"- 静态分析（0.5.7 规则引擎基线）：{summary.get('static_valid_cases')}/{summary.get('cases')} 例生成并通过校验，"
        f"平均 {summary.get('static_avg_ms')} ms/例，确定性、无模型依赖。",
        f"- 智能体（Agent）：{summary.get('agent_valid_cases')}/{summary.get('cases')} 例策略通过校验，"
        f"模式 {summary.get('mode_counts')}，有效提案轮 {summary.get('valid_rounds')}/{summary.get('llm_rounds')}，"
        f"与基线不同策略 {summary.get('changed_cases')} 例，解释 {summary.get('explanation_calls')} 例；"
        f"平均 {summary.get('agent_avg_ms')} ms/例（较静态基线 {summary.get('speed_ratio_avg')}×）。",
    ])
    if not report.get("llm_configured"):
        lines.append("- 注意：本次未配置 LLM 端点，智能体侧仅返回 0.5.7 基线，不代表智能体提案/解释能力。")
    lines.extend([
        "- 边界：校验通过仅代表结构/冲突/PoC 覆盖度，不等于真实拦截效果；LLM 结果存在概率性波动（尤其跨调用），"
        "未通过校验或失败时按设计回退规则引擎基线；模型权重未随离线包分发。",
        "",
    ])
    return "\n".join(lines)


def default_samples_dir() -> Path:
    return engine_root() / "assets" / "samples" / "vulns"
