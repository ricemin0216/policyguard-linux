"""Verify ``analyze_policy`` multi-round stability against a real OpenAI-compatible LLM endpoint.

Example (local MLX server / Ollama / intranet gateway):

    PG_AGENT_LLM_BASE_URL=http://127.0.0.1:11435/v1 \
    PG_AGENT_LLM_MODEL=mlx-community/Qwen2.5-3B-Instruct-4bit \
    .venv/bin/python scripts/verify_analysis_stability.py \
      --rounds 3 --rounds 5 --include-draft \
      --out /tmp/stability.json --summary-md /tmp/stability.md

The script never calls the Agent local API; it calls ``analyze_policy`` directly so the
baseline engine, multi-round majority vote, validation gate and fallback paths are
measured exactly as the local HTTP endpoint runs them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from policyguard_agent.analysis import analyze_policy  # noqa: E402
from policyguard_engine.core.code_workflow import vulnerability_json_scan  # noqa: E402
from policyguard_engine.core.finding_generation import generate_finding  # noqa: E402
from policyguard_engine.models.vuln import VulnRecord  # noqa: E402
from policyguard_engine.paths import engine_root  # noqa: E402

DEFAULT_CASES = "sql_injection_query.json,xss_reflected.json,rce_command.json,ssrf_localhost.json,path_traversal.json"


def _parse_rounds(values: list[str]) -> list[int]:
    rounds: list[int] = []
    for raw in values:
        for part in raw.split(","):
            part = part.strip()
            if not part:
                continue
            value = int(part)
            if not 1 <= value <= 5:
                raise ValueError("rounds must be within 1..5")
            if value not in rounds:
                rounds.append(value)
    if not rounds:
        raise ValueError("at least one rounds value is required")
    return rounds


def _fingerprint(policy: dict) -> str:
    return hashlib.sha256(
        json.dumps(policy.get("rules", []), ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _confirmed_payload(samples_dir: Path, filename: str, case_id: str) -> tuple[dict, dict, dict]:
    raw = json.loads((samples_dir / filename).read_text(encoding="utf-8"))
    vuln = VulnRecord.model_validate(raw)
    member = vulnerability_json_scan(vuln, "vuln.json")
    finding = dict(member["findings"][0])
    finding["finding_id"] = case_id
    scan = {
        "input_type": "vulnerability_json",
        "target_base_url": member["target_base_url"],
        "target_status": "bound",
        "vuln": vuln.model_dump(mode="json"),
    }
    return scan, finding, {"kind": "finding", "scan": scan, "finding": finding, "override": {}, "ttl_hours": 72}


def _draft_payload() -> tuple[dict, dict, dict]:
    scan = {
        "project_id": "a" * 20,
        "target_base_url": "https://demo.internal",
        "target_status": "bound",
        "input_type": "source_scan",
        "findings": [],
    }
    finding = {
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
    }
    scan = {**scan, "findings": [finding]}
    return scan, finding, {"kind": "finding", "scan": scan, "finding": finding, "override": {}, "ttl_hours": 72}


def _diff(baseline: dict, proposed: dict) -> dict:
    base_rules = {rule.get("rule_id"): rule for rule in baseline.get("rules", [])}
    new_rules = {rule.get("rule_id"): rule for rule in proposed.get("rules", [])}
    changed = [rule_id for rule_id in sorted(set(base_rules) | set(new_rules))
               if base_rules.get(rule_id) != new_rules.get(rule_id)]
    return {
        "same_as_baseline": _fingerprint(baseline) == _fingerprint(proposed),
        "baseline_rules": len(base_rules),
        "proposed_rules": len(new_rules),
        "changed_rule_ids": changed,
    }


def _run_case(case_id: str, kind: str, scan: dict, finding: dict, payload_tpl: dict,
              rounds: int, repeat: int) -> dict:
    baseline = generate_finding(scan, finding, {}, 72)["policy"]
    payload = {**payload_tpl, "rounds": rounds}
    start = time.monotonic()
    try:
        result = analyze_policy(payload)
        error = None
    except Exception as exc:  # noqa: BLE001 - record unexpected analyzer failures
        result, error = None, f"{type(exc).__name__}: {exc}"
    elapsed = round(time.monotonic() - start, 2)
    entry: dict = {
        "case": case_id,
        "kind": kind,
        "rounds": rounds,
        "repeat": repeat,
        "elapsed_s": elapsed,
        "error": error,
        "baseline": {"rules": len(baseline.get("rules", [])), "fingerprint": _fingerprint(baseline)},
    }
    if result is not None:
        entry["analysis"] = result["analysis"]
        entry["policy"] = {
            "rules": len(result["policy"].get("rules", [])),
            "fingerprint": _fingerprint(result["policy"]),
        }
        entry["diff"] = _diff(baseline, result["policy"])
    return entry


def _summarize(results: list[dict]) -> dict:
    mode_counts: dict[str, int] = {}
    source_counts: dict[str, int] = {}
    reason_counts: dict[str, int] = {}
    error_counts: dict[str, int] = {}
    analyzed = [item for item in results if item.get("analysis")]
    for item in analyzed:
        analysis = item["analysis"]
        mode_counts[analysis.get("mode", "?")] = mode_counts.get(analysis.get("mode", "?"), 0) + 1
        source_counts[analysis.get("policy_source", "?")] = source_counts.get(analysis.get("policy_source", "?"), 0) + 1
        if analysis.get("fallback_reason"):
            reason = analysis["fallback_reason"]
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
        for code in analysis.get("round_errors") or []:
            error_counts[code] = error_counts.get(code, 0) + 1
    groups: dict[tuple[str, int], list[dict]] = {}
    for item in results:
        groups.setdefault((item["case"], item["rounds"]), []).append(item)
    case_summaries = []
    for (case, rounds), items in groups.items():
        analyses = [item.get("analysis") or {} for item in items]
        fingerprints = [(item.get("policy") or {}).get("fingerprint") for item in items]
        explanations = [a.get("explanation") for a in analyses]
        rules_summary = "/".join(
            f"{(item.get('diff') or {}).get('baseline_rules', '?')}→{(item.get('diff') or {}).get('proposed_rules', '?')}"
            for item in items
        )
        case_summaries.append({
            "case": case,
            "kind": items[0]["kind"],
            "rounds": rounds,
            "repeats": len(items),
            "modes": [a.get("mode") for a in analyses],
            "policy_sources": [a.get("policy_source") for a in analyses],
            "agreements": [a.get("agreement") for a in analyses],
            "valid_rounds": [a.get("valid_rounds") for a in analyses],
            "stable": [a.get("stable") for a in analyses],
            "same_as_baseline": [(item.get("diff") or {}).get("same_as_baseline") for item in items],
            "rules_summary": rules_summary,
            "policy_consistent_across_repeats": len(set(fingerprints)) == 1,
            "explanation_consistent_across_repeats": len(set(explanations)) == 1,
        })
    total_rounds = sum(item.get("analysis", {}).get("rounds", item["rounds"]) for item in analyzed)
    total_valid = sum(item.get("analysis", {}).get("valid_rounds", 0) for item in analyzed)
    return {
        "cases": len({item["case"] for item in results}),
        "calls": len(results),
        "llm_calls": total_rounds,
        "valid_rounds": total_valid,
        "stable_calls": sum(1 for item in analyzed if item["analysis"].get("stable")),
        "majority_llm_calls": sum(1 for item in analyzed if item["analysis"].get("mode") == "llm"),
        "explanation_only_calls": sum(1 for item in analyzed if item["analysis"].get("mode") == "llm-explanation"),
        "engine_fallback_calls": sum(1 for item in analyzed if item["analysis"].get("mode") == "engine-fallback"),
        "engine_calls": sum(1 for item in analyzed if item["analysis"].get("mode") == "engine"),
        "mode_counts": dict(sorted(mode_counts.items())),
        "policy_source_counts": dict(sorted(source_counts.items())),
        "fallback_reason_counts": dict(sorted(reason_counts.items())),
        "round_error_counts": dict(sorted(error_counts.items())),
        "elapsed_total_s": round(sum(item["elapsed_s"] for item in results), 2),
        "elapsed_per_llm_round_avg_s": round(
            sum(item["elapsed_s"] for item in results) / total_rounds, 2
        ) if total_rounds else None,
        "case_summaries": case_summaries,
    }


def _markdown(payload: dict) -> str:
    summary = payload["summary"]
    lines = [
        "# 本地 LLM 多轮稳定性复验结果",
        "",
        f"- 生成时间（UTC）：{payload['generated_at']}",
        f"- 端点：`{payload['base_url']}`，模型：`{payload['model']}`",
        f"- 测试轮次：{', '.join(str(r) for r in payload['rounds'])}；每组合重复 {payload['repeats']} 次",
        f"- 用例数：{summary['cases']}；调用数：{summary['calls']}；LLM 轮次总数：{summary['llm_calls']}，有效提案轮：{summary['valid_rounds']}",
        f"- 模式分布：`{summary['mode_counts']}`；策略来源：`{summary['policy_source_counts']}`",
        f"- 稳定（严格过半）调用：{summary['stable_calls']}；LLM 多数提案：{summary['majority_llm_calls']}；仅解释：{summary['explanation_only_calls']}；引擎回退：{summary['engine_fallback_calls']}",
        f"- 回退原因：`{summary['fallback_reason_counts']}`；逐轮问题：`{summary['round_error_counts']}`",
        f"- 总耗时：{summary['elapsed_total_s']} s，平均每 LLM 轮：{summary['elapsed_per_llm_round_avg_s']} s",
        "",
        "| 用例 | 类型 | rounds | 重复 | mode | policy_source | valid/rounds | agreement | stable | 与基线相同 | 规则 基线→提案 | 策略跨重复一致 | 解释跨重复一致 |",
        "| --- | --- | ---: | ---: | --- | --- | --- | ---: | --- | --- | --- | --- | --- |",
    ]
    for row in summary["case_summaries"]:
        lines.append(
            f"| {row['case']} | {row['kind']} | {row['rounds']} | {row['repeats']} | "
            f"{'/'.join(str(v) for v in row['modes'])} | {'/'.join(str(v) for v in row['policy_sources'])} | "
            f"{'/'.join(str(v) for v in row['valid_rounds'])}/{row['rounds']} | "
            f"{'/'.join(str(v) for v in row['agreements'])} | {'/'.join(str(v) for v in row['stable'])} | "
            f"{'/'.join(str(v) for v in row['same_as_baseline'])} | {row['rules_summary']} | "
            f"{row['policy_consistent_across_repeats']} | {row['explanation_consistent_across_repeats']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify analyze_policy multi-round stability against a real LLM endpoint")
    parser.add_argument("--base-url", default=os.environ.get("PG_AGENT_LLM_BASE_URL", ""),
                        help="OpenAI-compatible base URL (also sets PG_AGENT_LLM_BASE_URL)")
    parser.add_argument("--model", default=os.environ.get("PG_AGENT_LLM_MODEL", ""),
                        help="Model name (also sets PG_AGENT_LLM_MODEL)")
    parser.add_argument("--cases", default=DEFAULT_CASES, help="Comma-separated sample vuln JSON filenames")
    parser.add_argument("--samples-dir", default="", help="Directory with sample vuln JSON files")
    parser.add_argument("--rounds", action="append", default=[], help="Rounds to test (1-5); repeatable or comma-separated (default 3)")
    parser.add_argument("--repeats", type=int, default=1, help="Independent repeats per (case, rounds) group")
    parser.add_argument("--include-draft", action="store_true", help="Include the demo draft finding case")
    parser.add_argument("--out", required=True, help="Output JSON path")
    parser.add_argument("--summary-md", default="", help="Optional Markdown summary path")
    args = parser.parse_args()

    if not args.base_url or not args.model:
        parser.error("--base-url/--model (or PG_AGENT_LLM_BASE_URL/PG_AGENT_LLM_MODEL) are required")
    os.environ["PG_AGENT_LLM_BASE_URL"] = args.base_url
    os.environ["PG_AGENT_LLM_MODEL"] = args.model
    os.environ.setdefault("PG_AGENT_ANALYSIS_MODE", "llm")
    rounds_list = _parse_rounds(args.rounds or ["3"])
    if args.repeats < 1:
        parser.error("--repeats must be >= 1")
    samples_dir = Path(args.samples_dir) if args.samples_dir else engine_root() / "assets" / "samples" / "vulns"
    filenames = [name.strip() for name in args.cases.split(",") if name.strip()]

    cases: list[tuple[str, str, dict, dict, dict]] = []
    for filename in filenames:
        case_id = Path(filename).stem
        scan, finding, payload = _confirmed_payload(samples_dir, filename, case_id)
        cases.append((case_id, "confirmed", scan, finding, payload))
    if args.include_draft:
        scan, finding, payload = _draft_payload()
        cases.append(("draft_demo_sql_injection", "draft", scan, finding, payload))

    results: list[dict] = []
    for case_id, kind, scan, finding, payload in cases:
        for rounds in rounds_list:
            for repeat in range(1, args.repeats + 1):
                entry = _run_case(case_id, kind, scan, finding, payload, rounds, repeat)
                results.append(entry)
                print(json.dumps({k: entry[k] for k in ("case", "rounds", "repeat", "elapsed_s", "error")}
                                 | {"mode": entry.get("analysis", {}).get("mode"),
                                    "policy_source": entry.get("analysis", {}).get("policy_source"),
                                    "agreement": entry.get("analysis", {}).get("agreement"),
                                    "stable": entry.get("analysis", {}).get("stable"),
                                    "valid_rounds": entry.get("analysis", {}).get("valid_rounds"),
                                    "same_as_baseline": entry.get("diff", {}).get("same_as_baseline")},
                                 ensure_ascii=False), flush=True)
    summary = _summarize(results)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": args.base_url,
        "model": args.model,
        "rounds": rounds_list,
        "repeats": args.repeats,
        "results": results,
        "summary": summary,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.summary_md:
        md_path = Path(args.summary_md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(_markdown(payload), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("cases", "calls", "llm_calls", "valid_rounds", "stable_calls",
                                              "mode_counts", "policy_source_counts", "fallback_reason_counts",
                                              "round_error_counts", "elapsed_total_s", "elapsed_per_llm_round_avg_s")},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
