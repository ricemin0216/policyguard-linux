#!/usr/bin/env python3
"""Compare static rule-engine baseline with Agent (LLM) strategy analysis.

Examples:
    # Built-in confirmed vulnerability cases (+ optional demo draft)
    PG_AGENT_LLM_BASE_URL=http://127.0.0.1:11435/v1 \
    PG_AGENT_LLM_MODEL=mlx-community/Qwen2.5-7B-Instruct-4bit \
    .venv/bin/python scripts/compare_static_vs_agent.py \
      --rounds 3 --include-draft \
      --out /tmp/compare.json --summary-md /tmp/compare.md

    # Scan a real project ZIP first, then compare per finding (with source snippets)
    PG_AGENT_LLM_BASE_URL=http://127.0.0.1:11435/v1 \
    PG_AGENT_LLM_MODEL=mlx-community/Qwen2.5-7B-Instruct-4bit \
    .venv/bin/python scripts/compare_static_vs_agent.py \
      --source-zip examples/demo_project/source.zip --target-base-url https://demo.internal \
      --out /tmp/compare.json --summary-md /tmp/compare.md

Static side: 0.5.7 rule-engine ``generate_finding`` baseline only.
Agent side: ``analyze_policy`` (baseline + optional LLM proposal/explanation,
validation gate, multi-round majority, fallback to baseline).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from policyguard_agent.compare import (  # noqa: E402
    DEFAULT_CASES,
    Case,
    build_confirmed_payload,
    compare_payloads,
    default_samples_dir,
    draft_demo_payload,
    project_cases,
    render_markdown,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare static rule-engine baseline and Agent analysis on the same inputs")
    parser.add_argument("--cases", default=DEFAULT_CASES, help="Comma-separated sample vuln JSON filenames (ignored with --source-zip)")
    parser.add_argument("--samples-dir", default="", help="Directory containing sample vuln JSON files")
    parser.add_argument("--include-draft", action="store_true", help="Include the demo draft finding with a source snippet")
    parser.add_argument("--source-zip", default="", help="Project ZIP to scan with the built-in scanner; compare per scanned finding")
    parser.add_argument("--target-base-url", default="https://demo.internal", help="Target base URL for scanned draft findings")
    parser.add_argument("--rounds", type=int, default=3, help="Agent LLM rounds (1-5, default 3)")
    parser.add_argument("--base-url", default=os.environ.get("PG_AGENT_LLM_BASE_URL", ""),
                        help="OpenAI-compatible base URL (also sets PG_AGENT_LLM_BASE_URL)")
    parser.add_argument("--model", default=os.environ.get("PG_AGENT_LLM_MODEL", ""),
                        help="Model name (also sets PG_AGENT_LLM_MODEL)")
    parser.add_argument("--out", required=True, help="Output JSON report path")
    parser.add_argument("--summary-md", default="", help="Optional Markdown summary path")
    args = parser.parse_args()

    if args.base_url:
        os.environ["PG_AGENT_LLM_BASE_URL"] = args.base_url
    if args.model:
        os.environ["PG_AGENT_LLM_MODEL"] = args.model
    if args.base_url and args.model:
        os.environ.setdefault("PG_AGENT_ANALYSIS_MODE", "llm")
    if not (os.environ.get("PG_AGENT_LLM_BASE_URL") and os.environ.get("PG_AGENT_LLM_MODEL")):
        print("警告：未配置 PG_AGENT_LLM_BASE_URL / PG_AGENT_LLM_MODEL；智能体侧将只走 0.5.7 规则引擎基线（无 LLM 增量）", file=sys.stderr)

    cases: list[Case]
    project_info: dict | None = None
    if args.source_zip:
        try:
            cases, project_info = project_cases(args.source_zip, args.target_base_url)
        except Exception as exc:  # noqa: BLE001 - CLI error reporting
            print(f"错误：{exc}", file=sys.stderr)
            return 1
        if not cases:
            print("警告：静态扫描未发现候选，本次仅输出空对比报告", file=sys.stderr)
    else:
        samples_dir = Path(args.samples_dir) if args.samples_dir else default_samples_dir()
        cases = []
        for name in (part.strip() for part in args.cases.split(",")):
            if not name:
                continue
            cases.append(build_confirmed_payload(samples_dir, name, Path(name).stem))
        if args.include_draft:
            cases.append(draft_demo_payload())

    if not cases:
        report = {
            "generated_at": None, "model": os.environ.get("PG_AGENT_LLM_MODEL"),
            "base_url": os.environ.get("PG_AGENT_LLM_BASE_URL"), "llm_configured": False,
            "rounds": args.rounds, "results": [],
            "summary": {"cases": 0, "rounds": args.rounds, "static_total_ms": 0.0, "static_avg_ms": None,
                        "agent_total_ms": 0.0, "agent_avg_ms": None, "agent_per_round_avg_ms": None,
                        "speed_ratio_avg": None, "static_valid_cases": 0, "agent_valid_cases": 0,
                        "agent_errors": 0, "mode_counts": {}, "policy_source_counts": {}, "stable_calls": 0,
                        "valid_rounds": 0, "llm_rounds": 0, "explanation_calls": 0, "changed_cases": 0,
                        "source_context_cases": 0},
        }
        if project_info:
            report["project"] = project_info
    else:
        report = compare_payloads(cases, rounds=args.rounds, project_info=project_info)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.summary_md:
        md_path = Path(args.summary_md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
