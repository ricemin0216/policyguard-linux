#!/usr/bin/env python3
"""Compare static rule-engine baseline with Agent (LLM) strategy analysis.

Default (two curated real samples from examples/compare_samples/samples.json):
    complex      Apache Arrow OSS-Fuzz-28750 (9 languages / 96 extensions / 13 formats, 5216 files)
    concurrency  Apache Tomcat CVE-2018-8037 (Java, 3422 files, concurrency/race category)

Examples:
    # Default: both curated samples, static scanner + Agent (optional LLM)
    PG_AGENT_LLM_BASE_URL=http://127.0.0.1:11435/v1 \
    PG_AGENT_LLM_MODEL=mlx-community/Qwen2.5-7B-Instruct-4bit \
    .venv/bin/python scripts/compare_static_vs_agent.py --rounds 3 \
      --out /tmp/compare.json --summary-md /tmp/compare.md

    # Pick one curated sample, or a custom project ZIP, or legacy built-in samples
    ... --sample complex
    # Include unmapped findings (needs LLM; Agent uses generic draft baseline + LLM)
    ... --include-unmapped
    ... --source-zip examples/demo_project/source.zip --target-base-url https://demo.internal
    ... --cases sql_injection_query.json,xss_reflected.json --include-draft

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
    compare_project_samples,
    default_samples_dir,
    draft_demo_payload,
    empty_report,
    load_sample_manifest,
    project_cases,
    render_markdown,
    render_multi_markdown,
    select_samples,
)
from policyguard_agent.env_file import load_env_file  # noqa: E402


def main() -> int:
    try:
        load_env_file()
    except ValueError as exc:
        print(f"环境配置文件错误：{exc}", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description="Compare static rule-engine baseline and Agent analysis on the same inputs")
    parser.add_argument("--sample", choices=["all", "complex", "concurrency"], default="all",
                        help="Curated sample selection (default all = complex Arrow + concurrency Tomcat)")
    parser.add_argument("--compare-samples-dir", default="",
                        help="Directory containing samples.json and sample zips (default examples/compare_samples)")
    parser.add_argument("--cases", default=None,
                        help="Legacy: comma-separated sample vuln JSON filenames (instead of curated samples)")
    parser.add_argument("--samples-dir", default="", help="Directory containing sample vuln JSON files (legacy --cases)")
    parser.add_argument("--include-draft", action="store_true", help="Legacy: include the demo draft finding")
    parser.add_argument("--source-zip", default="", help="Custom project ZIP to scan; compare per scanned finding")
    parser.add_argument("--include-unmapped", action="store_true",
                        help="Include findings whose vuln_type has no 0.5.7 strategy mapping (Agent uses generic draft baseline + LLM)")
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
    if args.include_unmapped and not (os.environ.get("PG_AGENT_LLM_BASE_URL") and os.environ.get("PG_AGENT_LLM_MODEL")):
        print("警告：--include-unmapped 需要配置 LLM；未配置 LLM 时无映射发现仍会返回 UNSUPPORTED_VULNERABILITY", file=sys.stderr)

    report: dict
    markdown = ""
    legacy = args.source_zip or args.cases is not None or args.include_draft
    if args.source_zip:
        try:
            cases, project_info = project_cases(args.source_zip, args.target_base_url,
                                                include_unsupported=args.include_unmapped)
        except Exception as exc:  # noqa: BLE001 - CLI error reporting
            print(f"错误：{exc}", file=sys.stderr)
            return 1
        if not cases:
            print("警告：静态扫描未发现候选，本次仅输出空对比报告", file=sys.stderr)
        report = compare_payloads(cases, rounds=args.rounds, project_info=project_info) if cases else empty_report(args.rounds, project_info)
        markdown = render_markdown(report)
    elif legacy:
        samples_dir = Path(args.samples_dir) if args.samples_dir else default_samples_dir()
        names = args.cases if args.cases is not None else (DEFAULT_CASES if args.include_draft else "")
        cases_legacy: list[Case] = [build_confirmed_payload(samples_dir, name.strip(), Path(name.strip()).stem)
                                    for name in names.split(",") if name.strip()]
        if args.include_draft:
            cases_legacy.append(draft_demo_payload())
        report = compare_payloads(cases_legacy, rounds=args.rounds) if cases_legacy else empty_report(args.rounds)
        markdown = render_markdown(report)
    else:
        curated_dir = Path(args.compare_samples_dir) if args.compare_samples_dir else ROOT / "examples" / "compare_samples"
        try:
            manifest = load_sample_manifest(curated_dir)
            selected = select_samples(manifest, args.sample)
            selected_pairs = [(item, curated_dir / str(item["archive"])) for item in selected]
            report = compare_project_samples(selected_pairs, rounds=args.rounds, target_base_url=args.target_base_url,
                                             include_unsupported=args.include_unmapped)
        except (OSError, ValueError) as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 1
        markdown = render_multi_markdown(report)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.summary_md:
        md_path = Path(args.summary_md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(markdown, encoding="utf-8")
    if "samples" in report:
        print(json.dumps({
            "summary": report["summary"],
            "samples": [{
                "id": (sub.get("sample") or {}).get("id"),
                "findings": (sub.get("project") or {}).get("findings"),
                "findings_total": (sub.get("project") or {}).get("findings_total"),
                "skipped_unsupported": (sub.get("project") or {}).get("findings_skipped_unsupported"),
                "scan_ms": (sub.get("project") or {}).get("elapsed_ms"),
                "cases": (sub.get("summary") or {}).get("cases"),
                "static_ms": (sub.get("summary") or {}).get("static_total_ms"),
                "agent_ms": (sub.get("summary") or {}).get("agent_total_ms"),
                "mode_counts": (sub.get("summary") or {}).get("mode_counts"),
            } for sub in report["samples"]],
        }, ensure_ascii=False))
    else:
        print(json.dumps(report["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
