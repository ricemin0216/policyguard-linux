#!/usr/bin/env python3
"""Bounded real-source subset scan over a vuln_sources_300-style corpus.

Deterministic selection: per category (sample-number prefix) the smallest sample
with at least one scanner-supported source file plus a medium sample (smallest
with 20-80 supported files, else the next distinct sample), plus up to three
scale probes (80-150, 150-300, 300-700 supported files). Each sample is scanned
source-only with the vendored engine (no description hints, no execution).

Usage:
  POLICY_GUARD_SEMGREP_CORE=/path/to/semgrep-core \
    .venv/bin/python scripts/sample_vuln_sources.py /path/to/vuln_sources_300 \
      --out /tmp/vuln300_subset_summary.json [--resume]
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))
from policyguard_engine.scanning import ScannerError, scan_directory  # noqa: E402

EXCLUDED = {".git", ".svn", "node_modules", "vendor", "build", "dist",
            "__pycache__", ".venv", ".venv-macos", ".venv-scanner"}
EXTENSIONS = {".py": "python", ".java": "java", ".js": "javascript", ".jsx": "javascript",
              ".ts": "typescript", ".tsx": "typescript", ".php": "php", ".phtml": "php", ".c": "c"}


def scan_meta(root: Path, row: dict) -> dict:
    directory = root / row["本地目录"]
    langs: Counter[str] = Counter()
    support = 0
    support_bytes = 0
    for base, dirs, files in os.walk(directory):
        rel = Path(base).relative_to(directory)
        if any(part in EXCLUDED for part in rel.parts):
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in EXCLUDED]
        for name in files:
            path = Path(base) / name
            if path.is_symlink():
                continue
            language = EXTENSIONS.get(path.suffix.lower())
            if not language:
                continue
            try:
                support_bytes += path.stat().st_size
            except OSError:
                continue
            support += 1
            langs[language] += 1
    return {
        "sample": row["样本号"], "cve": row["CVE"], "repo": row["仓库"], "category": row["漏洞类别"],
        "dir": row["本地目录"], "size_mb": float(row["体积MB"]), "total_files": int(row["源码文件数"]),
        "support": support, "support_mb": round(support_bytes / 1e6, 2), "langs": dict(langs),
        "parent": row["修复前commit(父)"], "fix": row["修复后commit"],
    }


def select(meta: list[dict]) -> list[tuple[str, dict]]:
    categories: dict[str, tuple[str, list[dict]]] = {}
    for item in meta:
        prefix = item["sample"].split("-")[0]
        categories.setdefault(prefix, (item["category"], []))[1].append(item)
    chosen: list[tuple[str, dict]] = []
    for prefix in sorted(categories):
        _category, items = categories[prefix]
        nonzero = sorted([m for m in items if m["support"] > 0],
                         key=lambda m: (m["support"], m["support_mb"], m["sample"]))
        if not nonzero:
            continue
        small = nonzero[0]
        medium = next((m for m in nonzero if 20 <= m["support"] <= 80), None)
        if medium is None:
            medium = next((m for m in nonzero if m is not small and m["support"] >= 5), None)
        if medium is None:
            medium = next((m for m in nonzero if m is not small), None)
        chosen.append(("small", small))
        if medium is not None and medium is not small:
            chosen.append(("medium", medium))
    chosen_ids = {m["sample"] for _, m in chosen}
    rest = [m for m in meta if m["support"] > 0 and m["sample"] not in chosen_ids]
    for label, lo, hi in (("probe_80_150", 80, 150), ("probe_150_300", 150, 300),
                          ("probe_300_700", 300, 700)):
        candidates = sorted([m for m in rest if lo <= m["support"] <= hi],
                            key=lambda m: (m["support"], m["support_mb"], m["sample"]))
        if candidates:
            chosen.append((label, candidates[0]))
            rest = [m for m in rest if m["sample"] != candidates[0]["sample"]]
    return chosen


def changed_files(root: Path, item: dict) -> tuple[list[str] | None, str | None]:
    parent, fix = item["parent"].strip(), item["fix"].strip()
    if not parent or not fix:
        return None, "missing-commit"
    try:
        proc = subprocess.run(
            ["git", "-C", str(root / item["dir"]), "diff", "--name-only", parent, fix],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    if proc.returncode != 0:
        return None, (proc.stderr or "git-failed").strip()[:200]
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()], None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", type=Path, help="vuln_sources_300 directory containing _manifest.csv")
    parser.add_argument("--out", type=Path, required=True, help="summary JSON output path")
    parser.add_argument("--resume", action="store_true", help="reuse completed rows from <out>.jsonl")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out_json = args.out.resolve()
    out_jsonl = out_json.with_suffix(".jsonl")
    rows = list(csv.DictReader(open(root / "_manifest.csv", encoding="utf-8-sig")))
    meta = [scan_meta(root, row) for row in rows]
    chosen = select(meta)
    existing: dict[str, dict] = {}
    if args.resume and out_jsonl.is_file():
        for line in out_jsonl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                record = json.loads(line)
                existing[record["sample"]] = record
    elif not args.resume:
        out_jsonl.write_text("", encoding="utf-8")
    results = []
    print(f"selected {len(chosen)} samples of {len(meta)}; resuming with {len(existing)} done", flush=True)
    for role, item in chosen:
        if item["sample"] in existing:
            results.append(existing[item["sample"]])
            continue
        changed, git_error = changed_files(root, item)
        changed_set = set(changed or [])
        changed_supported = sorted(p for p in changed_set if Path(p).suffix.lower() in EXTENSIONS)
        started = time.monotonic()
        error = None
        result = None
        try:
            result = scan_directory(root / item["dir"])
        except ScannerError as exc:
            error = {"code": exc.code, "message": exc.message}
        except Exception as exc:  # keep the batch alive
            error = {"code": "unexpected", "message": f"{type(exc).__name__}: {exc}"}
        duration = round(time.monotonic() - started, 2)
        findings = (result or {}).get("findings", [])
        types = Counter(f.get("vuln_type") for f in findings)
        sources = Counter(f.get("detection_source") for f in findings)
        record = {
            "role": role, "sample": item["sample"], "cve": item["cve"], "repo": item["repo"],
            "category": item["category"], "dir": item["dir"], "size_mb": item["size_mb"],
            "total_files": item["total_files"], "support_files": item["support"],
            "support_mb": item["support_mb"], "langs": item["langs"],
            "status": (result or {}).get("status", "error"),
            "error": error, "duration_s": duration,
            "files_scanned": (result or {}).get("files_scanned"),
            "findings_count": len(findings), "finding_types": dict(types.most_common()),
            "detection_sources": dict(sources.most_common()),
            "warnings_count": len((result or {}).get("warnings", [])),
            "warnings_head": [str(w)[:160] for w in (result or {}).get("warnings", [])[:3]],
            "engine_version": (result or {}).get("version"),
            "changed_files_count": len(changed_set) if changed is not None else None,
            "changed_supported_files_count": len(changed_supported) if changed is not None else None,
            "git_error": git_error,
            "findings_in_changed_files": len([f for f in findings if f.get("file") in changed_set]),
            "findings_in_changed_supported_files": len(
                [f for f in findings if f.get("file") in set(changed_supported)]),
            "top_findings": [
                {"file": f.get("file"), "line": f.get("line"), "vuln_type": f.get("vuln_type"),
                 "rule_id": f.get("rule_id"), "detection_source": f.get("detection_source")}
                for f in findings[:5]
            ],
        }
        results.append(record)
        with out_jsonl.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(f"{role:14} {item['sample']} {item['repo'][:34]:34} support={item['support']:4} "
              f"status={record['status']:18} dur={duration:6.2f}s findings={len(findings):4} "
              f"types={dict(types.most_common(3))} error={error and error['code']}", flush=True)
    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "root": "vuln_sources_300", "total_samples": len(meta),
        "selected": len(results),
        "categories": sorted({r["category"] for r in results}),
        "results": results,
    }
    out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print("done ->", out_json, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
