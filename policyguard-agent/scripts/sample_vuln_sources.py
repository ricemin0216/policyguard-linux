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
      --out /tmp/vuln300_subset_summary.json [--resume] [--ref fixed|parent]

``--ref parent`` scans a temporary git worktree of the manifest parent
(pre-fix) commit and compares findings with the parent->fix diff files/lines.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))
from policyguard_engine.scanning import ScannerError, scan_directory  # noqa: E402

EXCLUDED = {".git", ".svn", "node_modules", "vendor", "build", "dist",
            "__pycache__", ".venv", ".venv-macos", ".venv-scanner"}
EXTENSIONS = {".py": "python", ".java": "java", ".js": "javascript", ".jsx": "javascript",
              ".ts": "typescript", ".tsx": "typescript", ".php": "php", ".phtml": "php",
              ".c": "c", ".go": "go", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp",
              ".hpp": "cpp", ".hh": "cpp", ".h": "cpp", ".rs": "rust", ".cs": "csharp"}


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


def git_diff_info(root: Path, item: dict) -> dict:
    parent, fix = item["parent"].strip(), item["fix"].strip()
    empty = {"changed_files": [], "changed_supported": [], "ranges": {}, "error": None}
    if not parent or not fix:
        return {**empty, "error": "missing-commit"}
    repo = str(root / item["dir"])
    try:
        names = subprocess.run(
            ["git", "-C", repo, "diff", "--name-only", parent, fix],
            capture_output=True, text=True, timeout=60,
        )
        diff = subprocess.run(
            ["git", "-C", repo, "diff", "--unified=0", "--no-color", parent, fix],
            capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {**empty, "error": f"{type(exc).__name__}: {exc}"}
    if names.returncode != 0 or diff.returncode != 0:
        return {**empty, "error": (names.stderr or diff.stderr or "git-failed").strip()[:200]}
    files = [line.strip() for line in names.stdout.splitlines() if line.strip()]
    ranges: dict[str, list[tuple[int, int]]] = {}
    current: str | None = None
    for line in diff.stdout.splitlines():
        if line.startswith("+++ "):
            raw = line[4:].strip()
            if raw == "/dev/null":
                current = None
            else:
                current = raw[2:] if raw.startswith("b/") else raw
                ranges.setdefault(current, [])
        elif line.startswith("@@ ") and current is not None:
            try:
                old = line.split(" ")[1][1:]
                parts = old.split(",")
                start = int(parts[0])
                count = int(parts[1]) if len(parts) > 1 else 1
            except (IndexError, ValueError):
                continue
            if count > 0:
                ranges[current].append((start, start + count - 1))
    return {
        "changed_files": files,
        "changed_supported": sorted(p for p in files if Path(p).suffix.lower() in EXTENSIONS),
        "ranges": ranges, "error": None,
    }


def _line_hit(ranges: list[tuple[int, int]], line: int, pad: int = 0) -> bool:
    return any(start - pad <= line <= end + pad for start, end in ranges)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", type=Path, help="vuln_sources_300 directory containing _manifest.csv")
    parser.add_argument("--out", type=Path, required=True, help="summary JSON output path")
    parser.add_argument("--resume", action="store_true", help="reuse completed rows from <out>.jsonl")
    parser.add_argument("--ref", choices=("fixed", "parent"), default="fixed",
                        help="scan the checked-out fixed tree or a temporary worktree of the parent (pre-fix) commit")
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--select-from", type=Path,
                            help="reuse sample ids and roles from an existing summary JSON (apples-to-apples rerun)")
    comparison.add_argument("--sample-ids", help="comma-separated sample ids to scan (in manifest order)")
    parser.add_argument("--role", default="selected", help="role label used with --sample-ids")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out_json = args.out.resolve()
    out_jsonl = out_json.with_suffix(".jsonl")
    rows = list(csv.DictReader(open(root / "_manifest.csv", encoding="utf-8-sig")))
    meta = [scan_meta(root, row) for row in rows]
    chosen = select(meta)
    if args.select_from:
        prior = json.loads(args.select_from.read_text(encoding="utf-8"))
        prior_roles = {item["sample"]: item.get("role", "selected") for item in prior.get("results", [])}
        chosen = [(prior_roles[m["sample"]], m) for m in meta if m["sample"] in prior_roles]
    elif args.sample_ids:
        wanted = {item.strip() for item in args.sample_ids.split(",") if item.strip()}
        chosen = [(args.role, m) for m in meta if m["sample"] in wanted]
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
        info = git_diff_info(root, item)
        changed_set = set(info["changed_files"])
        changed_supported = info["changed_supported"]
        ranges = info["ranges"]
        git_error = info["error"]
        scan_root = root / item["dir"]
        worktree: tempfile.TemporaryDirectory[str] | None = None
        error = None
        result = None
        if args.ref == "parent":
            if not item["parent"].strip():
                error = {"code": "missing_parent_commit", "message": "manifest has no parent commit"}
            else:
                worktree = tempfile.TemporaryDirectory(prefix="pg-parent-")
                try:
                    added = subprocess.run(
                        ["git", "-C", str(root / item["dir"]), "worktree", "add", "--detach", "--force",
                         worktree.name, item["parent"]],
                        capture_output=True, text=True, timeout=120,
                    )
                except (OSError, subprocess.SubprocessError) as exc:
                    added = None
                    error = {"code": "worktree_failed", "message": f"{type(exc).__name__}: {exc}"}
                if added is not None and added.returncode != 0:
                    error = {"code": "worktree_failed", "message": (added.stderr or "git worktree add failed").strip()[:200]}
                if error is not None:
                    worktree.cleanup()
                    worktree = None
                else:
                    scan_root = Path(worktree.name)
        started = time.monotonic()
        try:
            if error is None:
                result = scan_directory(scan_root)
        except ScannerError as exc:
            error = {"code": exc.code, "message": exc.message}
        except Exception as exc:  # keep the batch alive
            error = {"code": "unexpected", "message": f"{type(exc).__name__}: {exc}"}
        finally:
            if worktree is not None:
                subprocess.run(
                    ["git", "-C", str(root / item["dir"]), "worktree", "remove", "--force", worktree.name],
                    capture_output=True, text=True, timeout=120,
                )
                worktree.cleanup()
                subprocess.run(
                    ["git", "-C", str(root / item["dir"]), "worktree", "prune"],
                    capture_output=True, text=True, timeout=60,
                )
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
            "ref": args.ref,
            "changed_files_count": len(changed_set),
            "changed_supported_files_count": len(changed_supported),
            "changed_line_ranges_count": sum(len(v) for v in ranges.values()),
            "git_error": git_error,
            "findings_in_changed_files": len([f for f in findings if f.get("file") in changed_set]),
            "findings_in_changed_supported_files": len(
                [f for f in findings if f.get("file") in set(changed_supported)]),
            "findings_in_changed_old_lines": len([
                f for f in findings if _line_hit(ranges.get(str(f.get("file")), []), int(f.get("line", 0)))]),
            "findings_near_changed_old_lines": len([
                f for f in findings if _line_hit(ranges.get(str(f.get("file")), []), int(f.get("line", 0)), 3)]),
            "fix_line_hits": [
                {"file": f.get("file"), "line": f.get("line"), "vuln_type": f.get("vuln_type")}
                for f in findings if _line_hit(ranges.get(str(f.get("file")), []), int(f.get("line", 0)), 3)][:10],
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
        "root": "vuln_sources_300", "ref": args.ref, "total_samples": len(meta),
        "selected": len(results),
        "categories": sorted({r["category"] for r in results}),
        "results": results,
    }
    out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print("done ->", out_json, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
