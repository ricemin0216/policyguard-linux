"""CI gate for the SBOM collection chain.

1. Regenerates the labelled dry-run and asserts the expected verdicts.
2. If real files exist in submissions/, validates them and fails on
   unparseable/unmatched submitted files.
3. Writes ci_summary.json / ci_summary.md for the CI artifact.
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parent.parent
DRY = BASE / "dry_run"
CI = BASE / "ci"
EXPECTED = {
    "PG-001": ("受影响", "已校验"),
    "PG-009": ("受影响", "已校验"),
    "PG-017": ("受影响", "已校验"),
    "PG-005": ("可能已修复", "已校验"),
    "PG-008": ("受影响", "已校验"),
    "PG-002": ("受影响", "已校验"),
    "PG-010": ("未匹配", "需补充"),
}


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-submissions", action="store_true")
    parser.add_argument("--submissions", default=str(BASE / "submissions"))
    args = parser.parse_args()
    CI.mkdir(exist_ok=True)

    dry = run([sys.executable, str(DRY / "make_dry_run.py")])
    if dry.returncode != 0:
        raise SystemExit(f"dry-run failed:\n{dry.stdout}\n{dry.stderr}")

    wb = load_workbook(DRY / "sbom_collection_90_dryrun.xlsx", read_only=True)
    ws = wb["采集清单"]
    rows = {r[0]: r for r in ws.iter_rows(min_row=2, values_only=True)}
    wb.close()

    failures = []
    cases = []
    for group, expected in EXPECTED.items():
        row = rows.get(group)
        if not row:
            failures.append(f"{group}: missing row")
            continue
        actual = (row[19], row[23])
        if actual != expected:
            failures.append(f"{group}: expected {expected}, got {actual}")
        cases.append({
            "group": group,
            "repo": row[2],
            "target": row[5],
            "versions": row[17],
            "match": row[18],
            "conclusion": row[19],
            "status": row[23],
        })

    status = Counter(str(r[23]) for r in rows.values())
    if status.get("已校验") != 6 or status.get("需补充") != 1 or status.get("待采集") != 83:
        failures.append(f"unexpected dry-run counts: {dict(status)}")

    submission_result = {"checked": 0, "failed": 0, "note": "not requested"}
    if args.check_submissions:
        submission_result = validate_real_submissions(Path(args.submissions))

    summary = {
        "at": datetime.now(timezone.utc).isoformat(),
        "dry_run": {
            "cases": cases,
            "counts": dict(status),
        },
        "submissions": submission_result,
        "failures": failures,
        "status": "failed" if failures or submission_result["failed"] else "passed",
    }
    (CI / "ci_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# SBOM collection CI summary",
        "",
        f"- status: **{summary['status']}**",
        f"- dry-run checked: {status.get('已校验', 0)}",
        f"- dry-run needs supplement: {status.get('需补充', 0)}",
        f"- dry-run pending: {status.get('待采集', 0)}",
        f"- real submissions checked: {submission_result['checked']}",
        f"- real submission failures: {submission_result['failed']}",
        "",
        "| group | repo | versions | conclusion | status |",
        "| --- | --- | --- | --- | --- |",
    ]
    for case in cases:
        lines.append(f"| {case['group']} | {case['repo']} | {case['versions'] or '-'} | {case['conclusion']} | {case['status']} |")
    if failures:
        lines += ["", "## Failures", ""] + [f"- {f}" for f in failures]
    (CI / "ci_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"dry-run counts: {dict(status)}")
    print(f"real submissions: {submission_result}")
    if failures:
        for failure in failures:
            print("FAIL:", failure)
        raise SystemExit(1)
    if submission_result.get("failed"):
        print(f"FAIL: {submission_result['failed']} submitted SBOM(s) need supplement: {submission_result.get('failed_groups', [])}")
        raise SystemExit(1)
    print("CI gate passed")


def validate_real_submissions(subs: Path):
    files = [p for p in subs.glob("*.json") if p.is_file()]
    if not files:
        return {"checked": 0, "failed": 0, "note": "no real submissions"}
    out = CI / "submissions_filled.xlsx"
    report = CI / "submissions_report.csv"
    proc = run([
        sys.executable, str(BASE / "validate_sbom_submissions.py"),
        "--submissions", str(subs), "--output", str(out), "--report", str(report),
    ])
    if proc.returncode != 0:
        return {"checked": len(files), "failed": len(files), "note": proc.stderr[-500:]}
    with report.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    submitted = [r for r in rows if r.get("文件")]
    failed = [r for r in submitted if r["状态"] == "需补充"]
    return {
        "checked": len(submitted),
        "failed": len(failed),
        "failed_groups": [r["组 ID"] for r in failed],
        "note": "ok" if not failed else "submitted SBOM needs supplement",
    }


if __name__ == "__main__":
    main()
