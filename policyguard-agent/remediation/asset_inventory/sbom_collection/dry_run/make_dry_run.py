"""Run a labelled SBOM collection dry-run on a few template groups.

The SBOM files are synthetic fixtures. They exercise matching and version
comparison, but must not be treated as real asset inventory.
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parent
PARENT = BASE.parent
TEMPLATE = PARENT / "sbom_collection_90.xlsx"

# group -> list of components; expected conclusion/status for the dry run
CASES = {
    "PG-001": {
        "repo": "apache/tika",
        "components": [{"group": "org.apache.tika", "name": "tika-core", "version": "3.2.0", "purl": "pkg:maven/org.apache.tika/tika-core@3.2.0"}],
        "expected": ("受影响", "已校验"),
    },
    "PG-009": {
        "repo": "apache/camel",
        "components": [{"group": "org.apache.camel", "name": "camel-core", "version": "4.20.0", "purl": "pkg:maven/org.apache.camel/camel-core@4.20.0"}],
        "expected": ("受影响", "已校验"),
    },
    "PG-017": {
        "repo": "Automattic/mongoose",
        "components": [{"name": "mongoose", "version": "8.8.3", "purl": "pkg:npm/mongoose@8.8.3"}],
        "expected": ("受影响", "已校验"),
    },
    "PG-005": {
        "repo": "alanshaw/markdown-pdf",
        "components": [{"name": "markdown-pdf", "version": "9.0.0", "purl": "pkg:npm/markdown-pdf@9.0.0"}],
        "expected": ("可能已修复", "已校验"),
    },
    "PG-008": {
        "repo": "apache/airflow",
        "components": [{"name": "apache-airflow", "version": "2.8.0", "purl": "pkg:pypi/apache-airflow@2.8.0"}],
        "expected": ("受影响", "已校验"),
    },
    "PG-002": {
        "repo": "trailofbits/fickling",
        "components": [{"name": "fickling", "version": "0.1.5", "purl": "pkg:pypi/fickling@0.1.5"}],
        "expected": ("受影响", "已校验"),
    },
    "PG-010": {
        "repo": "apache/dolphinscheduler",
        "components": [{"name": "unrelated-lib", "version": "1.0.0", "purl": "pkg:npm/unrelated-lib@1.0.0"}],
        "expected": ("未匹配", "需补充"),
    },
}


def sbom(components):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "tools": [{"name": "policyguard-dryrun", "version": "1.0"}],
            "properties": [{"name": "policyguard.dry_run", "value": "true"}],
        },
        "components": [dict(type="library", **c) for c in components],
    }


def main():
    out = BASE / "sbom_collection_90_dryrun.xlsx"
    report = BASE / "dry_run_report.csv"
    subs = BASE / "submissions"
    subs.mkdir(parents=True, exist_ok=True)
    for old in subs.glob("*.json"):
        old.unlink()

    for group, case in CASES.items():
        path = subs / f"{group}_{case['repo'].replace('/', '__')}__dryrun.cdx.json"
        path.write_text(json.dumps(sbom(case["components"]), ensure_ascii=False, indent=2), encoding="utf-8")

    # second deployment unit for mongoose, older version -> multiple versions
    extra = sbom([{"name": "mongoose", "version": "8.7.0", "purl": "pkg:npm/mongoose@8.7.0"}])
    (subs / "PG-017_Automattic__mongoose__prod__dryrun.cdx.json").write_text(
        json.dumps(extra, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    proc = subprocess.run(
        [sys.executable, str(PARENT / "validate_sbom_submissions.py"),
         "--submissions", str(subs), "--output", str(out), "--report", str(report)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout)
    print(proc.stdout.strip())

    wb = load_workbook(out, read_only=True)
    ws = wb["采集清单"]
    rows = {r[0]: r for r in ws.iter_rows(min_row=2, values_only=True)}
    wb.close()

    lines = [
        "# SBOM 采集 dry-run 结果",
        "",
        "日期：2026-12-11",
        "",
        "> 本次输入是合成 SBOM，只用于验证采集和判定链路，**不是真实资产版本**。",
        "",
        "| 组 ID | 仓库 | 目标版本 | SBOM 版本 | 匹配 | 结论 | 状态 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    failures = []
    for group, case in CASES.items():
        row = rows[group]
        actual = (row[19], row[23])
        if actual != case["expected"]:
            failures.append(f"{group}: expected {case['expected']}, got {actual}")
        lines.append(
            f"| {group} | {row[2]} | {row[5]} | {row[17]} | {row[18]} | {row[19]} | {row[23]} |"
        )
    counts = {}
    for row in rows.values():
        counts[row[23]] = counts.get(row[23], 0) + 1
    lines += [
        "",
        "## 统计",
        "",
        f"- 已校验：{counts.get('已校验', 0)}",
        f"- 需补充：{counts.get('需补充', 0)}",
        f"- 待采集：{counts.get('待采集', 0)}",
        "",
        "## 边界",
        "",
        "- PG-017 提交了两个部署单元（8.8.3 与 8.7.0），校验器标记“多个版本”，因存在低于目标的版本判定为受影响。",
        "- PG-010 的 SBOM 不含目标组件，校验器没有编造版本，标为需补充。",
        "- 真实采集仍需业务提供部署单元和 SBOM；本 dry-run 不写回生产 submissions/。",
    ]
    if failures:
        lines += ["", "## 不符合预期的用例", ""] + [f"- {f}" for f in failures]
    (BASE / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    if failures:
        raise SystemExit("; ".join(failures))
    print("dry-run summary written")


if __name__ == "__main__":
    main()
