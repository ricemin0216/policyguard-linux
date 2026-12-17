"""Consumer dependency template and validator regression."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
CC = BASE / "remediation" / "upgrade_packages" / "consumer_collection"
TEMPLATE = CC / "消费方依赖清单模板_132.xlsx"
VALIDATOR = CC / "validate_consumer_dependencies.py"


def fill(tmp_path: Path):
    wb = load_workbook(TEMPLATE)
    assets = wb["消费方资产"]
    assets.append(["APP-001", "order-service", "Java 平台组", "张三", "git.example/order",
                   "production", "container", "Java/Maven", "pipeline-1", "pom.xml",
                   "v1.0.0", "sha256:test", "2026-12-13", "已提交", "测试"])
    assets.append(["APP-002", "admin-web", "Node/前端组", "李四", "git.example/admin",
                   "staging", "host", "Node/npm", "pipeline-2", "package-lock.json",
                   "v2.0.0", "/opt/admin/package-lock.json", "2026-12-13", "已提交", "测试"])
    deps = wb["依赖包明细"]
    rows = [
        ["APP-001", "Django", "3.2.12", "PyPI", "requirements.txt", "requirements.txt", "直接", "是", "行 12", ""],
        ["APP-002", "org.apache.camel:camel-core", "4.22.0", "Maven", "pom.xml", "pom.xml", "传递", "是", "dependency:tree", ""],
        ["APP-002", "unknown-package", "1.0.0", "npm", "package-lock.json", "package-lock.json", "直接", "是", "行 3", ""],
    ]
    for i, values in enumerate(rows, 2):
        for j, value in enumerate(values, 1):
            deps.cell(row=i, column=j, value=value)
    path = tmp_path / "consumer_filled.xlsx"
    wb.save(path)
    return path


def run(input_path: Path, out: Path, report: Path):
    return subprocess.run(
        [sys.executable, str(VALIDATOR), "--input", str(input_path),
         "--output", str(out), "--report", str(report)],
        capture_output=True, text=True,
    )


def test_consumer_validator_matches_and_reports(tmp_path):
    inp = fill(tmp_path)
    out = tmp_path / "filled.xlsx"
    report = tmp_path / "report.csv"
    proc = run(inp, out, report)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    wb = load_workbook(out, read_only=True)
    ws = wb["依赖包明细"]
    rows = list(ws.iter_rows(min_row=2, max_row=4, values_only=True))
    wb.close()
    assert rows[0][12] == "受影响"
    assert rows[1][12] == "可能已修复"
    assert rows[2][12] == "未匹配"

    import csv
    with report.open(encoding="utf-8-sig", newline="") as f:
        rep = list(csv.DictReader(f))
    assert len(rep) == 3
    assert {r["影响结论"] for r in rep} == {"受影响", "可能已修复", "未匹配"}


def test_consumer_validator_rejects_unknown_asset(tmp_path):
    inp = fill(tmp_path)
    wb = load_workbook(inp)
    deps = wb["依赖包明细"]
    deps.cell(row=2, column=1, value="APP-999")
    wb.save(inp)
    proc = run(inp, tmp_path / "out.xlsx", tmp_path / "report.csv")
    assert proc.returncode == 1
    assert "unknown asset" in proc.stdout
