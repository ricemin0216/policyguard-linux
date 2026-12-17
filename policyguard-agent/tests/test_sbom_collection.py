"""Invariants and validator regression for the 90-group SBOM templates."""

from __future__ import annotations

import csv
import subprocess
import sys
from collections import Counter
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
SBOM = BASE / "remediation" / "asset_inventory" / "sbom_collection"


def test_templates_cover_90_groups():
    wb = load_workbook(SBOM / "sbom_collection_90.xlsx", read_only=True)
    ws = wb["采集清单"]
    rows = list(ws.iter_rows(min_row=2, values_only=True))
    wb.close()
    assert len(rows) == 90
    assert len({r[0] for r in rows}) == 90
    assert all(r[0].startswith("PG-") for r in rows)
    assert all(r[13].endswith(".cdx.json") for r in rows)
    assert Counter(r[23] for r in rows) == {"待采集": 90}

    total = 0
    for path in (SBOM / "by_owner").glob("*.csv"):
        with path.open(encoding="utf-8-sig", newline="") as f:
            total += sum(1 for _ in csv.DictReader(f))
    assert total == 90

    with (SBOM / "submission_manifest.csv").open(encoding="utf-8-sig", newline="") as f:
        assert sum(1 for _ in csv.DictReader(f)) == 90


def test_validator_with_synthetic_sboms(tmp_path):
    out = tmp_path / "filled.xlsx"
    report = tmp_path / "report.csv"
    proc = subprocess.run(
        [
            sys.executable,
            str(SBOM / "validate_sbom_submissions.py"),
            "--submissions", str(SBOM / "testdata" / "submissions"),
            "--output", str(out),
            "--report", str(report),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr

    wb = load_workbook(out, read_only=True)
    ws = wb["采集清单"]
    rows = {r[0]: r for r in ws.iter_rows(min_row=2, values_only=True)}
    wb.close()
    assert rows["PG-001"][17] == "3.2.0"
    assert rows["PG-001"][19] == "受影响"
    assert rows["PG-008"][19] == "可能已修复"
    assert rows["PG-009"][18] == "已匹配"
    assert rows["PG-017"][19] == "受影响"
    assert rows["PG-002"][23] == "需补充"
    assert rows["PG-001"][23] == "已校验"
    assert rows["PG-005"][23] == "待采集"

    with report.open(encoding="utf-8-sig", newline="") as f:
        counts = Counter(r["状态"] for r in csv.DictReader(f))
    assert counts["已校验"] == 4
    assert counts["需补充"] == 1
    assert counts["未提交"] == 85


def test_real_pilot_artifacts():
    pilot = SBOM / "real_pilot"
    files = list((pilot / "submissions").glob("PG-*.cdx.json"))
    assert len(files) == 6
    with (pilot / "real_pilot_report.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = {r["组 ID"]: r for r in csv.DictReader(f) if r.get("文件")}
    assert len(rows) == 6
    assert rows["PG-001"]["影响结论"] == "受影响"
    assert rows["PG-002"]["影响结论"] == "受影响"
    assert rows["PG-005"]["影响结论"] == "可能已修复"
    assert rows["PG-049"]["影响结论"] == "可能已修复"
    with (pilot / "provenance.csv").open(encoding="utf-8-sig", newline="") as f:
        provenance = list(csv.DictReader(f))
    assert len(provenance) == 6
    assert all(len(r["制品 SHA256"]) == 64 for r in provenance)


def test_artifact_reference_coverage():
    ref = SBOM / "artifact_reference"
    files = list((ref / "submissions").glob("PG-*.cdx.json"))
    assert len(files) == 90
    with (ref / "reference_report.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    checked = [r for r in rows if r.get("文件")]
    assert len(checked) == 90
    assert sum(1 for r in checked if r["状态"] == "已校验") == 90
    assert sum(1 for r in rows if r["状态"] == "未提交") == 0
    with (ref / "provenance_all.csv").open(encoding="utf-8-sig", newline="") as f:
        provenance = list(csv.DictReader(f))
    assert len(provenance) == 90
    assert all(len(r["sbom_sha256"]) == 64 for r in provenance)
    with (ref / "missing_groups.csv").open(encoding="utf-8-sig", newline="") as f:
        assert sum(1 for _ in csv.DictReader(f)) == 0
