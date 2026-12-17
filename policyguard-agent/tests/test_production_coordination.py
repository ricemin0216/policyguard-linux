"""Production SBOM collection coordination package invariants."""

from __future__ import annotations

import csv
from pathlib import Path

from docx import Document
from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
P = BASE / "remediation" / "asset_inventory" / "sbom_collection" / "production_coordination"


def test_production_tracker():
    wb = load_workbook(P / "生产SBOM采集跟踪表_90组.xlsx", read_only=True)
    assert wb.sheetnames == ["分发跟踪", "90组跟踪", "协调计划", "验证记录", "汇总"]
    groups = list(wb["90组跟踪"].iter_rows(min_row=2, values_only=True))
    assert len(groups) == 90
    assert all(r[19] == "待认领" for r in groups)
    owners = list(wb["分发跟踪"].iter_rows(min_row=2, values_only=True))
    assert len(owners) == 7
    assert sum(r[1] for r in owners) == 90
    wb.close()

    with (P / "owner_request_template.csv").open(encoding="utf-8-sig", newline="") as f:
        assert len(list(csv.DictReader(f))) == 7


def test_production_handbook():
    docx = next(P.glob("生产SBOM采集协调手册_*.docx"))
    doc = Document(docx)
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    assert "三、采集标准" in headings
    assert "四、五步流程" in headings
    assert "七、通知模板" in headings
    assert len(doc.tables) >= 7

    md = next(P.glob("生产SBOM采集协调手册_*.md"))
    text = md.read_text(encoding="utf-8")
    assert "production_gate.py" in text
    assert "90/90" in text
    assert "reference" in text
