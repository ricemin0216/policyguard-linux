"""Business onboarding package invariants."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
B = BASE / "remediation" / "asset_inventory" / "sbom_collection" / "business"


def test_checklist_has_90_groups_and_checklist():
    xlsx = next(B.glob("SBOM提交Checklist_*.xlsx"))
    wb = load_workbook(xlsx, read_only=True)
    assert wb.sheetnames == ["提交前Checklist", "90组提交清单", "常见失败", "汇总"]
    ws = wb["90组提交清单"]
    rows = list(ws.iter_rows(min_row=2, values_only=True))
    assert len(rows) == 90
    assert len({r[0] for r in rows}) == 90
    assert all(r[19] == "待认领" for r in rows)
    checklist = list(wb["提交前Checklist"].iter_rows(min_row=2, values_only=True))
    assert len(checklist) == 15
    wb.close()


def test_guide_docx_and_markdown():
    docx = next(B.glob("业务方SBOM提交指南_*.docx"))
    doc = Document(docx)
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    assert "1. 目的与范围" in headings
    assert "6. 提交 Checklist" in headings
    assert len(doc.tables) >= 5
    assert len([p for p in doc.paragraphs if p.text.strip()]) > 50

    md = next(B.glob("业务方SBOM提交指南_*.md"))
    text = md.read_text(encoding="utf-8")
    assert "生产资产" in text
    assert "提交 Checklist" in text
    assert "make_meta.py" in text
