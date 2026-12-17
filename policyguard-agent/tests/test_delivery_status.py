"""Full delivery status/timeline report invariants."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
D = BASE / "docs"


def test_delivery_report_docx():
    docx = next(D.glob("PolicyGuard_全量交付物状态与时间线_*.docx"))
    doc = Document(docx)
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    assert "二、状态总览" in headings
    assert "五、时间线" in headings
    assert "七、阻塞与外部依赖" in headings
    assert len(doc.tables) >= 5


def test_delivery_dashboard_xlsx():
    xlsx = next(D.glob("交付物状态汇总_*.xlsx"))
    wb = load_workbook(xlsx, read_only=True)
    assert wb.sheetnames == ["总览", "时间线", "交付物", "阻塞", "运行态"]
    overview = list(wb["总览"].iter_rows(min_row=2, values_only=True))
    timeline = list(wb["时间线"].iter_rows(min_row=2, values_only=True))
    assert len(overview) >= 13
    assert len(timeline) == 6
    assert any("90/90" in str(r[2]) for r in overview)
    assert any("2026-12-14" in str(r[0]) for r in timeline)
    assert any("非预期异常" in str(r[2]) for r in overview)
    wb.close()
