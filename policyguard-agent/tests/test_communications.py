"""Consumer communication package invariants."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
C = BASE / "remediation" / "upgrade_packages" / "consumer_collection" / "communications"


def test_notification_docx_and_markdown():
    docx = next(C.glob("消费方通知模板与分发计划_*.docx"))
    doc = Document(docx)
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    assert "二、首次通知模板（邮件）" in headings
    assert "六、分发计划" in headings
    assert len(doc.tables) >= 5

    md = next(C.glob("消费方通知模板与分发计划_*.md"))
    text = md.read_text(encoding="utf-8")
    assert "首次通知" in text
    assert "D+0" in text
    assert "validate_consumer_dependencies.py" in text


def test_distribution_tracker():
    xlsx = C / "分发跟踪表.xlsx"
    wb = load_workbook(xlsx, read_only=True)
    assert wb.sheetnames == ["分发跟踪", "分发计划", "发送记录", "汇总"]
    rows = list(wb["分发跟踪"].iter_rows(min_row=2, values_only=True))
    assert len(rows) == 8
    assert sum(r[2] for r in rows) == 132
    assert all(r[7] == "未发送" for r in rows)
    wb.close()
