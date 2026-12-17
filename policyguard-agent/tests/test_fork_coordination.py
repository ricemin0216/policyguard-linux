"""Internal fork coordination package invariants."""

from __future__ import annotations

import csv
from pathlib import Path

from docx import Document
from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
C = BASE / "remediation" / "internal_patches" / "fork_release" / "coordination"


def test_fork_tracker_and_onboarding():
    tracker = C / "fork协调跟踪表_28组.xlsx"
    wb = load_workbook(tracker, read_only=True)
    assert wb.sheetnames == ["fork信息收集", "28组协调", "协调计划", "汇总"]
    rows = list(wb["28组协调"].iter_rows(min_row=2, values_only=True))
    assert len(rows) == 28
    assert sum(1 for r in rows if r[11] in (1, 2, 3, 4)) == 28
    assert all(r[16] == "待协调" for r in rows)
    onboarding = list(wb["fork信息收集"].iter_rows(min_row=2, values_only=True))
    assert len(onboarding) == 28
    assert all(not r[4] for r in onboarding)
    wb.close()

    with (C / "fork_onboarding_template.csv").open(encoding="utf-8-sig", newline="") as f:
        assert len(list(csv.DictReader(f))) == 28


def test_fork_coordination_handbook():
    docx = next(C.glob("内部Fork分支协调手册_*.docx"))
    doc = Document(docx)
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    assert "四、发布流程" in headings
    assert "七、通知模板" in headings
    assert "九、附录：28 个仓库" in headings
    assert len(doc.tables) >= 8

    md = next(C.glob("内部Fork分支协调手册_*.md"))
    text = md.read_text(encoding="utf-8")
    assert "publish_internal_fork.py" in text
    assert "28" in text
    assert "Wave" in text
