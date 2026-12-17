"""Windows scheduled task registration package invariants."""

from __future__ import annotations

import csv
from pathlib import Path

from docx import Document
from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
T = BASE / "deploy" / "windows" / "task_registration"


def test_task_registration_tracker_and_request():
    wb = load_workbook(T / "任务计划注册跟踪表.xlsx", read_only=True)
    assert wb.sheetnames == ["注册申请", "Checklist", "验证记录", "回滚记录", "参数说明"]
    request = [r for r in wb["注册申请"].iter_rows(min_row=2, values_only=True)]
    assert len(request) == 1
    assert request[0][2] == "PolicyGuardAgent"
    assert request[0][13] == "待提交"
    checklist = list(wb["Checklist"].iter_rows(min_row=2, values_only=True))
    assert len(checklist) == 15
    wb.close()

    with (T / "task_registration_request_template.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1
    assert rows[0]["task_name"] == "PolicyGuardAgent"


def test_task_registration_handbook():
    docx = next(T.glob("Windows任务计划注册协调材料_*.docx"))
    doc = Document(docx)
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    assert "四、管理员操作步骤" in headings
    assert "五、验收标准" in headings
    assert "八、通知模板" in headings
    assert len(doc.tables) >= 6

    md = next(T.glob("Windows任务计划注册协调材料_*.md"))
    text = md.read_text(encoding="utf-8")
    assert "install-task.ps1" in text
    assert "uninstall-task.ps1 -StopServices" in text
    assert "no_token=401" in text
