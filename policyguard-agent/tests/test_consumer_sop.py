"""Consumer dependency collection SOP invariants."""

from __future__ import annotations

from pathlib import Path

from docx import Document

BASE = Path(__file__).resolve().parents[1]
CC = BASE / "remediation" / "upgrade_packages" / "consumer_collection"


def test_consumer_sop_docx_and_markdown():
    docx = next(CC.glob("消费方依赖清单采集SOP_*.docx"))
    doc = Document(docx)
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    assert "1. 目的与范围" in headings
    assert "4. 标准操作流程" in headings
    assert "4.4 步骤 4：运行采集与校验" in headings
    assert "6. 质量门与 Checklist" in headings
    assert "10. 附录" in headings
    assert len(doc.tables) >= 7
    paragraphs = [p for p in doc.paragraphs if p.text.strip()]
    assert len(paragraphs) > 80

    md = next(CC.glob("消费方依赖清单采集SOP_*.md"))
    text = md.read_text(encoding="utf-8")
    for needle in (
        "collect_consumer_dependencies.py",
        "validate_consumer_dependencies.py",
        "cyclonedx",
        "pip-list",
        "requirements",
        "退出码",
        "待确认",
        "submissions/",
        "本地自扫",
        "质量门与 Checklist",
        "不得伪造版本",
    ):
        assert needle in text, needle
