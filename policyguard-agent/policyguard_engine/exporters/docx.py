"""校验结果与策略建议的 Word 文档导出"""

import io
import json
from datetime import datetime

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Pt

from policyguard_engine.models.policy import Policy
from policyguard_engine.models.report import ValidationReport
from policyguard_engine.models.vuln import VulnRecord

_BODY_FONT = "宋体"
_MONO_FONT = "Consolas"


def _cn(run, size: float | None = None, mono: bool = False, bold: bool = False) -> None:
    name = _MONO_FONT if mono else _BODY_FONT
    run.font.name = name
    run._element.rPr.rFonts.set(qn("w:eastAsia"), name)
    if size is not None:
        run.font.size = Pt(size)
    run.bold = bold


def _heading(doc: Document, text: str, level: int = 1) -> None:
    head = doc.add_heading(text, level=level)
    for run in head.runs:
        _cn(run, size=16 if level == 1 else 13, bold=True)


def _paragraph(doc: Document, text: str, size: float = 10.5) -> None:
    para = doc.add_paragraph()
    _cn(para.add_run(text), size=size)


def _table(doc: Document, headers: list[str], rows: list[list[str]]) -> None:
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    for i, header in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = header
        for para in cell.paragraphs:
            for run in para.runs:
                _cn(run, size=9, bold=True)
    for row in rows:
        cells = table.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = str(value)
            for para in cells[i].paragraphs:
                for run in para.runs:
                    _cn(run, size=9)
    doc.add_paragraph()


def _code_block(doc: Document, content: str) -> None:
    for line in content.splitlines() or [""]:
        para = doc.add_paragraph()
        para.paragraph_format.space_after = Pt(0)
        _cn(para.add_run(line), size=8, mono=True)


def _json_block(doc: Document, data: dict) -> None:
    _code_block(doc, json.dumps(data, ensure_ascii=False, indent=2))


def build_docx_report(
    vuln: VulnRecord,
    policy: Policy,
    validation: ValidationReport,
    rendered: dict[str, object],
) -> bytes:
    doc = Document()

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _cn(title.add_run("临时防护策略建议与校验报告"), size=18, bold=True)
    meta = doc.add_paragraph()
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _cn(
        meta.add_run(
            f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}    "
            f"策略编号: {policy.policy_id}"
        ),
        size=9,
    )

    _heading(doc, "一、漏洞信息")
    poc = vuln.poc
    _table(
        doc,
        ["字段", "内容"],
        [
            ["漏洞编号", vuln.vuln_id],
            ["漏洞类型", vuln.vuln_type],
            ["CWE", vuln.cwe or "-"],
            ["漏洞标题", vuln.title],
            ["严重级别", vuln.severity.value],
            ["验证对象", f"{vuln.target.scheme}://{vuln.target.host}:{vuln.target.port or ''}"],
            ["复现条件(方法)", poc.method],
            ["复现条件(URI)", poc.uri],
            ["复现条件(参数)", json.dumps(poc.query, ensure_ascii=False) or "-"],
            ["复现条件(请求体)", (poc.body or "-")[:200]],
            ["复现条件(源IP)", poc.client_ip or "-"],
        ],
    )

    _heading(doc, "二、临时防护策略建议")
    _paragraph(doc, f"共生成 {len(policy.rules)} 条临时防护规则，有效期 {policy.ttl_hours} 小时，修复后应移除。")
    _table(
        doc,
        ["规则ID", "策略类型", "匹配条件", "动作", "优先级", "有效期(h)", "适用产品"],
        [
            [
                rule.rule_id,
                rule.type,
                "; ".join(
                    f"{c.field} {c.op} {c.value or ''}".strip() for c in rule.conditions
                ),
                rule.action,
                str(rule.priority),
                str(rule.ttl_hours),
                ", ".join(rule.products),
            ]
            for rule in policy.rules
        ],
    )

    _heading(doc, "三、防护配置建议")
    if "modsecurity" in rendered:
        _heading(doc, "3.1 WAF（ModSecurity SecRule）", level=2)
        _code_block(doc, str(rendered["modsecurity"]))
    if "openrasp" in rendered:
        _heading(doc, "3.2 RASP（OpenRASP）", level=2)
        _json_block(doc, rendered["openrasp"])  # type: ignore[arg-type]
    if "apisix" in rendered:
        _heading(doc, "3.3 API 网关（APISIX/Kong 类）", level=2)
        _json_block(doc, rendered["apisix"])  # type: ignore[arg-type]
    if "abstract" in rendered:
        _heading(doc, "3.4 通用抽象格式（厂商无关）", level=2)
        _json_block(doc, rendered["abstract"])  # type: ignore[arg-type]

    _heading(doc, "四、完整性检查结果")
    _paragraph(
        doc,
        "结论: " + ("通过" if validation.integrity_passed else "未通过"),
    )
    if validation.integrity_issues:
        _table(
            doc,
            ["规则ID", "问题代码", "级别", "说明"],
            [
                [i.rule_id, i.code, i.severity, i.message]
                for i in validation.integrity_issues
            ],
        )
    else:
        _paragraph(doc, "未发现完整性缺陷（必填字段、语法、PoC 覆盖度、有效期均正常）。")

    _heading(doc, "五、冲突检查结果")
    _paragraph(doc, "结论: " + ("无冲突" if validation.conflict_free else "存在冲突"))
    if validation.conflict_issues:
        _table(
            doc,
            ["规则A", "规则B", "冲突类型", "说明"],
            [
                [c.rule_a, c.rule_b, c.code, c.message]
                for c in validation.conflict_issues
            ],
        )
    else:
        _paragraph(doc, "未发现规则矛盾、遮蔽或冗余。")

    buffer = io.BytesIO()
    doc.save(buffer)
    return buffer.getvalue()
