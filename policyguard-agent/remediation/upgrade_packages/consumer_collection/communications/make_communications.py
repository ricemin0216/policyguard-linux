"""Generate consumer notification templates and the distribution plan."""

from __future__ import annotations

from collections import Counter
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.datavalidation import DataValidation

BASE = Path(__file__).resolve().parent
CC = BASE.parent
UPGRADES = CC.parent / "upgrade_workpackages.xlsx"
TODAY = date.today().isoformat()
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True)
THIN = Side(style="thin", color="D9D9D9")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def load_owner_counts():
    wb = load_workbook(UPGRADES, read_only=True)
    ws = wb["升级工单"]
    owners = Counter()
    for row in ws.iter_rows(min_row=2, values_only=True):
        owners[row[8]] += 1
    wb.close()
    return owners


def setup_doc():
    doc = Document()
    section = doc.sections[0]
    section.top_margin = Cm(2.0)
    section.bottom_margin = Cm(2.0)
    section.left_margin = Cm(2.2)
    section.right_margin = Cm(2.2)
    normal = doc.styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal.font.size = Pt(10.5)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    for style in ("Title", "Heading 1", "Heading 2"):
        s = doc.styles[style]
        s.font.name = "Microsoft YaHei"
        s.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    return doc


def shade_cell(cell, color="F2F2F2"):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), color)
    tcPr.append(shd)


def template_box(doc, text):
    table = doc.add_table(rows=1, cols=1)
    table.style = "Table Grid"
    cell = table.cell(0, 0)
    shade_cell(cell)
    cell.text = ""
    first = True
    for line in text.strip("\n").splitlines():
        p = cell.paragraphs[0] if first else cell.add_paragraph()
        first = False
        p.paragraph_format.space_after = Pt(2)
        p.add_run(line if line else " ").font.size = Pt(9)
    doc.add_paragraph()


def build_docx(owners):
    doc = setup_doc()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("消费方依赖清单收集\n通知模板与分发计划")
    r.bold = True
    r.font.size = Pt(24)
    r.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run(f"版本 1.0 · {TODAY} · 132 个升级包 / 8 个协调组").font.size = Pt(11)
    doc.add_page_break()

    doc.add_heading("一、执行摘要", level=1)
    doc.add_paragraph(
        "本次收集的目标是确认 132 个升级包在各业务系统中的实际使用情况。"
        "请各团队按模板填写资产和依赖明细，运行校验器，把填写后的工作簿和报告提交到指定目录。"
    )
    doc.add_paragraph("需要各团队完成：")
    for text in [
        "认领本团队的包索引，确认接口人和资产范围；",
        "使用模板填写消费方资产和依赖包明细；",
        "运行 validate_consumer_dependencies.py 生成匹配报告；",
        "提交填写后的 xlsx 和 report.csv，并回复确认。",
    ]:
        doc.add_paragraph(text, style="List Bullet")
    doc.add_paragraph(
        "时间建议：D+0 发出通知，D+1 确认接口人，D+3 提交首批，D+7 完成主体，D+14 收尾。"
        "具体日期由项目组按组织节奏替换。"
    )

    doc.add_heading("二、首次通知模板（邮件）", level=1)
    template_box(
        doc,
        """主题：【行动】请于 {{截止日期}} 前提交 {{团队}} 消费方依赖清单（132 个升级包）

收件人：{{团队接口人}}
抄送：{{安全接口人}}；{{项目协调人}}

各位好：

为确认 PolicyGuard 132 个升级包在业务系统中的实际使用情况，请协助完成本团队的消费方依赖清单。

需要完成：
1. 在 132 升级包索引中确认本团队相关包和资产范围；
2. 按模板填写“消费方资产”和“依赖包明细”；
3. 运行校验器生成匹配报告；
4. 将填写后的 xlsx 和 report.csv 提交到 {{提交目录/链接}}。

模板与说明：
- 模板：{{模板链接/附件}}
- 填写说明与校验器：{{README 链接}}
- 本团队包索引：{{by_owner 链接}}

时间：请在 {{截止日期}} 前提交。
注意：当前版本必须来自 lockfile、构建产物或运行环境，不要填目标版本；不要提交 token、密码、私钥或完整构建日志。

收到请回复“已收到 + 接口人姓名”。如有疑问，请在 {{群/工单}} 中反馈。

谢谢！""",
    )

    doc.add_heading("三、IM 简短通知", level=1)
    template_box(
        doc,
        """【消费方依赖清单收集】
各位好，请协助确认 132 个升级包在本团队系统中的实际使用情况。
模板：{{模板链接}}
填写说明：{{README 链接}}
请在 {{截止日期}} 前提交填写后的 xlsx + 校验报告，并回复接口人。
注意：版本来自 lockfile/构建产物，不要填目标版本，不要放 token/密码。""",
    )

    doc.add_heading("四、提醒/催办模板（D+3）", level=1)
    template_box(
        doc,
        """主题：【提醒】{{团队}} 消费方依赖清单尚未提交（截止 {{截止日期}}）

各位好：
目前尚未收到 {{团队}} 的消费方依赖清单。请确认：
1. 是否已认领包索引和资产范围；
2. 是否缺少 lockfile 或构建产物；
3. 是否需要我们协助运行校验器。

如已完成，请忽略本提醒并回复提交路径；如遇阻塞，请回复具体原因和预计完成时间。
谢谢！""",
    )

    doc.add_heading("五、提交确认模板", level=1)
    template_box(
        doc,
        """主题：【已收到】{{团队}} 消费方依赖清单

已收到 {{团队}} 提交的：
- 清单：{{文件名}}
- 报告：{{report 文件名}}
- 资产数：{{n}}；依赖行：{{m}}；匹配工单：{{k}}；受影响：{{a}}

我们将进行抽查和汇总；如字段缺失会另行反馈。感谢配合！""",
    )

    doc.add_heading("六、分发计划", level=1)
    doc.add_paragraph("第一波发送给 8 个升级协调组，由协调组确认接口人并转发给实际消费方：")
    table = doc.add_table(rows=1, cols=2)
    table.style = "Light Grid Accent 1"
    table.rows[0].cells[0].text = "协调组"
    table.rows[0].cells[1].text = "负责包数"
    for owner, count in owners.most_common():
        cells = table.add_row().cells
        cells[0].text = owner
        cells[1].text = str(count)
    doc.add_paragraph()
    doc.add_paragraph("分发渠道：")
    for text in [
        "邮件：正式通知 + 模板/说明附件；",
        "IM 群：短通知 + 链接，便于快速确认；",
        "仓库/工单：模板、README、校验器、by_owner 索引；",
        "例会：第一周同步进度和阻塞。",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    doc.add_heading("七、时间表与跟踪", level=1)
    table = doc.add_table(rows=1, cols=3)
    table.style = "Light Grid Accent 1"
    for i, name in enumerate(["时间", "动作", "产出"]):
        table.rows[0].cells[i].text = name
    plan = [
        ("D+0", "发出首次通知/IM，附模板和索引", "发送记录"),
        ("D+1", "确认各团队接口人和资产范围", "接口人清单"),
        ("D+3", "首批提交；未响应团队提醒", "首批 xlsx/report"),
        ("D+7", "主体提交；校验失败项反馈", "覆盖率、问题清单"),
        ("D+14", "收尾；未提交升级到项目组", "最终覆盖报告"),
        ("D+16", "复盘并进入升级排期", "结论与后续计划"),
    ]
    for row in plan:
        cells = table.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = value

    doc.add_paragraph()
    doc.add_paragraph(
        "跟踪表：communications/分发跟踪表.xlsx。每周更新发送、确认、提交、覆盖率；"
        "未响应按 D+3 提醒、D+7 升级项目组、D+14 升级安全/管理层处理。"
    )

    doc.add_heading("八、附件与链接", level=1)
    for text in [
        "消费方依赖清单模板_132.xlsx",
        "consumer_collection/README.md",
        "validate_consumer_dependencies.py",
        "by_owner/*_包索引.csv",
        "填写示例（模板内）",
    ]:
        doc.add_paragraph(text, style="List Bullet")
    doc.add_paragraph()
    doc.add_paragraph("注意：通知中只放仓库/文档链接，不放 token、密码、私钥或生产数据。")

    doc.add_heading("九、常见问题", level=1)
    faq = [
        ("我们没有使用 132 个包中的任何一个，怎么办？", "回复“无使用”，并在资产表备注；不需要提交空模板。"),
        ("版本是范围/变量，无法确定？", "在“版本已锁定”填否并说明；校验器会标记需补充。"),
        ("一个系统有多个环境？", "每个环境单独建资产行，分别填写版本和证据。"),
        ("可以提交 SBOM 代替清单吗？", "可以附 SBOM 作为证据，但仍需填写资产和依赖明细以便匹配 132 工单。"),
        ("清单会不会包含敏感信息？", "模板只要求包名/版本/来源，不需要业务数据；不要附 token/密码/完整日志。"),
    ]
    for q, a in faq:
        doc.add_paragraph(q).runs[0].bold = True
        doc.add_paragraph(a)

    path = BASE / f"消费方通知模板与分发计划_{TODAY}.docx"
    doc.save(path)
    return path


def build_markdown(owners):
    lines = [
        "# 消费方依赖清单收集：通知模板与分发计划",
        "",
        f"版本 1.0 · {TODAY} · 132 个升级包 / 8 个协调组",
        "",
        "## 执行摘要",
        "",
        "确认 132 个升级包在各业务系统中的实际使用情况。各团队填写模板、运行校验器、提交 xlsx + report。",
        "",
        "## 首次通知（邮件）",
        "",
        "```text",
        "主题：【行动】请于 {{截止日期}} 前提交 {{团队}} 消费方依赖清单（132 个升级包）",
        "收件人：{{团队接口人}}；抄送：{{安全接口人}}；{{项目协调人}}",
        "",
        "各位好：",
        "为确认 PolicyGuard 132 个升级包在业务系统中的实际使用情况，请协助完成本团队的消费方依赖清单。",
        "1. 确认本团队包索引和资产范围；",
        "2. 按模板填写消费方资产和依赖包明细；",
        "3. 运行 validate_consumer_dependencies.py；",
        "4. 将填写后的 xlsx 和 report.csv 提交到 {{提交目录/链接}}。",
        "",
        "模板：{{模板链接/附件}}",
        "说明：{{README 链接}}",
        "本团队索引：{{by_owner 链接}}",
        "截止：{{截止日期}}",
        "注意：版本来自 lockfile/构建产物，不要填目标版本；不要提交 token/密码/私钥/完整日志。",
        "收到请回复“已收到 + 接口人姓名”。",
        "```",
        "",
        "## IM 简短通知",
        "",
        "```text",
        "【消费方依赖清单收集】",
        "请协助确认 132 个升级包在本团队系统中的实际使用情况。",
        "模板：{{模板链接}}；说明：{{README 链接}}",
        "请在 {{截止日期}} 前提交 xlsx + 校验报告，并回复接口人。",
        "```",
        "",
        "## 提醒/催办（D+3）",
        "",
        "```text",
        "主题：【提醒】{{团队}} 消费方依赖清单尚未提交（截止 {{截止日期}}）",
        "请确认是否已认领范围、是否缺 lockfile/构建产物、是否需要协助运行校验器。",
        "如已完成请回复提交路径；如阻塞请回复原因和预计完成时间。",
        "```",
        "",
        "## 提交确认",
        "",
        "```text",
        "主题：【已收到】{{团队}} 消费方依赖清单",
        "已收到清单 {{文件名}} 和报告 {{report}}；资产 {{n}}、依赖行 {{m}}、匹配 {{k}}、受影响 {{a}}。",
        "```",
        "",
        "## 分发计划",
        "",
        "| 协调组 | 包数 |",
        "| --- | ---: |",
    ]
    for owner, count in owners.most_common():
        lines.append(f"| {owner} | {count} |")
    lines += [
        "",
        "渠道：邮件（正式）+ IM（提醒）+ 仓库/工单（材料）+ 例会（进度）。",
        "",
        "| 时间 | 动作 | 产出 |",
        "| --- | --- | --- |",
        "| D+0 | 首次通知 | 发送记录 |",
        "| D+1 | 确认接口人/范围 | 接口人清单 |",
        "| D+3 | 首批提交 + 提醒 | xlsx/report |",
        "| D+7 | 主体提交 + 问题反馈 | 覆盖率 |",
        "| D+14 | 收尾/升级 | 最终报告 |",
        "| D+16 | 复盘 | 后续计划 |",
        "",
        "跟踪表：`communications/分发跟踪表.xlsx`。",
        "",
        "## 附件",
        "",
        "- `消费方依赖清单模板_132.xlsx`",
        "- `../README.md`",
        "- `../validate_consumer_dependencies.py`",
        "- `by_owner/*_包索引.csv`",
        "",
        "不要通过邮件发送 token、密码、私钥或生产数据。",
        "",
    ]
    path = BASE / f"消费方通知模板与分发计划_{TODAY}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def build_tracker(owners):
    wb = Workbook()
    ws = wb.active
    ws.title = "分发跟踪"
    headers = ["序号", "协调组", "负责包数", "团队接口人", "联系方式", "分发渠道",
               "发送日期", "确认状态", "已收集资产数", "已提交依赖行", "覆盖工单数",
               "下次跟进", "备注"]
    ws.append(headers)
    for cell in ws[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER
    for i, (owner, count) in enumerate(owners.most_common(), 1):
        ws.append([i, owner, count, "", "", "邮件+IM", "", "未发送", 0, 0, 0, "", ""])
    widths = [6, 24, 10, 16, 20, 14, 12, 12, 12, 12, 12, 12, 30]
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = width
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:M{len(owners) + 1}"
    last = len(owners) + 1
    confirm = DataValidation(type="list", formula1='"未发送,已发送,已确认,部分提交,已完成,升级处理,无使用"', allow_blank=True)
    ws.add_data_validation(confirm)
    confirm.add(f"H2:H{last}")

    plan = wb.create_sheet("分发计划")
    plan.append(["时间", "动作", "对象", "渠道", "产出"])
    for cell in plan[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    rows = [
        ("D+0", "首次通知 + 模板/索引", "8 个协调组", "邮件 + IM", "发送记录"),
        ("D+1", "确认接口人和资产范围", "各团队", "IM/电话", "接口人"),
        ("D+3", "首批提交 + 催办", "未提交团队", "邮件", "首批清单"),
        ("D+7", "主体提交 + 校验反馈", "各团队", "邮件/工单", "覆盖率"),
        ("D+14", "收尾/升级", "未完成团队", "项目组", "最终报告"),
        ("D+16", "复盘", "项目组", "会议", "后续计划"),
    ]
    for row in rows:
        plan.append(row)
    for i, width in enumerate([10, 32, 20, 18, 24], 1):
        plan.column_dimensions[plan.cell(row=1, column=i).column_letter].width = width

    log = wb.create_sheet("发送记录")
    log.append(["日期", "对象", "渠道", "模板", "状态", "回复/备注"])
    for cell in log[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    for _ in range(30):
        log.append([""] * 6)
    for i, width in enumerate([12, 24, 12, 20, 12, 40], 1):
        log.column_dimensions[log.cell(row=1, column=i).column_letter].width = width

    summary = wb.create_sheet("汇总")
    summary.append(["项目", "数值"])
    for cell in summary[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    summary.append(["协调组数", len(owners)])
    summary.append(["升级包数", sum(owners.values())])
    summary.append(["已完成团队", f'=COUNTIF(分发跟踪!$H$2:$H${last},"已完成")'])
    summary.append(["未发送团队", f'=COUNTIF(分发跟踪!$H$2:$H${last},"未发送")'])
    summary.append(["已收集资产数", f"=SUM(分发跟踪!$I$2:$I${last})"])
    summary.append(["已提交依赖行", f"=SUM(分发跟踪!$J$2:$J${last})"])
    summary.column_dimensions["A"].width = 24
    summary.column_dimensions["B"].width = 12

    path = BASE / "分发跟踪表.xlsx"
    wb.save(path)
    return path


def main():
    owners = load_owner_counts()
    print("wrote", build_docx(owners))
    print("wrote", build_markdown(owners))
    print("wrote", build_tracker(owners))


if __name__ == "__main__":
    main()
