"""Generate the business-facing SBOM submission guide and 90-group checklist."""

from __future__ import annotations

import csv
from collections import Counter
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.datavalidation import DataValidation

BASE = Path(__file__).resolve().parent
COLL = BASE.parent
TEMPLATE = COLL / "sbom_collection_90.csv"
TODAY = date.today().isoformat()

HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True)
THIN = Side(style="thin", color="D9D9D9")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def load_rows():
    with TEMPLATE.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def shade(paragraph, color="F2F2F2"):
    pPr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), color)
    pPr.append(shd)


def code_block(doc, text):
    for line in text.strip("\n").splitlines():
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.left_indent = Cm(0.4)
        run = p.add_run(line if line else " ")
        run.font.name = "Consolas"
        run.font.size = Pt(8.5)
        shade(p)
    doc.add_paragraph()


def add_table(doc, headers, rows, widths=None):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Light Grid Accent 1"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, header in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = header
        for p in cell.paragraphs:
            for run in p.runs:
                run.bold = True
                run.font.size = Pt(9)
    for values in rows:
        cells = table.add_row().cells
        for i, value in enumerate(values):
            cells[i].text = str(value)
            for p in cells[i].paragraphs:
                for run in p.runs:
                    run.font.size = Pt(8.5)
    if widths:
        for i, width in enumerate(widths):
            for row in table.rows:
                row.cells[i].width = Cm(width)
    return table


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
    for style in ("Title", "Heading 1", "Heading 2", "Heading 3"):
        s = doc.styles[style]
        s.font.name = "Microsoft YaHei"
        s.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    return doc


def build_docx(rows):
    doc = setup_doc()
    owners = Counter(r["负责团队"] for r in rows)

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run("PolicyGuard 90 组 SBOM\n生产资产提交指南")
    run.bold = True
    run.font.size = Pt(24)
    run.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
    doc.add_paragraph()
    sub = doc.add_paragraph()
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = sub.add_run("业务方操作手册与提交 Checklist")
    r.font.size = Pt(14)
    r.font.color.rgb = RGBColor(0x59, 0x59, 0x59)
    doc.add_paragraph()
    meta = doc.add_paragraph()
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    meta.add_run(f"版本 1.0  ·  日期 {TODAY}  ·  适用对象：业务/平台/运维团队").font.size = Pt(9)
    doc.add_page_break()

    doc.add_heading("1. 目的与范围", level=1)
    doc.add_paragraph(
        "本指南用于指导业务方把实际部署单元中的组件版本整理为 CycloneDX SBOM，"
        "并通过 PolicyGuard 的 production-gate 校验。目标是回答一个具体问题："
        "“这个资产现在用的组件是什么版本，是否低于目标修复版本？”"
    )
    doc.add_paragraph(
        "范围：资产盘点表中的 90 个升级采集组，覆盖 7 个负责团队。"
        "23 个无发布版本的内部补丁组和 3 个应用自身组不在此清单内。"
    )
    doc.add_paragraph(
        "重要：reference（参考基线）SBOM 只用于工具验证，不是生产资产，production-gate 会拒绝。"
        "生产提交必须来自实际部署的镜像、主机目录或构建产物。"
    )

    doc.add_heading("2. 角色与交付物", level=1)
    add_table(
        doc,
        ["角色", "职责", "交付物"],
        [
            ["业务/资产 owner", "确认资产单元、部署环境、实际版本", "资产信息、SBOM、meta"],
            ["平台/运维", "提供镜像 digest、主机路径、构建流水线", "采集证据"],
            ["安全/PolicyGuard", "维护模板、CI 门禁、复核结论", "校验报告、回填工作簿"],
            ["CI", "自动校验 SBOM/meta/hash/组件匹配", "production-gate artifact"],
        ],
        [3.2, 7.0, 6.2],
    )
    doc.add_paragraph()
    doc.add_paragraph("每个资产提交两个文件：")
    code_block(doc, "PG-001_apache__tika.cdx.json\nPG-001_apache__tika.meta.json")

    doc.add_heading("3. 提交前准备", level=1)
    for text in [
        "1) 在 by_owner/*.csv 中认领组，确认组 ID、仓库、目标版本和负责团队。",
        "2) 确认采集对象是生产部署单元；同一组件在多个环境部署时，每个环境分别提交。",
        "3) 安装 SBOM 工具：syft、trivy 或 cdxgen。只需团队已有工具之一。",
        "4) 准备好镜像 digest、主机路径或构建流水线号，作为 evidence。",
    ]:
        doc.add_paragraph(text, style="List Bullet")
    code_block(doc, "winget install Anchore.Syft -e\nsyft version")

    doc.add_heading("4. 五步操作流程", level=1)
    doc.add_heading("4.1 确认资产与版本", level=2)
    doc.add_paragraph(
        "资产单元填写系统/服务名，例如 cms-api、order-service；部署方式填写 container、host、vm、package 或 source。"
        "不要用目标修复版本反推当前版本。"
    )
    doc.add_heading("4.2 生成 CycloneDX SBOM", level=2)
    code_block(
        doc,
        "# 容器镜像（推荐用 digest 固定）\n"
        "syft registry:example.internal/cms-api@sha256:... -o cyclonedx-json=PG-001_apache__tika.cdx.json\n\n"
        "# 主机目录 / 构建产物\n"
        "syft dir:C:\\app -o cyclonedx-json=PG-001_apache__tika.cdx.json\n\n"
        "# 备选：trivy\n"
        "trivy image --format cyclonedx -o PG-001_apache__tika.cdx.json <image>",
    )
    doc.add_paragraph("文件名必须以组 ID 开头，扩展名固定为 .cdx.json。")
    doc.add_heading("4.3 生成 meta.json", level=2)
    doc.add_paragraph("推荐使用 make_meta.py，自动计算 SHA256 并校验组 ID：")
    code_block(
        doc,
        "cd D:\\monitor\\policyguard-agent\\remediation\\asset_inventory\\sbom_collection\n"
        "python submissions\\make_meta.py --sbom submissions\\PG-001_apache__tika.cdx.json "
        "--asset-unit cms-api --deployment container --submitter \"张三\" "
        "--tool \"syft 1.57.2\" --evidence \"image sha256:...\"",
    )
    doc.add_heading("4.4 本地校验", level=2)
    code_block(
        doc,
        "python ci\\production_gate.py\n"
        "# 预期：status=passed, coverage=1/90, errors=0",
    )
    doc.add_paragraph("若失败，按第 7 节排查；不要通过删除 meta 或改用参考 SBOM 绕过。")
    doc.add_heading("4.5 提交与 CI", level=2)
    for text in [
        "把 .cdx.json 和同名 .meta.json 一起放入 submissions/。",
        "通过分支/PR 提交，填写资产单元、环境和采集证据。",
        "CI 自动运行 production-gate；通过后下载 production-sbom artifact 留档。",
        "在团队清单中把状态改为“CI通过”，记录提交人和日期。",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    doc.add_heading("5. meta.json 字段说明", level=1)
    add_table(
        doc,
        ["字段", "必填", "说明", "示例"],
        [
            ["group_id", "是", "与文件名前缀一致", "PG-001"],
            ["asset_unit", "是", "实际系统/服务/镜像名", "cms-api"],
            ["environment", "是", "生产环境必须为 production", "production"],
            ["deployment", "是", "container/host/vm/package/source", "container"],
            ["collected_at", "是", "ISO 8601 采集时间", "2026-12-13T10:00:00+08:00"],
            ["submitter", "是", "提交人姓名/工号", "张三"],
            ["tool", "是", "生成工具及版本", "syft 1.57.2"],
            ["evidence", "是", "镜像 digest、路径、流水线号", "sha256:..."],
            ["sbom_sha256", "是", "SBOM 文件 SHA256", "501ad8..."],
        ],
        [3.0, 1.4, 7.0, 5.0],
    )
    doc.add_paragraph()
    doc.add_paragraph("计算哈希：Get-FileHash <file> -Algorithm SHA256，或 sha256sum <file>。")

    doc.add_heading("6. 提交 Checklist", level=1)
    checklist = [
        "已认领组 ID，确认仓库、目标版本、负责团队",
        "采集对象是实际生产部署单元，不是源码/target 版本",
        "SBOM 为 CycloneDX JSON，文件名以组 ID 开头",
        "SBOM 中能找到目标组件，且版本来自实际运行环境",
        "已生成同名 .meta.json",
        "environment=production",
        "asset_unit、deployment、collected_at 已填",
        "submitter、tool、evidence 已填",
        "sbom_sha256 与实际文件一致",
        "SBOM 不含 policyguard.reference=true / dry_run=true",
        "文件不含 token、密码、私钥或完整构建日志",
        "本地 production_gate.py 通过（errors=0）",
        "两个文件已放入 submissions/ 并通过 PR/分支提交",
        "CI production-gate 通过，artifact 已留档",
        "团队清单状态已更新为“CI通过”",
    ]
    for i, item in enumerate(checklist, 1):
        p = doc.add_paragraph()
        p.add_run(f"☐ {i:02d}. {item}")

    doc.add_heading("7. 常见失败与处理", level=1)
    add_table(
        doc,
        ["CI 报错", "原因", "处理"],
        [
            ["missing sidecar .meta.json", "只放了 SBOM", "用 make_meta.py 生成同名 meta"],
            ["environment 'x' not allowed", "填了测试/开发环境", "改为 production；非生产另建记录"],
            ["reference/dry-run SBOM", "用了参考基线或 dry-run", "重新扫描实际部署单元"],
            ["unknown group id", "文件名前缀错误", "按模板组 ID 重命名"],
            ["组件未找到/需补充", "扫描对象不含目标组件", "扫描完整镜像/主机，或补依赖"],
            ["sbom_sha256 mismatch", "生成 meta 后又改了 SBOM", "重新运行 make_meta.py"],
            ["coverage below minimum", "提交组数不足", "补交或调整 min-coverage"],
        ],
        [5.2, 5.0, 6.0],
    )

    doc.add_heading("8. 安全与合规", level=1)
    for text in [
        "只提交生产资产需要的组件清单，不上传业务数据、配置密钥或完整日志。",
        "镜像优先使用 digest；主机采集限定应用目录，不扫描整盘。",
        "不要把 token、密码、私钥写入 SBOM、meta、evidence 或 PR 描述。",
        "参考基线（reference）、dry-run、目标版本工件不能冒充生产资产。",
        "未完成业务回归前，不得把漏洞状态标记为“已修复”。",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    doc.add_heading("9. 状态与验收", level=1)
    add_table(
        doc,
        ["状态", "含义", "下一步"],
        [
            ["待认领", "尚未分配", "owner 认领"],
            ["采集中", "正在生成/整理 SBOM", "补充资产信息"],
            ["本地校验通过", "production_gate 本地无错误", "提交 PR"],
            ["CI通过", "production-gate 成功", "归档 artifact，进入修复排期"],
            ["需补充", "组件缺失/字段不全", "按错误修正"],
        ],
        [3.0, 7.0, 6.0],
    )
    doc.add_paragraph()
    doc.add_paragraph("验收口径：production-gate 通过，且报告中的组件版本、影响结论与 evidence 可追溯。")

    doc.add_heading("10. 附录", level=1)
    doc.add_paragraph("按团队分布：")
    add_table(
        doc,
        ["负责团队", "组数"],
        [[owner, count] for owner, count in owners.most_common()],
        [10.0, 3.0],
    )
    doc.add_paragraph()
    doc.add_paragraph("文件位置：")
    for text in [
        "主模板：remediation/asset_inventory/sbom_collection/sbom_collection_90.xlsx",
        "认领表：by_owner/*.csv",
        "提交目录：submissions/",
        "校验器：ci/production_gate.py",
        "meta 助手：submissions/make_meta.py",
        "示例：examples/production_submission/（仅演示，不是生产）",
    ]:
        doc.add_paragraph(text, style="List Bullet")
    doc.add_paragraph()
    doc.add_paragraph("问题反馈：在团队工单/PR 中附上 production-gate artifact 与错误文本，不要只发截图。")

    path = BASE / f"业务方SBOM提交指南_{TODAY}.docx"
    doc.save(path)
    return path


def build_markdown(rows):
    owners = Counter(r["负责团队"] for r in rows)
    lines = [
        "# PolicyGuard 90 组 SBOM 生产资产提交指南",
        "",
        f"版本 1.0 · 日期 {TODAY} · 适用对象：业务/平台/运维团队",
        "",
        "## 1. 目的与范围",
        "",
        "指导业务方把实际部署单元中的组件版本整理为 CycloneDX SBOM，并通过 production-gate 校验。",
        "",
        "- 范围：90 个升级采集组，7 个负责团队。",
        "- 不含：23 个内部补丁组、3 个应用自身组。",
        "- reference/dry-run SBOM 只用于工具验证，production-gate 会拒绝。",
        "",
        "## 2. 交付物",
        "",
        "```text",
        "PG-001_apache__tika.cdx.json",
        "PG-001_apache__tika.meta.json",
        "```",
        "",
        "## 3. 五步流程",
        "",
        "### 3.1 认领并确认资产",
        "",
        "在 `by_owner/*.csv` 认领组 ID，确认仓库、目标版本、负责团队；确认实际部署单元和环境。",
        "",
        "### 3.2 生成 SBOM",
        "",
        "```powershell",
        "# 容器镜像",
        "syft registry:example.internal/cms-api@sha256:... -o cyclonedx-json=PG-001_apache__tika.cdx.json",
        "",
        "# 主机目录/构建产物",
        "syft dir:C:\\app -o cyclonedx-json=PG-001_apache__tika.cdx.json",
        "```",
        "",
        "文件名必须以组 ID 开头，扩展名 `.cdx.json`。",
        "",
        "### 3.3 生成 meta.json",
        "",
        "```powershell",
        "cd D:\\monitor\\policyguard-agent\\remediation\\asset_inventory\\sbom_collection",
        "python submissions\\make_meta.py --sbom submissions\\PG-001_apache__tika.cdx.json `",
        "  --asset-unit cms-api --deployment container --submitter \"张三\" `",
        "  --tool \"syft 1.57.2\" --evidence \"image sha256:...\"",
        "```",
        "",
        "### 3.4 本地校验",
        "",
        "```powershell",
        "python ci\\production_gate.py",
        "# 预期 status=passed, coverage=1/90, errors=0",
        "```",
        "",
        "### 3.5 提交与 CI",
        "",
        "两个文件放入 `submissions/`，通过 PR/分支提交；CI `production-gate` 通过后归档 artifact。",
        "",
        "## 4. meta 字段",
        "",
        "| 字段 | 必填 | 说明 |",
        "| --- | --- | --- |",
        "| group_id | 是 | 与文件名前缀一致 |",
        "| asset_unit | 是 | 实际系统/服务名 |",
        "| environment | 是 | 必须 production |",
        "| deployment | 是 | container/host/vm/package/source |",
        "| collected_at | 是 | ISO 8601 |",
        "| submitter | 是 | 提交人 |",
        "| tool | 是 | 工具及版本 |",
        "| evidence | 是 | 镜像 digest/路径/流水线号 |",
        "| sbom_sha256 | 是 | SBOM SHA256 |",
        "",
        "## 5. 提交 Checklist",
        "",
    ]
    checklist = [
        "已认领组 ID，确认仓库、目标版本、负责团队",
        "采集对象是实际生产部署单元，不是源码/target 版本",
        "SBOM 为 CycloneDX JSON，文件名以组 ID 开头",
        "SBOM 中能找到目标组件，版本来自实际环境",
        "已生成同名 .meta.json",
        "environment=production",
        "asset_unit、deployment、collected_at 已填",
        "submitter、tool、evidence 已填",
        "sbom_sha256 与实际文件一致",
        "SBOM 不含 reference/dry-run 标记",
        "文件不含 token、密码、私钥或完整构建日志",
        "本地 production_gate.py 通过",
        "两个文件已放入 submissions/ 并提交 PR",
        "CI production-gate 通过并归档 artifact",
        "团队清单状态更新为“CI通过”",
    ]
    for i, item in enumerate(checklist, 1):
        lines.append(f"- [ ] {i:02d}. {item}")
    lines += [
        "",
        "## 6. 常见失败",
        "",
        "| CI 报错 | 原因 | 处理 |",
        "| --- | --- | --- |",
        "| missing sidecar .meta.json | 只放了 SBOM | 运行 make_meta.py |",
        "| environment not allowed | 测试环境 | 改 production 或另建记录 |",
        "| reference/dry-run SBOM | 用了参考基线 | 重新扫描实际资产 |",
        "| unknown group id | 文件名错误 | 按组 ID 重命名 |",
        "| 组件未找到 | 扫描对象不完整 | 扫描完整镜像/主机 |",
        "| sbom_sha256 mismatch | 生成后又改 SBOM | 重新生成 meta |",
        "",
        "## 7. 安全",
        "",
        "- 不上传业务数据、密钥、私钥、token 或完整日志。",
        "- 镜像优先 digest；主机只扫描应用目录。",
        "- 参考基线、dry-run、目标版本工件不能冒充生产资产。",
        "- 未完成业务回归前不得标记“已修复”。",
        "",
        "## 8. 团队分布",
        "",
        "| 团队 | 组数 |",
        "| --- | ---: |",
    ]
    for owner, count in owners.most_common():
        lines.append(f"| {owner} | {count} |")
    lines += [
        "",
        "## 9. 文件位置",
        "",
        "- 主模板：`sbom_collection_90.xlsx`",
        "- 认领表：`by_owner/*.csv`",
        "- 提交目录：`submissions/`",
        "- 校验器：`ci/production_gate.py`",
        "- meta 助手：`submissions/make_meta.py`",
        "- 示例：`examples/production_submission/`（仅演示）",
        "",
    ]
    path = BASE / f"业务方SBOM提交指南_{TODAY}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def build_checklist(rows):
    wb = Workbook()
    ws = wb.active
    ws.title = "90组提交清单"
    headers = ["组 ID", "仓库", "CWE", "样本号", "目标版本", "包名/组件", "生态", "负责团队",
               "资产单元", "部署环境", "部署方式", "SBOM 文件", "meta 文件", "组件版本",
               "影响结论", "本地校验", "CI 结果", "提交人", "提交日期", "状态", "备注"]
    ws.append(headers)
    for cell in ws[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER
    ws.row_dimensions[1].height = 30
    for r in rows:
        ws.append([r["组 ID"], r["仓库"], r["CWE"], r["样本号"], r["目标版本/tag"], r["包名/组件"],
                   r["生态"], r["负责团队"], "", "", "", "", "", "", "", "", "", "", "", "待认领", ""])
    widths = [9, 32, 10, 14, 18, 44, 10, 22, 24, 12, 14, 40, 40, 16, 14, 12, 12, 14, 14, 12, 30]
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = width
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:U{len(rows) + 1}"
    last = len(rows) + 1
    validations = {
        "J": '"production,staging,test,development"',
        "K": '"container,host,vm,package,source"',
        "P": '"未校验,通过,需补充"',
        "Q": '"未运行,通过,失败"',
        "T": '"待认领,采集中,SBOM已生成,meta已生成,本地校验通过,CI通过,需补充,不适用"',
    }
    for col, formula in validations.items():
        dv = DataValidation(type="list", formula1=formula, allow_blank=True)
        ws.add_data_validation(dv)
        dv.add(f"{col}2:{col}{last}")

    guide = wb.create_sheet("提交前Checklist", 0)
    guide.append(["序号", "检查项", "通过标准", "证据/链接", "勾选"])
    for cell in guide[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    items = [
        ("已认领组 ID", "组 ID、仓库、目标版本、负责团队与模板一致", ""),
        ("采集对象正确", "来自实际生产部署单元，不是源码/target 版本", ""),
        ("SBOM 合法", "CycloneDX JSON，文件名以组 ID 开头", ""),
        ("组件可匹配", "SBOM 含目标组件，版本来自实际环境", ""),
        ("meta 完整", "同名 meta，字段齐全", ""),
        ("环境正确", "environment=production", ""),
        ("哈希一致", "sbom_sha256 等于文件 SHA256", ""),
        ("无参考标记", "无 policyguard.reference/dry_run=true", ""),
        ("无敏感信息", "无 token、密码、私钥、完整日志", ""),
        ("本地校验", "production_gate.py 返回 0，errors=0", ""),
        ("提交方式", "两个文件放入 submissions/，通过 PR/分支", ""),
        ("CI 结果", "production-gate 成功，artifact 已归档", ""),
        ("状态回填", "团队清单状态改为 CI通过", ""),
        ("证据可追溯", "镜像 digest/主机路径/流水线号可查", ""),
        ("复核人", "owner 或安全接口人已复核", ""),
    ]
    for i, (item, standard, evidence) in enumerate(items, 1):
        guide.append([i, item, standard, evidence, "☐"])
    for i, width in enumerate([6, 24, 62, 36, 8], 1):
        guide.column_dimensions[guide.cell(row=1, column=i).column_letter].width = width
    guide.freeze_panes = "A2"

    errors = wb.create_sheet("常见失败")
    errors.append(["CI 报错", "原因", "处理"])
    for cell in errors[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    error_rows = [
        ("missing sidecar .meta.json", "只放了 SBOM", "运行 make_meta.py 生成同名 meta"),
        ("environment 'x' not allowed", "填了测试/开发环境", "改为 production，或另建环境记录"),
        ("reference/dry-run SBOM", "用了参考基线", "重新扫描实际部署单元"),
        ("unknown group id", "文件名前缀错误", "按模板组 ID 重命名"),
        ("组件未找到/需补充", "扫描对象不完整", "扫描完整镜像/主机，补齐依赖"),
        ("sbom_sha256 mismatch", "生成 meta 后又改 SBOM", "重新运行 make_meta.py"),
        ("coverage below minimum", "提交组数不足", "补交或调整阈值"),
    ]
    for row in error_rows:
        errors.append(row)
    for i, width in enumerate([44, 32, 52], 1):
        errors.column_dimensions[errors.cell(row=1, column=i).column_letter].width = width

    summary = wb.create_sheet("汇总")
    summary.append(["项目", "数值"])
    for cell in summary[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    summary.append(["总组数", len(rows)])
    for status in ["待认领", "采集中", "SBOM已生成", "meta已生成", "本地校验通过", "CI通过", "需补充", "不适用"]:
        summary.append([f"状态-{status}", f'=COUNTIF(90组提交清单!$T$2:$T${last},"{status}")'])
    summary.append([])
    summary.append(["负责团队", "组数"])
    for owner, count in Counter(r["负责团队"] for r in rows).most_common():
        summary.append([owner, count])
    summary.column_dimensions["A"].width = 30
    summary.column_dimensions["B"].width = 12

    path = BASE / "SBOM提交Checklist_90组.xlsx"
    wb.save(path)
    return path


def main():
    rows = load_rows()
    docx_path = build_docx(rows)
    md_path = build_markdown(rows)
    xlsx_path = build_checklist(rows)
    print("wrote", docx_path)
    print("wrote", md_path)
    print("wrote", xlsx_path)


if __name__ == "__main__":
    main()
