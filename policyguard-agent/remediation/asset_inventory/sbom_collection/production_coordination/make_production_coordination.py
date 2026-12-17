"""Generate production SBOM collection coordination materials."""

from __future__ import annotations

import csv
from collections import Counter
from datetime import date
from pathlib import Path

from docx import Document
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
HEAD_FILL = PatternFill("solid", fgColor="1F3864")
HEAD_FONT = Font(color="FFFFFF", bold=True)
THIN = Side(style="thin", color="D9D9D9")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def load_rows():
    with TEMPLATE.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def setup_doc():
    doc = Document()
    s = doc.sections[0]
    s.top_margin = Cm(2.0); s.bottom_margin = Cm(2.0); s.left_margin = Cm(2.0); s.right_margin = Cm(2.0)
    n = doc.styles["Normal"]
    n.font.name = "Microsoft YaHei"; n.font.size = Pt(10)
    n.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    for name in ("Title", "Heading 1", "Heading 2"):
        st = doc.styles[name]
        st.font.name = "Microsoft YaHei"
        st.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    return doc


def shade(cell, color="F2F2F2"):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), color)
    tcPr.append(shd)


def box(doc, text):
    t = doc.add_table(rows=1, cols=1)
    t.style = "Table Grid"
    c = t.cell(0, 0); shade(c); c.text = ""
    first = True
    for line in text.strip("\n").splitlines():
        p = c.paragraphs[0] if first else c.add_paragraph()
        first = False
        p.paragraph_format.space_after = Pt(2)
        p.add_run(line if line else " ").font.size = Pt(9)
    doc.add_paragraph()


def table(doc, headers, rows, font=8):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    for i, h in enumerate(headers):
        t.rows[0].cells[i].text = h
        for run in t.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True; run.font.size = Pt(font)
    for values in rows:
        cells = t.add_row().cells
        for i, v in enumerate(values):
            cells[i].text = str(v)
            for p in cells[i].paragraphs:
                for run in p.runs:
                    run.font.size = Pt(font)
    return t


def build_docx(rows):
    owners = Counter(r["负责团队"] for r in rows)
    doc = setup_doc()
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("生产资产 SBOM 采集\n协调材料")
    r.bold = True; r.font.size = Pt(26); r.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run(f"90 组升级采集 · 7 个负责团队 · {TODAY}").font.size = Pt(11)
    doc.add_page_break()

    doc.add_heading("一、目标与现状", level=1)
    doc.add_paragraph("目标：让业务方按实际部署单元提交生产 SBOM 和 meta，通过 production-gate 后替换参考基线，形成可用于升级排期的资产结论。")
    table(doc, ["项", "现状"], [
        ("覆盖", "90 个升级采集组、7 个负责团队；不含 23 个内部补丁组和 3 个应用组"),
        ("参考 SBOM", "90/90 已生成，仅用于工具验证，production-gate 会拒绝"),
        ("生产提交", "0/90，等待业务采集"),
        ("CI", "production-gate + unit-tests + collect-and-gate 已实跑"),
        ("样例", "examples/production_submission 已验证通过"),
    ])

    doc.add_heading("二、角色与交付物", level=1)
    table(doc, ["角色", "职责", "交付物"], [
        ("业务/资产 owner", "确认资产单元、部署环境、实际版本", "SBOM + meta"),
        ("平台/运维", "提供镜像 digest、主机路径、流水线", "采集证据"),
        ("安全/PolicyGuard", "模板、门禁、复核", "报告/回填工作簿"),
        ("CI", "校验 SBOM/meta/hash/组件", "production-gate artifact"),
    ])
    doc.add_paragraph("每个组提交两个文件：")
    box(doc, "PG-001_apache__tika.cdx.json\nPG-001_apache__tika.meta.json")

    doc.add_heading("三、采集标准", level=1)
    for text in [
        "必须来自实际生产部署单元：镜像、主机目录或构建产物，不是源码/target 版本。",
        "CycloneDX JSON，文件名以组 ID 开头；组件必须能在 SBOM 中找到。",
        "meta 必填：group_id、asset_unit、environment=production、deployment、collected_at、submitter、tool、evidence、sbom_sha256。",
        "同一组件多环境/多部署单元分别提交，可加 __prod/__staging 后缀。",
        "禁止 reference/dry-run、目标版本工件、token、密码、私钥、完整构建日志。",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    doc.add_heading("四、五步流程", level=1)
    steps = [
        ("1. 认领", "在 by_owner/*.csv 或跟踪表认领组，确认资产单元和采集环境。"),
        ("2. 生成 SBOM", "syft/trivy 扫描镜像或目录，输出 .cdx.json。"),
        ("3. 生成 meta", "运行 submissions/make_meta.py，自动算 SHA256。"),
        ("4. 本地校验", "运行 ci/production_gate.py，要求 errors=0。"),
        ("5. 提交/CI", "两个文件放入 submissions/，PR/分支提交；CI production-gate 通过后归档 artifact。"),
    ]
    for title, text in steps:
        p = doc.add_paragraph(); p.add_run(title + "：").bold = True; p.add_run(text)
    doc.add_paragraph("命令示例：")
    for line in [
        "syft registry:example.internal/cms-api@sha256:... -o cyclonedx-json=PG-001_apache__tika.cdx.json",
        "python submissions\\make_meta.py --sbom submissions\\PG-001_apache__tika.cdx.json --asset-unit cms-api --deployment container --submitter \"张三\" --tool \"syft 1.57.2\" --evidence \"image sha256:...\"",
        "python ci\\production_gate.py",
    ]:
        p = doc.add_paragraph(); p.paragraph_format.left_indent = Cm(0.4)
        p.add_run(line).font.name = "Consolas"

    doc.add_heading("五、分发计划", level=1)
    table(doc, ["负责团队", "组数"], [[o, c] for o, c in owners.most_common()])
    doc.add_paragraph()
    doc.add_paragraph("第一波发给 7 个团队接口人，由接口人按 by_owner CSV 分配到资产 owner；每周更新跟踪表。")

    doc.add_heading("六、时间线与升级", level=1)
    table(doc, ["时间", "动作", "产出"], [
        ("D+0", "首次通知 + 模板/示例", "发送记录"),
        ("D+1", "确认接口人和资产范围", "接口人清单"),
        ("D+3", "首批提交 + 提醒", "首批 SBOM/meta"),
        ("D+7", "主体提交 + 失败反馈", "覆盖率/问题清单"),
        ("D+14", "收尾 + 升级未完成", "最终报告"),
        ("D+16", "复盘并进入升级排期", "结论"),
    ])
    doc.add_paragraph("升级：D+3 未响应提醒；D+7 升级项目组；D+14 升级安全/管理层。")

    doc.add_heading("七、通知模板", level=1)
    box(doc, """主题：【行动】请提交 {{团队}} 生产资产 SBOM（90 组，截止 {{截止日期}}）

各位好：
为把 90 组参考 SBOM 替换为真实生产结论，请按实际部署单元提交 SBOM 和 meta。
流程：认领组 → 生成 SBOM → make_meta.py → production_gate.py → PR/CI。
模板/指南：{{business 指南链接}}
组清单：{{by_owner 链接}}
提交目录：remediation/asset_inventory/sbom_collection/submissions/
截止：{{截止日期}}
要求：environment=production、不要提交 reference/dry-run、不要放 token/密码/私钥。
收到请回复“已收到 + 接口人”。""")
    box(doc, """【IM 简短版】
请提交 {{团队}} 生产资产 SBOM + meta（90 组）。
指南：{{链接}}；截止 {{日期}}。
要求：实际部署单元、production、非 reference；CI production-gate 通过。""")
    box(doc, """【提醒 D+3】
{{团队}} 尚未收到生产 SBOM。请确认资产范围、镜像/主机权限或是否需要协助运行校验器。
如已完成请回复提交路径；如阻塞请回复原因和预计时间。""")
    box(doc, """【提交确认】
已收到 {{团队}}：{{组数}} 组、{{文件数}} 个 SBOM；CI 结果 {{结果}}。
artifact：{{链接}}。""")

    doc.add_heading("八、Checklist", level=1)
    checklist = [
        "组 ID/资产单元/团队已确认",
        "采集对象是实际生产部署单元",
        "SBOM 为 CycloneDX，文件名以组 ID 开头",
        "组件能在 SBOM 中找到",
        "meta 为同名 .meta.json",
        "environment=production",
        "asset_unit/deployment/collected_at 已填",
        "submitter/tool/evidence 已填",
        "sbom_sha256 一致",
        "无 reference/dry-run 标记",
        "无 token/密码/私钥/完整日志",
        "本地 production_gate.py 通过",
        "文件已放 submissions/ 并提交 PR",
        "CI production-gate 通过",
        "跟踪表状态和 artifact 已回填",
    ]
    for i, item in enumerate(checklist, 1):
        doc.add_paragraph(f"☐ {i:02d}. {item}")

    doc.add_heading("九、常见失败", level=1)
    table(doc, ["CI 报错", "原因", "处理"], [
        ("missing sidecar .meta.json", "只放 SBOM", "运行 make_meta.py"),
        ("environment not allowed", "填了测试环境", "改 production 或另建记录"),
        ("reference/dry-run SBOM", "用了参考基线", "重新扫描实际资产"),
        ("unknown group id", "文件名错误", "按组 ID 重命名"),
        ("组件未找到", "扫描对象不完整", "扫描完整镜像/主机"),
        ("sbom_sha256 mismatch", "生成后又改 SBOM", "重新生成 meta"),
    ])

    doc.add_heading("十、附件", level=1)
    for text in [
        "business/业务方SBOM提交指南（docx/md）",
        "sbom_collection_90.xlsx / by_owner/*.csv",
        "submissions/make_meta.py / meta_template.json",
        "ci/production_gate.py",
        "examples/production_submission/（仅示例）",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    path = BASE / f"生产SBOM采集协调手册_{TODAY}.docx"
    doc.save(path)
    return path


def build_md(rows):
    owners = Counter(r["负责团队"] for r in rows)
    lines = [
        "# 生产资产 SBOM 采集协调材料", "",
        f"90 组 · 7 个团队 · {TODAY}", "",
        "## 目标", "",
        "让业务按实际部署单元提交生产 SBOM + meta，通过 production-gate 后替换参考基线。", "",
        "## 现状", "",
        "- 90/90 参考 SBOM；production-gate 会拒绝参考基线；",
        "- 生产提交 0/90；",
        "- CI production-gate/unit-tests/collect-and-gate 已实跑。", "",
        "## 提交物", "",
        "```text", "PG-001_apache__tika.cdx.json", "PG-001_apache__tika.meta.json", "```", "",
        "## 流程", "",
        "1. 认领组和资产；2. syft/trivy 扫描实际部署单元；3. make_meta.py；4. production_gate.py；5. PR/CI。", "",
        "## 团队分布", "", "| 团队 | 组数 |", "| --- | ---: |",
    ]
    for o, c in owners.most_common():
        lines.append(f"| {o} | {c} |")
    lines += [
        "", "## 时间线", "",
        "- D+0 通知；D+1 确认接口人；D+3 首批；D+7 主体；D+14 收尾；D+16 复盘。", "",
        "## 通知模板", "",
        "```text",
        "主题：【行动】请提交 {{团队}} 生产资产 SBOM（90 组，截止 {{日期}}）",
        "流程：认领 → SBOM → make_meta.py → production_gate.py → PR/CI。",
        "要求：实际部署单元、production、非 reference；不放 token/密码/私钥。",
        "```", "",
        "## Checklist", "",
    ]
    for item in [
        "组/资产/团队确认", "实际生产部署单元", "CycloneDX 且命名正确", "组件可匹配",
        "meta 完整", "environment=production", "哈希一致", "无 reference/dry-run",
        "无敏感信息", "本地 gate 通过", "PR 已提交", "CI 通过", "跟踪表回填",
    ]:
        lines.append(f"- [ ] {item}")
    lines += ["", "## 附件", "", "- business 指南", "- sbom_collection_90.xlsx / by_owner", "- make_meta.py / production_gate.py", "- examples/production_submission（仅示例）", ""]
    path = BASE / f"生产SBOM采集协调手册_{TODAY}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def build_tracker(rows):
    owners = Counter(r["负责团队"] for r in rows)
    wb = Workbook()
    ws = wb.active; ws.title = "90组跟踪"
    headers = ["组 ID", "仓库", "CWE", "样本号", "目标版本", "包名/组件", "生态", "负责团队",
               "资产单元", "部署环境", "部署方式", "SBOM 文件", "meta 文件", "当前版本",
               "影响结论", "本地校验", "CI 结果", "提交人", "提交日期", "状态", "备注"]
    ws.append(headers)
    for cell in ws[1]:
        cell.fill = HEAD_FILL; cell.font = HEAD_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True); cell.border = BORDER
    for r in rows:
        ws.append([r["组 ID"], r["仓库"], r["CWE"], r["样本号"], r["目标版本/tag"],
                   r["包名/组件"], r["生态"], r["负责团队"], "", "", "", "", "", "", "", "", "", "", "", "待认领", ""])
    widths = [9, 32, 10, 14, 18, 44, 10, 22, 24, 12, 14, 40, 40, 16, 14, 12, 12, 14, 14, 12, 30]
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = w
    ws.freeze_panes = "A2"; ws.auto_filter.ref = f"A1:U{len(rows)+1}"
    last = len(rows) + 1
    validations = {
        "J": '"production,staging,test,development"',
        "K": '"container,host,vm,package,source"',
        "P": '"未校验,通过,需补充"',
        "Q": '"未运行,通过,失败"',
        "T": '"待认领,采集中,SBOM已生成,meta已生成,本地校验通过,CI通过,需补充,不适用"',
    }
    for col, formula in validations.items():
        dv = DataValidation(type="list", formula1=formula, allow_blank=True); ws.add_data_validation(dv); dv.add(f"{col}2:{col}{last}")

    dist = wb.create_sheet("分发跟踪", 0)
    dist.append(["负责团队", "组数", "接口人", "联系方式", "发送日期", "确认状态", "已提交组数", "覆盖率", "下次跟进", "备注"])
    for cell in dist[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    for owner, count in owners.most_common():
        dist.append([owner, count, "", "", "", "未发送", 0, "0%", "", ""])
    for i, w in enumerate([24, 8, 14, 20, 12, 12, 12, 10, 12, 30], 1):
        dist.column_dimensions[dist.cell(row=1, column=i).column_letter].width = w
    dv = DataValidation(type="list", formula1='"未发送,已发送,已确认,部分提交,已完成,升级处理"', allow_blank=True)
    dist.add_data_validation(dv); dv.add(f"F2:F{len(owners)+1}")

    plan = wb.create_sheet("协调计划")
    plan.append(["时间", "动作", "对象", "产出"])
    for cell in plan[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    for row in [
        ("D+0", "首次通知 + 模板", "7 团队", "发送记录"),
        ("D+1", "确认接口人/资产", "各团队", "接口人"),
        ("D+3", "首批提交 + 提醒", "未提交", "首批 SBOM"),
        ("D+7", "主体提交 + 失败反馈", "各团队", "覆盖率"),
        ("D+14", "收尾/升级", "未完成", "最终报告"),
        ("D+16", "复盘", "项目组", "结论"),
    ]: plan.append(row)
    for i, w in enumerate([10, 30, 20, 24], 1): plan.column_dimensions[plan.cell(row=1, column=i).column_letter].width = w

    verify = wb.create_sheet("验证记录")
    verify.append(["日期", "组 ID", "资产单元", "本地 gate", "CI", "evidence", "验证人", "结论"])
    for cell in verify[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    for _ in range(30): verify.append([""] * 8)
    for i, w in enumerate([12, 10, 24, 10, 10, 36, 14, 14], 1): verify.column_dimensions[verify.cell(row=1, column=i).column_letter].width = w

    summary = wb.create_sheet("汇总")
    summary.append(["项目", "数值"])
    for cell in summary[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    summary.append(["总组数", len(rows)])
    for status in ["待认领", "采集中", "SBOM已生成", "meta已生成", "本地校验通过", "CI通过", "需补充", "不适用"]:
        summary.append([f"状态-{status}", f'=COUNTIF(90组跟踪!$T$2:$T${last},"{status}")'])
    summary.append([]); summary.append(["负责团队", "组数"])
    for o, c in owners.most_common(): summary.append([o, c])
    summary.column_dimensions["A"].width = 30; summary.column_dimensions["B"].width = 12

    path = BASE / "生产SBOM采集跟踪表_90组.xlsx"
    wb.save(path)
    return path, owners


def build_request_csv(owners):
    path = BASE / "owner_request_template.csv"
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["owner", "group_count", "contact", "send_date", "deadline", "status", "notes"])
        for owner, count in owners.most_common():
            w.writerow([owner, count, "", "", "", "未发送", ""])
    return path


def main():
    rows = load_rows()
    print("wrote", build_docx(rows))
    print("wrote", build_md(rows))
    tracker, owners = build_tracker(rows)
    print("wrote", tracker)
    print("wrote", build_request_csv(owners))


if __name__ == "__main__":
    main()
