"""Generate internal fork coordination handbook and 28-repo tracker."""

from __future__ import annotations

import csv
import json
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
FORK = BASE.parent
RELEASE_INDEX = FORK / "release_index.json"
ASSET = FORK.parents[1] / "asset_inventory" / "asset_inventory_116.xlsx"
TODAY = date.today().isoformat()
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True)
THIN = Side(style="thin", color="D9D9D9")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def language(row):
    exts = set()
    for _, new in row["files"]:
        suffix = Path(new).suffix.lower()
        exts.add(suffix)
    if ".java" in exts:
        return "Java"
    if ".js" in exts or ".ts" in exts:
        return "Node"
    if ".py" in exts:
        return "Python"
    if ".cs" in exts:
        return ".NET"
    if ".php" in exts:
        return "PHP"
    return "Other"


def wave(row, lang):
    files = len(row["files"])
    if lang in {"Node", "Python"} and files <= 2:
        return 1
    if lang in {"Node", "Python"}:
        return 2
    if lang in {"Java", ".NET"} and files <= 3:
        return 3
    return 4


def owners():
    wb = load_workbook(ASSET, read_only=True)
    ws = wb["资产盘点"]
    mapping = {r[1]: r[10] for r in ws.iter_rows(min_row=2, values_only=True) if r[1]}
    wb.close()
    return mapping


def load_rows():
    rows = json.loads(RELEASE_INDEX.read_text(encoding="utf-8"))
    owner_map = owners()
    out = []
    for row in rows:
        lang = language(row)
        out.append({
            "repo": row["repo"], "cve": row["cve"], "cwe": row["cwe"], "sample": row["sample"],
            "base": row["parent"], "branch": row["branch"], "tag": row["tag"],
            "patch": row["patch_name"], "language": lang, "files": len(row["files"]),
            "owner": owner_map.get(row["repo"], "待定"), "wave": wave(row, lang),
        })
    out.sort(key=lambda r: (r["wave"], r["language"], r["repo"]))
    return out


def setup_doc():
    doc = Document()
    section = doc.sections[0]
    section.top_margin = Cm(2.0)
    section.bottom_margin = Cm(2.0)
    section.left_margin = Cm(2.0)
    section.right_margin = Cm(2.0)
    normal = doc.styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal.font.size = Pt(10)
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


def add_table(doc, headers, rows, font=8, widths=None):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Light Grid Accent 1"
    for i, header in enumerate(headers):
        table.rows[0].cells[i].text = header
        for run in table.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
            run.font.size = Pt(font)
    for values in rows:
        cells = table.add_row().cells
        for i, value in enumerate(values):
            cells[i].text = str(value)
            for p in cells[i].paragraphs:
                for run in p.runs:
                    run.font.size = Pt(font)
    if widths:
        for i, width in enumerate(widths):
            for row in table.rows:
                row.cells[i].width = Cm(width)
    return table


def build_docx(rows):
    doc = setup_doc()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("内部 Fork 分支协调材料")
    r.bold = True
    r.font.size = Pt(26)
    r.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run(f"28 个内部 backport 分支 · 版本 1.0 · {TODAY}").font.size = Pt(11)
    doc.add_page_break()

    doc.add_heading("一、目标与范围", level=1)
    doc.add_paragraph(
        "本材料用于协调 28 个内部 fork backport 分支的发布：确认 fork 地址、权限、CI、"
        "发布负责人和内部版本，按批次推送分支与 tag，完成校验、测试和内部发布。"
    )
    for text in [
        "范围：28 个无可用上游发布 tag 的内部补丁组；不含常规依赖升级组。",
        "输入：已校验的 patch、base、分支名、tag、SHA256 和发布脚本。",
        "输出：内部 fork 分支/tag、CI/SBOM、内部版本、tracker 回填。",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    doc.add_heading("二、角色与所需输入", level=1)
    add_table(
        doc,
        ["角色", "职责", "需要的输入/产出"],
        [
            ["仓库 owner", "确认分支策略、测试和发布流程", "发布负责人、测试命令"],
            ["Fork 管理员", "提供 fork 地址和权限", "fork URL、访问方式、分支保护"],
            ["CI owner", "配置 release_gate、跑测试和 SBOM", "CI 系统、runner、结果"],
            ["安全/PolicyGuard", "维护 patch、校验、tracker", "补丁、校验结果"],
            ["发布经理", "打 tag、内部发布、回填版本", "内部版本、发布日期"],
        ],
        widths=[3.0, 6.0, 7.0],
    )
    doc.add_paragraph()
    doc.add_paragraph("每个仓库必须提供：")
    for text in [
        "fork URL（SSH 优先；不要把 token 写进 URL）；",
        "访问方式与权限（谁能 push/tag）；",
        "CI 系统与 runner（GitHub Actions/GitLab CI/内部流水线）；",
        "发布负责人和联系方式；",
        "内部版本命名与发布通道（包仓库/镜像/制品库）。",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    doc.add_heading("三、分支、tag 与安全约定", level=1)
    add_table(
        doc,
        ["项", "约定"],
        [
            ["分支", "policyguard/<CVE>-<sha8>（已生成，勿改）"],
            ["tag", "policyguard-<CVE>-<sha8>（annotated tag）"],
            ["base", "仓库必须先镜像 base 提交；缺失则先补镜像"],
            ["推送", "只新增分支/tag，不 force push，不覆盖已有分支"],
            ["发布", "CI/SBOM/回归通过后才允许内部发布"],
            ["回填", "tracker 记录分支、tag、commit、CI、内部版本"],
        ],
        widths=[3.0, 12.0],
    )

    doc.add_heading("四、发布流程", level=1)
    steps = [
        ("1. 填表", "在 fork协调跟踪表 填 fork URL、访问方式、CI、发布负责人。"),
        ("2. 映射", "把 repo,fork_url 写入 fork_remotes.csv。"),
        ("3. 预演", "运行 publish_internal_fork.py（默认 dry-run），检查命令和 SHA256。"),
        ("4. 推送", "确认后 --execute 推送分支/tag；单个仓库可先试点。"),
        ("5. 校验", "运行 verify_published.py，确认分支/tag/父提交/patch-id。"),
        ("6. CI/回归", "把 release_gate/ 放入 fork，跑测试和 SBOM；失败即停。"),
        ("7. 内部发布", "按组织流程发布内部版本；回填 tracker 与发布记录。"),
    ]
    for title, text in steps:
        p = doc.add_paragraph()
        p.add_run(title + "：").bold = True
        p.add_run(text)

    doc.add_paragraph("关键命令：")
    for line in [
        "python publish_internal_fork.py",
        "python publish_internal_fork.py --execute",
        "python verify_published.py",
    ]:
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.5)
        p.add_run(line).font.name = "Consolas"

    doc.add_heading("五、建议批次", level=1)
    doc.add_paragraph(
        "批次按补丁规模和语言粗分，便于先小后大；实际顺序可按 owner/发布窗口调整。"
    )
    for wave in (1, 2, 3, 4):
        wave_rows = [r for r in rows if r["wave"] == wave]
        doc.add_paragraph(f"Wave {wave}（{len(wave_rows)} 个）").runs[0].bold = True
        add_table(
            doc,
            ["仓库", "CVE", "语言", "文件数", "建议 owner"],
            [[r["repo"], r["cve"], r["language"], r["files"], r["owner"]] for r in wave_rows],
            font=7.5,
            widths=[6.0, 4.0, 2.2, 1.6, 3.0],
        )
        doc.add_paragraph()

    doc.add_heading("六、协调节奏与升级", level=1)
    add_table(
        doc,
        ["时间", "动作", "产出"],
        [
            ("D+0", "发出 fork 信息收集通知", "跟踪表初始状态"),
            ("D+2", "确认 fork URL、权限、CI、发布负责人", "可推送仓库清单"),
            ("D+3", "Wave 1 dry-run/推送/校验", "分支/tag + verify 结果"),
            ("D+7", "Wave 2-3 推送、CI、回归", "CI artifact"),
            ("D+14", "Wave 4 收尾、内部发布", "内部版本"),
            ("D+16", "复盘并切换上游版本", "结论"),
        ],
        font=8,
        widths=[2.0, 7.0, 5.0],
    )
    doc.add_paragraph()
    doc.add_paragraph(
        "阻塞升级：D+3 未提供 fork 信息升级仓库 owner；D+7 未推送升级项目组；"
        "D+14 未发布升级安全/管理层。"
    )

    doc.add_heading("七、通知模板", level=1)
    template_box(
        doc,
        """主题：请提供 PolicyGuard 内部 fork 映射与发布负责人（28 个仓库）

各位好：
为完成 28 个内部 backport 分支的发布，请协助提供每个仓库的：
1. fork URL（SSH 优先，不要把 token 写进 URL）；
2. 访问方式与 push/tag 权限；
3. CI 系统/runner；
4. 发布负责人和联系方式；
5. 内部版本命名与发布通道。

跟踪表：{{跟踪表链接}}
补丁与发布说明：{{fork_release/README 链接}}
截止：{{截止日期}}

注意：不要 force push；分支/tag 已预生成；CI/回归通过前不要标记已修复。
收到请回复“已收到 + 负责人”。""",
    )
    template_box(
        doc,
        """【IM 简短版】
请协助填写 28 个内部 fork 仓库的 fork URL、权限、CI、发布负责人。
跟踪表：{{链接}}
截止：{{截止日期}}
要求：SSH 优先、不写 token、不 force push。""",
    )
    template_box(
        doc,
        """【Wave 启动】
Wave {{n}} 开始推送：{{仓库列表}}。
已填 fork 映射的仓库先 dry-run，确认后 --execute；推送后运行 verify_published.py 并触发 CI。
阻塞请在跟踪表备注并 @owner。""",
    )

    doc.add_heading("八、Checklist", level=1)
    checklist = [
        "fork URL 已填，SSH/HTTPS 访问已验证",
        "base 提交已在 fork 中",
        "push/tag 权限已确认",
        "CI 系统/runner 已确认",
        "发布负责人/联系方式已填",
        "内部版本命名/发布通道已确认",
        "dry-run 输出已复核",
        "分支/tag 已推送，verify_published.py 通过",
        "CI 测试/SBOM 通过",
        "内部发布完成并回填 tracker",
        "上游包含修复后切回官方版本",
    ]
    for i, item in enumerate(checklist, 1):
        doc.add_paragraph(f"☐ {i:02d}. {item}")

    doc.add_heading("九、附录：28 个仓库", level=1)
    add_table(
        doc,
        ["仓库", "CVE", "base", "分支", "owner"],
        [[r["repo"], r["cve"], r["base"][:12], r["branch"], r["owner"]] for r in rows],
        font=6.5,
        widths=[5.5, 3.2, 2.6, 5.0, 3.0],
    )

    path = BASE / f"内部Fork分支协调手册_{TODAY}.docx"
    doc.save(path)
    return path


def build_markdown(rows):
    lines = [
        "# 内部 Fork 分支协调材料（28 组）",
        "",
        f"版本 1.0 · {TODAY}",
        "",
        "## 目标",
        "",
        "协调 28 个内部 backport 分支的 fork 映射、推送、校验、CI 和内部发布。",
        "",
        "## 需要每个仓库提供",
        "",
        "- fork URL（SSH 优先，不写 token）",
        "- push/tag 权限",
        "- CI 系统/runner",
        "- 发布负责人/联系方式",
        "- 内部版本命名/发布通道",
        "",
        "## 约定",
        "",
        "| 项 | 约定 |",
        "| --- | --- |",
        "| 分支 | `policyguard/<CVE>-<sha8>` |",
        "| tag | `policyguard-<CVE>-<sha8>` |",
        "| base | fork 必须先有 base 提交 |",
        "| 推送 | 不 force push、不覆盖 |",
        "| 发布 | CI/回归通过后才发布 |",
        "",
        "## 流程",
        "",
        "1. 填 `fork协调跟踪表_28组.xlsx`；",
        "2. 填 `fork_remotes.csv`；",
        "3. `python publish_internal_fork.py` dry-run；",
        "4. `--execute` 推送；",
        "5. `python verify_published.py`；",
        "6. 跑 `release_gate/` CI 与回归；",
        "7. 内部发布并回填 tracker。",
        "",
        "## 批次",
        "",
    ]
    for wave in (1, 2, 3, 4):
        wave_rows = [r for r in rows if r["wave"] == wave]
        lines.append(f"### Wave {wave}（{len(wave_rows)} 个）")
        lines.append("")
        lines.append("| 仓库 | CVE | 语言 | 文件数 | owner |")
        lines.append("| --- | --- | --- | ---: | --- |")
        for r in wave_rows:
            lines.append(f"| {r['repo']} | {r['cve']} | {r['language']} | {r['files']} | {r['owner']} |")
        lines.append("")
    lines += [
        "## 通知模板（邮件）",
        "",
        "```text",
        "主题：请提供 PolicyGuard 内部 fork 映射与发布负责人（28 个仓库）",
        "请提供：fork URL、访问方式/权限、CI、发布负责人、内部版本通道。",
        "跟踪表：{{链接}}；截止：{{截止日期}}。",
        "要求：SSH 优先、不写 token、不 force push；CI/回归通过前不得标记已修复。",
        "```",
        "",
        "## 通知模板（IM）",
        "",
        "```text",
        "请协助填写 28 个内部 fork 仓库的 fork URL、权限、CI、发布负责人。",
        "跟踪表：{{链接}}；截止：{{截止日期}}。",
        "```",
        "",
        "## Checklist",
        "",
        "- [ ] fork URL/权限已验证",
        "- [ ] base 已在 fork",
        "- [ ] CI/发布负责人已确认",
        "- [ ] dry-run 已复核",
        "- [ ] 分支/tag 已推送且 verify 通过",
        "- [ ] CI/回归通过",
        "- [ ] 内部发布并回填 tracker",
        "",
    ]
    path = BASE / f"内部Fork分支协调手册_{TODAY}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def build_tracker(rows):
    wb = Workbook()
    ws = wb.active
    ws.title = "28组协调"
    headers = ["序号", "仓库", "CVE", "CWE", "样本", "base", "分支", "tag", "补丁",
               "语言", "建议 owner", "建议批次", "fork URL", "访问方式", "CI 系统",
               "发布负责人", "状态", "分支推送", "校验结果", "CI 结果", "内部版本",
               "发布日期", "阻塞/备注"]
    ws.append(headers)
    for cell in ws[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER
    for i, r in enumerate(rows, 1):
        ws.append([i, r["repo"], r["cve"], r["cwe"], r["sample"], r["base"], r["branch"],
                   r["tag"], r["patch"], r["language"], r["owner"], r["wave"],
                   "", "", "", "", "待协调", "", "", "", "", "", ""])
    widths = [6, 32, 18, 10, 10, 44, 42, 42, 18, 10, 22, 8, 44, 12, 18, 14, 12, 12, 12, 12, 18, 12, 30]
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = width
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:W{len(rows) + 1}"
    last = len(rows) + 1
    access = DataValidation(type="list", formula1='"SSH,HTTPS,内部 Git,待定"', allow_blank=True)
    status = DataValidation(type="list", formula1='"待协调,待fork,已fork,已推送,校验通过,CI通过,已发布,阻塞,不适用"', allow_blank=True)
    ci = DataValidation(type="list", formula1='"GitHub Actions,GitLab CI,内部流水线,待定"', allow_blank=True)
    for dv, col in [(access, "N"), (status, "Q"), (ci, "O")]:
        ws.add_data_validation(dv)
        dv.add(f"{col}2:{col}{last}")

    onboarding = wb.create_sheet("fork信息收集", 0)
    oh = ["仓库", "CVE", "分支", "tag", "fork URL", "访问方式", "CI 系统",
          "发布负责人", "联系方式", "分支保护", "内部版本命名", "备注"]
    onboarding.append(oh)
    for cell in onboarding[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    for r in rows:
        onboarding.append([r["repo"], r["cve"], r["branch"], r["tag"], "", "", "", "", "", "", "", ""])
    for i, width in enumerate([32, 18, 42, 42, 44, 12, 18, 14, 20, 12, 24, 30], 1):
        onboarding.column_dimensions[onboarding.cell(row=1, column=i).column_letter].width = width
    onboarding.freeze_panes = "A2"
    onboarding.auto_filter.ref = f"A1:L{len(rows) + 1}"

    plan = wb.create_sheet("协调计划")
    plan.append(["时间", "动作", "对象", "产出"])
    for cell in plan[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    for row in [
        ("D+0", "发出 fork 信息收集通知", "28 个仓库 owner", "跟踪表"),
        ("D+2", "确认 fork URL/权限/CI/发布负责人", "各 owner", "可推送清单"),
        ("D+3", "Wave 1 dry-run/推送/校验", "Wave 1", "分支/tag"),
        ("D+7", "Wave 2-3 推送/CI", "Wave 2-3", "CI artifact"),
        ("D+14", "Wave 4 收尾/内部发布", "Wave 4", "内部版本"),
        ("D+16", "复盘/切回上游", "项目组", "结论"),
    ]:
        plan.append(row)
    for i, width in enumerate([10, 36, 20, 24], 1):
        plan.column_dimensions[plan.cell(row=1, column=i).column_letter].width = width

    summary = wb.create_sheet("汇总")
    summary.append(["项目", "数值"])
    for cell in summary[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    summary.append(["总仓库数", len(rows)])
    for w in (1, 2, 3, 4):
        summary.append([f"Wave {w}", sum(1 for r in rows if r["wave"] == w)])
    for status_name in ["待协调", "待fork", "已fork", "已推送", "校验通过", "CI通过", "已发布", "阻塞", "不适用"]:
        summary.append([f"状态-{status_name}", f'=COUNTIF(28组协调!$Q$2:$Q${last},"{status_name}")'])
    summary.append([])
    summary.append(["owner", "仓库数"])
    for owner, count in Counter(r["owner"] for r in rows).most_common():
        summary.append([owner, count])
    summary.column_dimensions["A"].width = 30
    summary.column_dimensions["B"].width = 12

    path = BASE / "fork协调跟踪表_28组.xlsx"
    wb.save(path)
    return path


def build_onboarding_csv(rows):
    path = BASE / "fork_onboarding_template.csv"
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["repo", "cve", "branch", "tag", "fork_url", "access_method", "ci_system",
                    "release_owner", "contact", "branch_protection", "internal_version_scheme", "notes"])
        for r in rows:
            w.writerow([r["repo"], r["cve"], r["branch"], r["tag"], "", "", "", "", "", "", "", ""])
    return path


def main():
    rows = load_rows()
    print("wrote", build_docx(rows))
    print("wrote", build_markdown(rows))
    print("wrote", build_tracker(rows))
    print("wrote", build_onboarding_csv(rows))


if __name__ == "__main__":
    main()
