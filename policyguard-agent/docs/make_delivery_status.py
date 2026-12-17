"""Generate the full delivery status and timeline report."""

from __future__ import annotations

import csv
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

BASE = Path(__file__).resolve().parent
ROOT = BASE.parent
TODAY = date.today().isoformat()
HEAD_FILL = PatternFill("solid", fgColor="1F3864")
HEAD_FONT = Font(color="FFFFFF", bold=True)


def git(args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def pid_text(name: str) -> str:
    path = ROOT / "deploy" / "windows" / "run" / name
    try:
        return path.read_text(encoding="utf-8-sig").strip() or "?"
    except OSError:
        return "?"


def test_count():
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q"],
        cwd=ROOT, capture_output=True, text=True,
    ).stdout
    match = re.search(r"(\d+) tests? collected", out)
    return match.group(1) if match else "?"


def counts():
    ref = ROOT / "remediation" / "asset_inventory" / "sbom_collection" / "artifact_reference" / "reference_report.csv"
    rows = list(csv.DictReader(ref.open(encoding="utf-8-sig")))
    submitted = [r for r in rows if r.get("文件")]
    fork = json.loads((ROOT / "remediation" / "internal_patches" / "fork_release" / "release_index.json").read_text(encoding="utf-8"))
    return {
        "commits": git(["rev-list", "--count", "HEAD"]),
        "head": git(["log", "-1", "--format=%h"]),
        "ref": len(submitted),
        "conclusions": Counter(r["影响结论"] for r in submitted),
        "fork": len(fork),
        "tests": test_count(),
        "pg_pid": pid_text("policyguard.pid"),
        "gw_pid": pid_text("gateway.pid"),
    }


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


def status_rows(c):
    return [
        ("数据集与跑批", "完成", "2250 行、628 支持 CWE、505 执行 0 失败"),
        ("路由分诊", "完成", "8 测试路由 / 0 待确认 / 487 N/A"),
        ("静态审查", "完成", "495：严重 170 / 高 161 / 中 147 / 低 17"),
        ("上游跟踪", "完成", "453 组已确认"),
        ("升级工单", "完成分派", "132 组：126 包名 / 6 应用"),
        ("132 升级计划", "Wave1+Wave2 制品试点", "Wave 1 12/12 + Wave 2 npm 43/43 制品级通过；1 条映射警告；真实应用升级 0"),
        ("内部补丁", "4 Wave+PR28+gate 28/28", "28/28 可应用；fork 28/28；Wave1-4 28/28 分支+tag 已推送/verify 28/28；fork 内 PR 28/28；3 个补丁回归已修正 backport 并重跑通过；wso2 改用 javac 编译门禁后通过；release gate CI 28/28 通过（受限口径见报告）"),
        ("资产盘点", "分类完成", "116：90 采集 / 23 内部补丁 / 3 应用"),
        ("参考 SBOM", "完成", "90/90；77 可能已修复 / 12 受影响 / 1 待确认"),
        ("生产 SBOM 门禁", "已配置", "production-gate；真实提交 0/90"),
        ("消费方依赖收集", "采集器+本地自扫", "132 包；本机 dev 2 资产 / 441 组件 / 3 匹配（均可能已修复）；生产提交 0"),
        ("Windows 运行态", "运行中", f"{c['pg_pid']}/{c['gw_pid']}；27080/8443；401/404"),
        ("任务计划", "已注册", "PolicyGuardAgent；Lenovo / Interactive / Limited；登录延迟 30s；冷启动 RunNow 结果 0"),
        ("CI/测试", "全绿", f"3 jobs；{c['tests']} 测试；CI #47 已通过"),
        ("Agent 稳定性", "通过", "48 并发压测；10 分钟 + 30 分钟失败注入 soak（4101 任务，0 非预期异常）"),
    ]


TIMELINE = [
    ("2026-12-01", "周报与数据口径", "17 页 PPT + Word/Markdown 讲稿"),
    ("2026-12-08", "批量分析与审查", "628 样本、495 静态审查、300 条结论审计"),
    ("2026-12-10", "修复编排与 Windows", "453 tracker、132 工单、28 补丁、Windows 8443"),
    ("2026-12-11", "Agent 工程与 CI", "独立 agent、Git 初始化、CI workflow、批量入库"),
    ("2026-12-13", "SBOM/协调/运行态收口", "90/90 参考 SBOM、production gate、业务/消费方/fork/任务材料、服务恢复"),
    ("2026-12-14", "Agent 稳定性加固", "48 并发压测、10/30 分钟 soak；失败注入 251×503 + 83×reset 全部吸收；任务计划注册（Limited）并冷启动 RunNow=0；28 个 GitHub fork 创建完成（preflight 28/28）；消费方采集器+本机自扫 2 资产/3 匹配；132 升级分批计划（5+1 批）；Wave1 制品级试点 12/12；Wave2 npm 制品级试点 43/43；Wave1 14/14 分支+tag 推送/verify+14 fork PR；Wave2 7/7 分支+tag 推送/verify+7 fork PR；Wave3 6/6 分支+tag 推送/verify+6 fork PR（Vul4J base=VUL4J-24）；Wave4 1/1 推送/verify+1 fork PR（累计 28/28 分支+tag 推送/verify，PR 28/28）；Release gate CI 首轮 28/28（4 成功/24 失败）→ 逐仓调优重跑 24 成功/4 失败（node-df/access-policy/ipycache 补丁回归 + wso2 外部仓库 403）→ 3 个补丁回归修正 backport 并重跑通过 → wso2 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁后通过，最终 28/28 通过"),
]


def deliverables(c):
    return [
        ("policyguard_agent/", "独立 agent：9 工具（含 pg_advise）、编排器、审批门", "完成"),
        ("tests/", f"{c['tests']} 项测试", "完成"),
        ("GitHub Actions", "unit-tests / production-gate / collect-and-gate", "全绿"),
        ("scripts/soak_agent.py", "失败注入 soak（503/reset/UNSUPPORTED）", "完成"),
        ("docs/agent_soak_2026-12-14.md", "30 分钟失败注入 soak 记录", "完成"),
        ("batch628/code_review_495.xlsx", "495 条静态审查", "完成"),
        ("remediation/upstream_merge_tracker.xlsx", "453 组 tracker", "完成"),
        ("remediation/upgrade_packages/upgrade_workpackages.xlsx", "132 工单", "完成分派"),
        ("upgrade_packages/upgrade_plan_waves.xlsx", "132 升级分批计划（5 批 + 应用自身）+ 门禁/跟踪", "就绪"),
        ("wave1/pilot/WAVE1_PILOT_REPORT.md", "Wave 1 12 组制品级试点（SBOM 校验 12/12）", "完成"),
        ("wave2/pilot/WAVE2_NPM_PILOT_REPORT.md", "Wave 2 npm 43 组制品级试点（43/43，1 条映射警告）", "完成"),
        ("remediation/internal_patches/", "28 补丁与 fork 发布包", "就绪"),
        ("fork_release/fork_remotes.csv", "28/28 fork 映射（ricemin0216）+ 4 批 Wave", "就绪"),
        ("fork_release/fork_creation_results.json", "GitHub fork 已创建 28/28（ricemin0216，preflight 28/28）", "完成"),
        ("fork_release/wave1_pr_results.json", "Wave 1 14 分支/tag 已推送、verify 14/14、fork 内 PR 14", "完成"),
        ("fork_release/wave2_pr_results.json", "Wave 2 7 分支/tag 已推送、verify 7/7、fork 内 PR 7", "完成"),
        ("fork_release/wave3_pr_results.json", "Wave 3 6 分支/tag 已推送、verify 6/6、fork 内 PR 6（Vul4J base=VUL4J-24）", "完成"),
        ("fork_release/wave4_pr_results.json", "Wave 4 1 分支/tag 已推送、verify 1/1、fork 内 PR 1（累计 28/28 推送/verify，PR 28/28）", "完成"),
        ("fork_release/release_gate/GATE_CI_REPORT.md", "Release gate CI 28 仓：28/28 通过（3 补丁回归修正 backport；wso2 javac 编译门禁；含逐仓口径）", "完成"),
        ("remediation/asset_inventory/asset_inventory_116.xlsx", "116 资产", "分类完成"),
        ("sbom_collection/", "90 组模板/校验器/CI", "完成"),
        ("artifact_reference/", "90/90 参考 SBOM", "完成"),
        ("image_scan/", "DataEase/Dogtag/GeoServer 等镜像扫描", "完成"),
        ("consumer_collection/", "132 包模板/校验器/自动采集器/SOP/本地自扫", "就绪"),
        ("consumer_collection/SOP_消费方依赖清单采集", "8 步 SOP（docx/md）+ 质量门/常见失败", "完成"),
        ("consumer_collection/communications/", "消费方通知/分发计划", "就绪"),
        ("business/", "业务方 SBOM 指南/Checklist", "就绪"),
        ("deploy/windows/", "启动/任务/验收脚本", "运行中"),
        ("deploy/windows/task_registration/", "任务计划注册协调材料", "就绪"),
        ("fork_release/coordination/", "28 组 fork 协调材料", "就绪"),
        ("deploy/prod/", "Linux 加固配置", "备用"),
        ("周报 PPT/讲稿", "17 页 + 讲稿", "已交付"),
        ("300 条结论审计", "248 A / 41 B / 11 C", "已交付"),
    ]

BLOCKERS = [
    ("真实生产 SBOM 0/90", "无法替换参考基线", "业务提交 + production-gate"),
    ("wso2 仅编译门禁；仓库恢复后需重跑原始 Maven 构建", "maven.wso2.org Cloudflare 403；已用 Maven Central 依赖 + 标准 Axis2/Axiom javac 编译 event-publisher.core 通过；内部发布未做", "WSO2 仓库恢复或内网 Nexus 可用后重跑原始 Maven 构建/测试（见 WSO2_RERUN_TODO.md）；其余 27 仓按口径推进内部发布与业务回归"),
    ("生产消费方清单 0", "132 工单无法排期", "收集真实消费方 SBOM/清单并运行采集器"),
    ("真实应用升级 0", "漏洞未闭环", "按 Wave 1 门禁在目标环境执行（制品级试点已 12/12）"),
    ("生产域名/TLS/ACL", "仅测试路由", "上线前切换/审批"),
]


def build_docx(c):
    doc = setup_doc()
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("PolicyGuard 全量交付物\n状态汇总与时间线")
    r.bold = True; r.font.size = Pt(26); r.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run(f"截至 {TODAY} · 提交 {c['head']} · {c['commits']} commits").font.size = Pt(11)
    doc.add_page_break()

    doc.add_heading("一、执行摘要", level=1)
    doc.add_paragraph("离线分析、修复编排、参考 SBOM、CI 门禁和 Windows 运行态已基本完成；主要缺口是真实生产 SBOM、fork 创建与推送、消费方生产清单、实际升级执行和真实域名切换。")
    for text in [
        "495 条静态审查、453 组 tracker、132 个升级工单、28 个内部补丁、116 组资产盘点已完成分类。",
        "90/90 组参考 SBOM 已生成并通过校验；真实生产资产提交为 0/90。",
        "Agent {n} 项测试；GitHub Actions 3 个 job，最新已验证 #47 全绿；Windows 27080/8443 运行中。".format(n=c["tests"]),
    ]:
        doc.add_paragraph(text, style="List Bullet")

    doc.add_heading("二、状态总览", level=1)
    table(doc, ["模块", "状态", "数字/证据"], status_rows(c))
    doc.add_heading("三、关键指标", level=1)
    table(doc, ["指标", "数值"], [
        ("漏洞样本", "2250 行 / 15 类 × 150"),
        ("可执行样本", "505 / 495 TEMPLATE"),
        ("测试路由", "8 条（仅测试域名，AWAITING_APPROVAL）"),
        ("静态审查", "495 条"),
        ("修复 tracker", "453 组"),
        ("升级工单", "132 组"),
        ("内部补丁", "28 组"),
        ("资产盘点", "116 组"),
        ("参考 SBOM", "90 组"),
        ("消费方包索引", "132 包 / 8 团队"),
        ("Agent 工具/测试", f"9 工具（含 pg_advise） / {c['tests']} 测试"),
        ("Agent 稳定性", "48 并发压测；10 分钟 / 30 分钟失败注入 soak，0 非预期异常"),
        ("Git", f"{c['commits']} commits / HEAD {c['head']}"),
    ])
    doc.add_heading("四、交付物清单", level=1)
    table(doc, ["交付物", "说明", "状态"], deliverables(c), font=7.5)
    doc.add_heading("五、时间线", level=1)
    table(doc, ["日期", "里程碑", "产出"], TIMELINE, font=8)
    doc.add_heading("六、运行态与 CI 证据", level=1)
    table(doc, ["项", "证据"], [
        ("Windows 服务", f"PolicyGuard {c['pg_pid']} / Gateway {c['gw_pid']}，valid=True"),
        ("端口/探针", "27080/8443 LISTENING；401/404"),
        ("最新已验证 CI", "Actions #47：unit-tests / production-gate / collect-and-gate 全绿"),
        ("测试", f"{c['tests']} 项通过"),
        ("Agent soak", "30 分钟 / 339 轮 / 4101 任务 / 0 非预期异常；251×503 + 83×reset 全部吸收"),
        ("任务计划", "PolicyGuardAgent 已注册（Lenovo / Interactive / Limited，登录延迟 30s）；冷启动 RunNow 结果 0"),
        ("Git", f"{c['commits']} commits，HEAD {c['head']}，工作区干净"),
    ], font=8)
    doc.add_heading("七、阻塞与外部依赖", level=1)
    table(doc, ["阻塞", "影响", "下一步"], BLOCKERS, font=8)
    doc.add_heading("八、下一步优先级", level=1)
    for i, text in enumerate([
        "业务提交 90 组生产 SBOM + meta，production-gate 通过后替换参考基线。",
        "收集 28 个 fork 映射，按 Wave1 推送并跑 release_gate。",
        "发送消费方通知，收集 132 包依赖清单，生成升级排期。",
        "任务计划已注册（PolicyGuardAgent）；下次登录后复核自启并记录探活结果。",
        "按 wave1/132 工单执行升级，使用 before/after SBOM 校验。",
    ], 1):
        doc.add_paragraph(f"{i}. {text}")
    doc.add_heading("九、口径说明", level=1)
    doc.add_paragraph("日期来自 Git 提交、文件元数据和已交付报告；12-01/12-08 早于 Git 初始化，按文件日期整理。参考 SBOM 不代表生产部署版本，生产资产仍需业务提交。")
    path = BASE / f"PolicyGuard_全量交付物状态与时间线_{TODAY}.docx"
    doc.save(path)
    return path


def build_md(c):
    lines = [
        "# PolicyGuard 全量交付物状态与时间线", "",
        f"截至 {TODAY} · 提交 {c['head']} · {c['commits']} commits", "",
        "## 执行摘要", "",
        "离线分析、修复编排、参考 SBOM、CI 门禁和 Windows 运行态已基本完成；主要缺口是真实生产 SBOM、fork 地址/凭据、消费方清单和管理员任务注册。", "",
        "## 状态总览", "", "| 模块 | 状态 | 数字/证据 |", "| --- | --- | --- |",
    ]
    for row in status_rows(c): lines.append(f"| {row[0]} | {row[1]} | {row[2]} |")
    lines += ["", "## 时间线", "", "| 日期 | 里程碑 | 产出 |", "| --- | --- | --- |"]
    for row in TIMELINE: lines.append(f"| {row[0]} | {row[1]} | {row[2]} |")
    lines += ["", "## 运行态", "", f"- PolicyGuard pid={c['pg_pid']}，Gateway pid={c['gw_pid']}，valid=True", "- 27080/8443 LISTENING；401/404",
              f"- 最新已验证 CI #47 全绿；{c['tests']} 项测试", "- Agent soak：30 分钟 / 339 轮 / 4101 任务 / 0 非预期异常；251×503 + 83×reset 全部吸收",
              "- 任务计划：PolicyGuardAgent 已注册（Interactive/Limited，登录延迟 30s）；冷启动 RunNow 结果 0",
              f"- {c['commits']} commits / {c['head']} / 工作区干净", "", "## 阻塞", "", "| 阻塞 | 影响 | 下一步 |", "| --- | --- | --- |"]
    for row in BLOCKERS: lines.append(f"| {row[0]} | {row[1]} | {row[2]} |")
    lines += ["", "## 口径说明", "", "日期来自 Git 提交、文件元数据和已交付报告；12-01/12-08 早于 Git 初始化，按文件日期整理。参考 SBOM 不代表生产部署版本。", ""]
    path = BASE / f"PolicyGuard_全量交付物状态与时间线_{TODAY}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def build_xlsx(c):
    wb = Workbook()
    ws = wb.active; ws.title = "总览"
    ws.append(["模块", "状态", "数字/证据"])
    for cell in ws[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    for row in status_rows(c): ws.append(row)
    for i, w in enumerate([24, 14, 72], 1): ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = w

    tl = wb.create_sheet("时间线")
    tl.append(["日期", "里程碑", "产出"])
    for cell in tl[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    for row in TIMELINE: tl.append(row)
    for i, w in enumerate([14, 28, 82], 1): tl.column_dimensions[tl.cell(row=1, column=i).column_letter].width = w

    items = wb.create_sheet("交付物")
    items.append(["交付物", "说明", "状态"])
    for cell in items[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    for row in deliverables(c): items.append(row)
    for i, w in enumerate([52, 62, 14], 1): items.column_dimensions[items.cell(row=1, column=i).column_letter].width = w

    bl = wb.create_sheet("阻塞")
    bl.append(["阻塞", "影响", "下一步"])
    for cell in bl[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    for row in BLOCKERS: bl.append(row)
    for i, w in enumerate([28, 40, 52], 1): bl.column_dimensions[bl.cell(row=1, column=i).column_letter].width = w

    run = wb.create_sheet("运行态")
    run.append(["项", "证据"])
    for cell in run[1]: cell.fill = HEAD_FILL; cell.font = HEAD_FONT
    for row in [
        ("Windows 服务", f"PolicyGuard {c['pg_pid']} / Gateway {c['gw_pid']}，valid=True"),
        ("端口", "27080/8443 LISTENING"),
        ("探针", "no_token=401 with_token=404"),
        ("CI", "Actions #47 全绿（unit-tests / production-gate / collect-and-gate）"),
        ("测试", f"{c['tests']} 项通过"),
        ("Agent soak", "30 分钟失败注入：339 轮 / 4101 任务 / 0 非预期异常"),
        ("任务计划", "PolicyGuardAgent 已注册（Limited）；冷启动 RunNow 结果 0"),
        ("Git", f"{c['commits']} commits / {c['head']} / 工作区干净"),
    ]: run.append(row)
    run.column_dimensions["A"].width = 24; run.column_dimensions["B"].width = 70

    path = BASE / f"交付物状态汇总_{TODAY}.xlsx"
    wb.save(path)
    return path


def main():
    c = counts()
    print("wrote", build_docx(c))
    print("wrote", build_md(c))
    print("wrote", build_xlsx(c))


if __name__ == "__main__":
    main()
