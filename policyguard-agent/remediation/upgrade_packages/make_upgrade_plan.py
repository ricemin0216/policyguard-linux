"""Generate the 132-workpackage phased upgrade plan (waves + tracking workbook).

Wave 1 is the existing 12-group pilot plan (wave1/wave1_upgrade_plan.csv).
Remaining library groups are batched by ecosystem (npm -> pip -> Maven -> composer)
and the 6 application-self groups are tracked separately as non-upgrade work.
Current versions, evidence and execution results stay blank until real data is
collected; this script never invents current versions or "fixed" status.
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter, OrderedDict
from datetime import date
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.worksheet.datavalidation import DataValidation

BASE = Path(__file__).resolve().parent
WORKPACKAGES = BASE / "upgrade_workpackages.csv"
WAVE1 = BASE / "wave1" / "wave1_upgrade_plan.csv"
TODAY = date.today().isoformat()

HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True)
THIN = Alignment(wrap_text=True, vertical="top")

COLUMNS = [
    "批次", "批次名称", "序号", "仓库", "CWE", "生态", "包名/组件", "目标版本",
    "当前版本（待采集）", "升级动作", "目标版本存在性", "验证方式", "回滚",
    "建议负责团队", "执行人", "截止日期", "状态", "备注",
    "当前版本证据", "执行日期", "升级后版本", "升级前SBOM", "升级后SBOM", "验证结果", "回填日期",
]

WAVES = OrderedDict([
    ("Wave 1", {
        "name": "试点批", "eco": "混合", "entry": "wave1 计划与 12 组目标版本已验证存在；具备可运行环境",
        "action": "逐组确认当前版本→升级→升级前后 SBOM→回归→回填",
        "exit": "12/12 完成验证并回填；至少 1 组端到端留痕",
    }),
    ("Wave 2", {
        "name": "npm 依赖批", "eco": "npm", "entry": "Wave 1 退出；Node/npm 与 lockfile 可用",
        "action": "npm install <pkg>@<target>；更新 lockfile；npm test；SBOM 对比",
        "exit": "43 组升级完成，lockfile 与前后 SBOM 校验通过",
    }),
    ("Wave 3", {
        "name": "Python 依赖批", "eco": "pip", "entry": "Wave 2 退出；可为每个系统创建隔离 venv",
        "action": "pip install 目标版本；更新锁文件；pytest；SBOM 对比",
        "exit": "19 组升级完成，锁文件与前后 SBOM 校验通过",
    }),
    ("Wave 4", {
        "name": "JVM 依赖批", "eco": "Maven/Gradle", "entry": "Wave 3 退出；JDK + Maven/Gradle 构建环境可用",
        "action": "在 dependencyManagement/BOM 升到目标版本；mvn/gradle test；SBOM 对比",
        "exit": "49 组升级完成，依赖树与前后 SBOM 校验通过",
    }),
    ("Wave 5", {
        "name": "PHP 依赖批", "eco": "composer", "entry": "Wave 4 退出；PHP + Composer 环境可用",
        "action": "composer require 目标版本；更新 composer.lock；phpunit；SBOM 对比",
        "exit": "3 组升级完成，composer.lock 与前后 SBOM 校验通过",
    }),
    ("Wave 6", {
        "name": "应用自身处置", "eco": "应用", "entry": "不适用依赖升级；按修复提交/内部补丁流程",
        "action": "按修复提交/内部补丁修复源码；回归相关导入/解析功能",
        "exit": "6 组按源码/内部补丁流程关闭并留痕",
    }),
])

ECO_WAVE = {"npm": "Wave 2", "pip": "Wave 3", "Maven/Gradle": "Wave 4", "composer": "Wave 5"}

GATES = [
    ("0", "范围确认", "确认待升级系统/资产与对应工单", "资产盘点 / 消费方清单", "资产编号、系统、环境明确"),
    ("1", "采集当前版本", "从 SBOM / lockfile / pip list 等采集真实当前版本", "消费方报告 CSV、SBOM、清单路径", "当前版本非空且可追溯到真实制品"),
    ("2", "受影响判定", "对照目标版本；当前版本 ≥ 目标则记录并关闭，不再升级", "版本比较结果", "判定为受影响（或待确认已补齐）"),
    ("3", "备份与分支", "打 tag / 备份旧镜像与锁文件，准备回滚", "备份记录、分支名", "可一键回退"),
    ("4", "执行升级", "按“升级动作”升级到目标版本（不追最新版）", "变更 diff / lockfile / 依赖树", "目标包版本达到目标分支"),
    ("5", "升级后 SBOM 校验", "verify_upgrade.py 或消费方校验器验证 after SBOM", "before/after SBOM、校验 JSON/CSV", "after 组件版本 ≥ 目标分支（同 major/minor 优先）"),
    ("6", "回归测试", "跑单测/集成/安全用例", "测试日志摘要", "全部通过"),
    ("7", "回填与关闭", "更新本工作簿与 tracker，记录日期/证据", "本工作簿、tracker 状态更新", "状态=已回填，证据齐全"),
    ("R", "回滚", "升级或验证失败时回退旧版本/镜像/锁文件并记录", "回滚记录", "恢复原版本并标记阻塞原因"),
]

STATES = [
    ("待开始", "尚未采集当前版本/未排期", "进入 步骤 1"),
    ("待采集版本", "等待从 SBOM/清单采集当前版本", "步骤 1 完成后进入受影响判定"),
    ("待升级", "已确认受影响，等待升级窗口", "执行步骤 3-4"),
    ("升级中", "已备份并开始升级", "完成后进入待验证"),
    ("待验证", "升级完成，等待 SBOM 与回归验证", "执行步骤 5-6"),
    ("已验证", "SBOM 校验与回归通过", "回填后进入已回填"),
    ("已回填", "工作簿与 tracker 已更新，闭环", "关闭"),
    ("阻塞", "缺少环境/版本/凭据或验证失败", "记录原因，解除后回到之前状态"),
    ("不适用依赖升级", "应用自身，走源码/内部补丁", "按内部补丁流程处置"),
]


def load_csv(path: Path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def build_rows():
    workpackages = load_csv(WORKPACKAGES)
    wave1 = {(row["仓库"], row["CWE"]): row for row in load_csv(WAVE1)}
    rows = []
    used_wave1 = set()
    for wp in workpackages:
        key = (wp["仓库"], wp["CWE"])
        seq = wp["序号"]
        if key in wave1:
            w1 = wave1[key]
            used_wave1.add(key)
            wave = "Wave 1"
            package = w1["包名"]
            target = w1["目标版本"]
            action = w1["升级命令"]
            target_exists = w1["版本存在性"] or "待验证"
            team = w1["建议负责团队"]
            deadline = w1["截止日期"]
            note = w1["备注"] or wp.get("备注", "")
            status = "待开始"
        elif "（应用自身）" in (wp.get("OSV 包名") or ""):
            wave = "Wave 6"
            package = wp["OSV 包名"]
            target = wp["目标版本/tag"]
            action = wp["升级动作"]
            target_exists = "不适用"
            team = wp["建议负责团队"]
            deadline = wp["截止日期"]
            note = wp.get("备注", "")
            status = "不适用依赖升级"
        else:
            eco = wp["生态"]
            wave = ECO_WAVE.get(eco)
            if not wave:
                raise SystemExit(f"unknown ecosystem for seq {seq}: {eco!r}")
            package = wp["OSV 包名"]
            target = wp["目标版本/tag"]
            action = wp["升级动作"]
            target_exists = "待验证"
            team = wp["建议负责团队"]
            deadline = wp["截止日期"]
            note = wp.get("备注", "")
            status = "待开始"
        rows.append(OrderedDict([
            ("批次", wave), ("批次名称", WAVES[wave]["name"]), ("序号", seq),
            ("仓库", wp["仓库"]), ("CWE", wp["CWE"]), ("生态", wp["生态"]),
            ("包名/组件", package), ("目标版本", target), ("当前版本（待采集）", ""),
            ("升级动作", action), ("目标版本存在性", target_exists),
            ("验证方式", "升级前后 SBOM 校验（verify_upgrade.py / 消费方校验器）+ 单测/回归"),
            ("回滚", "保留旧锁文件/镜像/tag；失败回退并记录"),
            ("建议负责团队", team), ("执行人", "本人"), ("截止日期", deadline),
            ("状态", status), ("备注", note),
            ("当前版本证据", ""), ("执行日期", ""), ("升级后版本", ""),
            ("升级前SBOM", ""), ("升级后SBOM", ""), ("验证结果", ""), ("回填日期", ""),
        ]))
    missing = set(wave1) - used_wave1
    if missing:
        raise SystemExit(f"wave1 rows not found in workpackages: {sorted(missing)}")
    rows.sort(key=lambda r: (int(r["批次"].split()[1]), int(r["序号"])))
    return rows


def write_xlsx(rows, path: Path):
    wb = Workbook()
    ws = wb.active
    ws.title = "升级批次"
    ws.append(COLUMNS)
    for cell in ws[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="center")
    for row in rows:
        ws.append([row[col] for col in COLUMNS])
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = THIN
    widths = [8, 14, 6, 30, 9, 12, 34, 20, 14, 46, 12, 30, 24, 18, 8, 12, 13, 30,
              18, 12, 12, 16, 16, 12, 12]
    for index, width in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=index).column_letter].width = width
    ws.freeze_panes = "D2"
    ws.auto_filter.ref = f"A1:{ws.cell(row=1, column=len(COLUMNS)).column_letter}{ws.max_row}"
    validation = DataValidation(
        type="list",
        formula1='"' + ",".join(state[0] for state in STATES) + '"',
        allow_blank=True,
    )
    ws.add_data_validation(validation)
    validation.add(f"Q2:Q{ws.max_row}")

    overview = wb.create_sheet("批次总览")
    overview.append(["批次", "名称", "生态", "组数", "前置门", "主要动作", "退出标准"])
    for cell in overview[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    counts = Counter(row["批次"] for row in rows)
    for wave, meta in WAVES.items():
        overview.append([wave, meta["name"], meta["eco"], counts.get(wave, 0),
                         meta["entry"], meta["action"], meta["exit"]])
    for index, width in enumerate([10, 16, 14, 8, 44, 58, 46], 1):
        overview.column_dimensions[overview.cell(row=1, column=index).column_letter].width = width
    for row in overview.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = THIN

    gates = wb.create_sheet("执行门禁")
    gates.append(["步骤", "名称", "动作", "输入/证据", "通过标准"])
    for cell in gates[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    for gate in GATES:
        gates.append(list(gate))
    for index, width in enumerate([6, 16, 44, 32, 40], 1):
        gates.column_dimensions[gates.cell(row=1, column=index).column_letter].width = width
    for row in gates.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = THIN

    states = wb.create_sheet("状态说明")
    states.append(["状态", "含义", "允许的下一步"])
    for cell in states[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    for state in STATES:
        states.append(list(state))
    for index, width in enumerate([18, 44, 44], 1):
        states.column_dimensions[states.cell(row=1, column=index).column_letter].width = width

    notes = wb.create_sheet("说明")
    notes.append(["项", "说明"])
    for cell in notes[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    for item in [
        ("来源", "upgrade_workpackages.csv（132 组）与 wave1/wave1_upgrade_plan.csv（12 组试点）"),
        ("批次", "Wave 1 试点 12；Wave 2 npm 43；Wave 3 pip 19；Wave 4 Maven/Gradle 49；Wave 5 composer 3；Wave 6 应用自身 6"),
        ("当前版本", "留空待采集，必须来自真实制品 SBOM、lockfile 或运行环境；不得用目标版本/参考版本回填"),
        ("目标版本存在性", "仅 Wave 1 的 12 组已核验“存在”；其余为“待验证”，升级前先确认包坐标与版本"),
        ("边界", "本工作簿是执行编排与跟踪模板，不代表已升级/已修复；无真实系统环境时不得填执行结果"),
        ("应用自身", "6 组不走依赖升级，按修复提交/内部补丁处置"),
        ("配套工具", "verify_upgrade.py（前后 SBOM 校验）、消费方采集器/SOP、upstream_merge_tracker.xlsx"),
    ]:
        notes.append(list(item))
    notes.column_dimensions["A"].width = 20
    notes.column_dimensions["B"].width = 100
    for row in notes.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = THIN

    wb.save(path)


def write_markdown(rows, path: Path):
    counts = Counter(row["批次"] for row in rows)
    lines = [
        "# 132 升级工单下一步执行计划（分批）", "",
        f"日期：{TODAY} · 来源：`upgrade_workpackages.csv`（132 组）与 `wave1/wave1_upgrade_plan.csv`（12 组试点）", "",
        "## 现状", "",
        "- 132 组均为“严重”：库包 126 组（npm 45 / pip 21 / Maven/Gradle 57 / composer 3）+ 应用自身 6 组。",
        "- Wave 1（12 组）为既有试点批，目标版本已核验存在、状态待开始；其余 120 组尚未排期。",
        "- 当前实际升级执行为 0；126 组库包的当前版本需按消费方采集 SOP（SBOM / lockfile / pip list）确认后才能判定受影响。",
        "- 计划视图：`upgrade_plan_waves.xlsx`（升级批次 / 批次总览 / 执行门禁 / 状态说明）与 `upgrade_plan_waves.csv`。", "",
        "## 分批总览", "",
        "| 批次 | 名称 | 生态 | 组数 | 前置门 | 主要动作 | 退出标准 |",
        "| --- | --- | --- | ---: | --- | --- | --- |",
    ]
    for wave, meta in WAVES.items():
        lines.append(f"| {wave} | {meta['name']} | {meta['eco']} | {counts.get(wave, 0)} | {meta['entry']} | {meta['action']} | {meta['exit']} |")
    lines += ["", "执行顺序：Wave 1 → Wave 2（npm）→ Wave 3（pip）→ Wave 4（Maven/Gradle）→ Wave 5（composer）→ Wave 6（应用自身，不适用依赖升级）。", "",
              "## 执行门禁（每组通用）", "", "| 步骤 | 名称 | 动作 | 通过标准 |", "| --- | --- | --- | --- |"]
    for step, name, action, _input, passed in GATES:
        lines.append(f"| {step} | {name} | {action} | {passed} |")
    lines += ["",
              "- 关键原则：当前版本 ≥ 目标分支时记录证据并关闭，不做无效升级；低于目标才进入升级。",
              "- 升级后必须用 `verify_upgrade.py`（90 组模板内）或消费方校验器核对 before/after SBOM，再跑单测/回归；未通过不得关闭。",
              "- 升级不追“最新版”，只升到目标分支或最低安全版本；失败按回滚步骤恢复并标记阻塞。", "",
              "## Wave 1 试点批清单（12 组，先执行）", "",
              "| 序号 | 仓库 | CWE | 包名/组件 | 目标版本 | 升级动作 | 目标版本存在性 |",
              "| ---: | --- | --- | --- | --- | --- | --- |"]
    for row in [r for r in rows if r["批次"] == "Wave 1"]:
        lines.append(f"| {row['序号']} | {row['仓库']} | {row['CWE']} | `{row['包名/组件']}` | {row['目标版本']} | {row['升级动作']} | {row['目标版本存在性']} |")
    lines += ["", "## 后续批次", ""]
    for wave in ("Wave 2", "Wave 3", "Wave 4", "Wave 5"):
        group = [r for r in rows if r["批次"] == wave]
        lines.append(f"- {wave}（{WAVES[wave]['name']}，{len(group)} 组）：{WAVES[wave]['entry']}；动作：{WAVES[wave]['action']}；退出：{WAVES[wave]['exit']}。")
    apps = [r for r in rows if r["批次"] == "Wave 6"]
    lines.append(f"- Wave 6（应用自身，{len(apps)} 组）：" + "、".join(r["仓库"] for r in apps) + "；不走依赖升级，按修复提交/内部补丁处置。")
    lines += ["", "## 接下来 3 步", "",
              "1. 打开 `upgrade_plan_waves.xlsx`，对 Wave 1 的 12 组按门禁 0–2 采集当前版本并判定是否受影响（不伪造版本）。",
              "2. 对确认受影响的组执行升级与 before/after SBOM 校验，回填“升级后版本/验证结果/执行日期”，再按需推进 Wave 2。",
              "3. 每组完成后同步 `upstream_merge_tracker.xlsx` 与交付状态；无真实环境/版本的组保持“待开始/阻塞”，不得标记已验证。", "",
              "## 边界", "",
              "- 本计划只做编排、口径与跟踪模板，不代表任何一组已升级或已修复。",
              "- Wave 2–5 的包坐标与目标版本沿用升级工单数据（未经逐组存在性复核，升级前先验证）。",
              "- 6 个应用自身不适用依赖升级；其目标版本/升级动作列仅保留原始工单信息供内部补丁流程参考。", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=str(BASE / "upgrade_plan_waves.csv"))
    parser.add_argument("--xlsx", default=str(BASE / "upgrade_plan_waves.xlsx"))
    parser.add_argument("--md", default=str(BASE / f"UPGRADE_PLAN_{TODAY}.md"))
    args = parser.parse_args()
    rows = build_rows()
    out_csv = Path(args.csv)
    with out_csv.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    out_xlsx = Path(args.xlsx)
    write_xlsx(rows, out_xlsx)
    out_md = Path(args.md)
    write_markdown(rows, out_md)
    counts = Counter(r["批次"] for r in rows)
    print(f"wrote {out_csv}, {out_xlsx}, {out_md}")
    print("waves:", dict(sorted(counts.items(), key=lambda kv: int(kv[0].split()[1]))))


if __name__ == "__main__":
    main()
