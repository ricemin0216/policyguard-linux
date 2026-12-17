"""Generate SBOM collection templates for the 90 remaining upgrade groups.

The 23 internal-patch groups and 3 application-only groups are excluded; they
do not need an SBOM version comparison.
"""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

from openpyxl import Workbook, load_workbook
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.datavalidation import DataValidation

BASE = Path(__file__).resolve().parent
INVENTORY = BASE.parent / "asset_inventory_116.xlsx"

HEADERS = [
    "组 ID", "原序号", "仓库", "CWE", "样本号", "目标版本/tag", "包名/组件", "生态",
    "负责团队", "采集单元/系统", "部署环境", "部署方式", "建议采集命令",
    "SBOM 文件（提交名）", "SBOM 格式", "生成工具/版本", "生成时间",
    "SBOM 当前版本", "匹配状态", "影响结论", "证据/备注", "提交人", "提交日期", "状态",
]

HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True)
THIN = Side(style="thin", color="D9D9D9")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def safe_name(repo: str) -> str:
    return repo.replace("/", "__")


def load_rows():
    wb = load_workbook(INVENTORY, read_only=True)
    ws = wb["资产盘点"]
    rows = []
    for r in ws.iter_rows(min_row=2, values_only=True):
        if str(r[15]) != "未开始":
            continue
        seq = int(r[0])
        file_name = f"PG-{seq:03d}_{safe_name(str(r[1]))}.cdx.json"
        rows.append({
            "group": f"PG-{seq:03d}",
            "seq": seq,
            "repo": r[1],
            "cwe": r[2],
            "samples": r[3],
            "target": r[4],
            "package": r[11],
            "ecosystem": r[12],
            "owner": r[10],
            "command": f"syft <镜像或目录> -o cyclonedx-json > {file_name}",
            "file": file_name,
        })
    wb.close()
    return rows


def write_workbook(rows):
    wb = Workbook()
    ws = wb.active
    ws.title = "采集清单"
    ws.append(HEADERS)
    for cell in ws[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER
    ws.row_dimensions[1].height = 34

    for r in rows:
        ws.append([
            r["group"], r["seq"], r["repo"], r["cwe"], r["samples"], r["target"],
            r["package"], r["ecosystem"], r["owner"], "", "", "", r["command"],
            r["file"], "CycloneDX JSON", "", "", "", "", "未判定", "", "", "", "待采集",
        ])

    widths = [10, 8, 32, 10, 14, 20, 48, 10, 22, 24, 12, 14, 46, 44, 16, 22, 22, 18, 12, 14, 36, 12, 12, 12]
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = width
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:X{len(rows) + 1}"

    validations = {
        "K": '"生产,预发,测试,开发,未定"',
        "L": '"容器镜像,主机进程,虚拟机,包管理,源码部署,未定"',
        "S": '"已匹配,未匹配,多个版本,不适用"',
        "T": '"受影响,可能已修复,待确认,未判定"',
        "X": '"待采集,已提交,已校验,需补充,不适用"',
    }
    for col, formula in validations.items():
        dv = DataValidation(type="list", formula1=formula, allow_blank=True)
        dv.error = "请从下拉列表选择"
        dv.errorTitle = "无效值"
        dv.prompt = "选择预定义值"
        dv.promptTitle = "填写提示"
        ws.add_data_validation(dv)
        dv.add(f"{col}2:{col}{len(rows) + 1}")

    ws.conditional_formatting.add(
        f"X2:X{len(rows) + 1}",
        CellIsRule(operator="equal", formula=['"已校验"'], fill=PatternFill("solid", fgColor="C6EFCE")),
    )
    ws.conditional_formatting.add(
        f"X2:X{len(rows) + 1}",
        CellIsRule(operator="equal", formula=['"需补充"'], fill=PatternFill("solid", fgColor="FFEB9C")),
    )
    ws.conditional_formatting.add(
        f"X2:X{len(rows) + 1}",
        CellIsRule(operator="equal", formula=['"已提交"'], fill=PatternFill("solid", fgColor="BDD7EE")),
    )

    # instructions
    guide = wb.create_sheet("采集说明", 1)
    guide_lines = [
        ("PolicyGuard SBOM 采集说明（90 组）", ""),
        ("范围", "asset_inventory_116.xlsx 中状态为“未开始”的 90 个升级采集组；另有 23 组内部补丁、3 组应用自身不在本表。"),
        ("目标", "拿到每个组件在实际部署单元中的当前版本，与目标修复版本比较，判定受影响/可能已修复/待确认。"),
        ("步骤 1", "按负责团队拆分表认领；填写采集单元/系统、部署环境、部署方式。"),
        ("步骤 2", "在对应镜像/主机/构建产物上生成 CycloneDX JSON，文件按“组 ID_仓库.cdx.json”命名。"),
        ("步骤 3", "把文件放入 submissions/，并把状态改为“已提交”，填写工具版本、生成时间、当前版本和证据。"),
        ("步骤 4", "运行 validate_submissions.py 或人工复核；通过后状态为“已校验”，否则“需补充”。"),
        ("格式", "优先 CycloneDX JSON 1.4/1.5；SPDX 请先转换。CSV 兜底需包含 name/group/version/ecosystem。"),
        ("命名", "PG-001_apache__tika.cdx.json；一个组有多个部署单元时追加环境后缀，如 __prod。"),
        ("禁止", "不要填目标版本冒充当前版本；不要提交含 token/密码的构建日志；不要把“已修复”写在未验证的资产上。"),
        ("判定", "当前版本 ≥ 目标分支之一 → 可能已修复（按分支复核）；低于所有目标 → 受影响；无法比较 → 待确认。"),
        ("提交目录", "remediation/asset_inventory/sbom_collection/submissions/"),
    ]
    for left, right in guide_lines:
        guide.append([left, right])
    guide["A1"].font = Font(bold=True, size=14, color="1F3864")
    guide.column_dimensions["A"].width = 18
    guide.column_dimensions["B"].width = 110
    for row in guide.iter_rows(min_row=2):
        row[0].font = Font(bold=True)
        row[1].alignment = Alignment(wrap_text=True, vertical="top")

    # field dictionary
    fields = wb.create_sheet("字段说明")
    fields.append(["字段", "必填", "说明", "示例"])
    for cell in fields[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    field_rows = [
        ("组 ID", "是", "预填，勿改；用于匹配提交文件", "PG-001"),
        ("采集单元/系统", "是", "该组件实际所在系统、服务或镜像名", "内容管理平台 / cms-api"),
        ("部署环境", "是", "生产/预发/测试/开发；同一系统多环境请分开填写", "生产"),
        ("部署方式", "是", "容器镜像、主机进程、虚拟机、包管理、源码部署", "容器镜像"),
        ("SBOM 文件", "是", "按预填名称提交；扩展名 .cdx.json", "PG-001_apache__tika.cdx.json"),
        ("SBOM 格式", "是", "默认 CycloneDX JSON；SPDX 请先转换", "CycloneDX JSON"),
        ("生成工具/版本", "是", "syft/trivy/cdxgen 及版本", "syft 1.18.0"),
        ("生成时间", "是", "ISO 8601 或 YYYY-MM-DD HH:MM", "2026-12-12 10:00"),
        ("SBOM 当前版本", "是", "从 SBOM 中读出的组件版本；不要填目标版本", "3.3.2"),
        ("匹配状态", "是", "已匹配/未匹配/多个版本/不适用", "已匹配"),
        ("影响结论", "是", "按当前版本与目标版本比较；不确定填待确认", "受影响"),
        ("证据/备注", "是", "SBOM 路径、镜像 digest、命令输出或特殊情况", "sha256:..."),
        ("提交人", "是", "姓名或工号", "张三"),
        ("状态", "是", "提交后由校验脚本改为已校验/需补充", "已提交"),
    ]
    for row in field_rows:
        fields.append(row)
    for i, width in enumerate([18, 8, 60, 44], 1):
        fields.column_dimensions[fields.cell(row=1, column=i).column_letter].width = width
    fields.freeze_panes = "A2"

    # summary with live formulas
    summary = wb.create_sheet("汇总")
    summary.append(["项目", "数值"])
    for cell in summary[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    total = len(rows)
    last = total + 1
    summary.append(["总组数", total])
    for status in ["待采集", "已提交", "已校验", "需补充", "不适用"]:
        summary.append([f"状态-{status}", f'=COUNTIF(采集清单!$X$2:$X${last},"{status}")'])
    summary.append(["唯一仓库数", len({r["repo"] for r in rows})])
    summary.append([])
    summary.append(["负责团队", "组数"])
    for owner, count in Counter(r["owner"] for r in rows).most_common():
        summary.append([owner, count])
    summary.append([])
    summary.append(["生态", "组数"])
    for eco, count in Counter(r["ecosystem"] for r in rows).most_common():
        summary.append([eco, count])
    summary.column_dimensions["A"].width = 30
    summary.column_dimensions["B"].width = 12

    # examples (clearly excluded)
    examples = wb.create_sheet("填写示例")
    examples.append(["说明：以下两行仅演示字段，不是采集组；请勿复制到采集清单。"])
    examples.append(HEADERS)
    example_rows = [
        ["示例-A", "", "example/component", "CWE-502", "示例", "2.17.0", "org.example:demo-core", "Maven",
         "Java 平台组", "订单服务 / order-api", "生产", "容器镜像", "syft <image> -o cyclonedx-json",
         "example.cdx.json", "CycloneDX JSON", "syft 1.18.0", "2026-12-12 10:00", "2.14.1",
         "已匹配", "受影响", "镜像 digest sha256:...", "张三", "2026-12-12", "已校验"],
        ["示例-B", "", "example/web", "CWE-79", "示例", "3.0.2", "demo-ui", "npm",
         "Node/前端组", "管理后台 / admin-web", "预发", "主机进程", "cdxgen -o sbom.json .",
         "example-b.cdx.json", "CycloneDX JSON", "cdxgen 10.0", "2026-12-12 11:00", "3.1.0",
         "已匹配", "可能已修复", "构建流水线 #123", "李四", "2026-12-12", "已校验"],
    ]
    for row in example_rows:
        examples.append(row)
    for i, width in enumerate(widths, 1):
        examples.column_dimensions[examples.cell(row=2, column=i).column_letter].width = width

    wb.save(BASE / "sbom_collection_90.xlsx")


def write_csvs(rows):
    with (BASE / "sbom_collection_90.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(HEADERS)
        for r in rows:
            writer.writerow([
                r["group"], r["seq"], r["repo"], r["cwe"], r["samples"], r["target"],
                r["package"], r["ecosystem"], r["owner"], "", "", "", r["command"],
                r["file"], "CycloneDX JSON", "", "", "", "", "未判定", "", "", "", "待采集",
            ])

    groups: dict[str, list] = {}
    for r in rows:
        groups.setdefault(r["owner"], []).append(r)
    for owner, items in groups.items():
        safe = owner.replace("/", "_")
        with (BASE / "by_owner" / f"{safe}.csv").open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADERS)
            for r in items:
                writer.writerow([
                    r["group"], r["seq"], r["repo"], r["cwe"], r["samples"], r["target"],
                    r["package"], r["ecosystem"], r["owner"], "", "", "", r["command"],
                    r["file"], "CycloneDX JSON", "", "", "", "", "未判定", "", "", "", "待采集",
                ])

    with (BASE / "submission_manifest.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["组 ID", "仓库", "负责团队", "期望文件", "状态", "提交路径", "备注"])
        for r in rows:
            writer.writerow([r["group"], r["repo"], r["owner"], r["file"], "待提交", "", ""])


def main():
    rows = load_rows()
    if len(rows) != 90:
        raise SystemExit(f"expected 90 rows, got {len(rows)}")
    write_workbook(rows)
    write_csvs(rows)
    print("wrote", BASE / "sbom_collection_90.xlsx", "rows", len(rows))


if __name__ == "__main__":
    main()
