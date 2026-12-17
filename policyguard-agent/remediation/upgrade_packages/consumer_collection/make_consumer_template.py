"""Generate the consumer dependency collection template and per-owner indexes."""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.datavalidation import DataValidation

BASE = Path(__file__).resolve().parent
UPGRADES = BASE.parent / "upgrade_workpackages.xlsx"
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True)
THIN = Side(style="thin", color="D9D9D9")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def upgrade_rows():
    wb = load_workbook(UPGRADES, read_only=True)
    ws = wb["升级工单"]
    rows = []
    for r in ws.iter_rows(min_row=2, values_only=True):
        rows.append({
            "seq": r[0], "priority": r[1], "repo": r[2], "cwe": r[3], "target": r[4],
            "language": r[5], "ecosystem": r[6], "samples": r[7], "owner": r[8],
            "package": r[13], "osv_ecosystem": r[14], "source": r[15], "note": r[16],
        })
    wb.close()
    return rows


def header(ws, names, widths):
    ws.append(names)
    for cell in ws[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER
    ws.row_dimensions[1].height = 32
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = width
    ws.freeze_panes = "A2"


def make_workbook(upgrades):
    wb = Workbook()
    wb.remove(wb.active)

    guide = wb.create_sheet("填写说明")
    lines = [
        ("消费方依赖清单收集说明", ""),
        ("目的", "找出哪些业务资产使用了 132 个升级包，并记录实际版本，判断是否需要升级。"),
        ("范围", "所有使用 Maven/Gradle、npm、pip、composer 依赖的业务系统/服务。"),
        ("步骤 1", "在“消费方资产”为每个系统/服务建一行，填资产编号、团队、环境、仓库、清单文件。"),
        ("步骤 2", "在“依赖包明细”按实际使用的包逐行填写；一个资产多个包多行。"),
        ("步骤 3", "版本必须来自 lockfile/构建产物/运行环境，不要填目标版本或猜版本。"),
        ("步骤 4", "保存为新文件（不要覆盖模板），运行 validate_consumer_dependencies.py 生成匹配报告。"),
        ("步骤 5", "把报告和清单提交到 consumer_collection/submissions/。"),
        ("版本锁定", "优先使用 package-lock.json、yarn.lock、pom.xml、requirements.txt、composer.lock 中的精确版本。"),
        ("不要", "不要提交 token、密码、私钥、完整构建日志；不要把参考 SBOM 当生产依赖。"),
        ("匹配规则", "校验器按包名/坐标匹配 132 工单，并按当前版本与目标分支比较。"),
        ("示例", "见“填写示例”表；示例不是真实资产。"),
    ]
    for left, right in lines:
        guide.append([left, right])
    guide["A1"].font = Font(bold=True, size=14, color="1F3864")
    guide.column_dimensions["A"].width = 18
    guide.column_dimensions["B"].width = 110
    for row in guide.iter_rows(min_row=2):
        row[0].font = Font(bold=True)
        row[1].alignment = Alignment(wrap_text=True, vertical="top")

    assets = wb.create_sheet("消费方资产")
    asset_headers = ["资产编号", "系统/服务名称", "负责团队", "联系人", "仓库/代码地址",
                     "部署环境", "部署方式", "主要语言/生态", "构建/发布流水线",
                     "依赖清单文件", "清单版本/commit/tag", "证据（路径/流水线号）",
                     "采集日期", "状态", "备注"]
    header(assets, asset_headers, [12, 28, 20, 14, 42, 12, 14, 18, 30, 40, 22, 36, 12, 12, 30])
    for _ in range(30):
        assets.append([""] * len(asset_headers))
    assets.auto_filter.ref = "A1:O31"
    env = DataValidation(type="list", formula1='"production,staging,test,development"', allow_blank=True)
    dep = DataValidation(type="list", formula1='"container,host,vm,package,source"', allow_blank=True)
    status = DataValidation(type="list", formula1='"待填写,采集中,已提交,已校验,需补充,不适用"', allow_blank=True)
    for dv, col in [(env, "F"), (dep, "G"), (status, "N")]:
        assets.add_data_validation(dv)
        dv.add(f"{col}2:{col}31")

    deps = wb.create_sheet("依赖包明细")
    dep_headers = ["资产编号", "包名/组件", "当前版本", "生态", "来源文件", "来源路径/URL",
                   "直接/传递", "版本已锁定", "证据（hash/行号）", "备注",
                   "匹配工单", "目标版本", "影响结论", "校验状态"]
    header(deps, dep_headers, [12, 42, 16, 12, 24, 42, 12, 12, 28, 24, 10, 20, 14, 12])
    for _ in range(400):
        deps.append([""] * len(dep_headers))
    deps.auto_filter.ref = "A1:N401"
    eco = DataValidation(type="list", formula1='"npm,PyPI,Maven,Packagist,其他"', allow_blank=True)
    direct = DataValidation(type="list", formula1='"直接,传递"', allow_blank=True)
    locked = DataValidation(type="list", formula1='"是,否"', allow_blank=True)
    dstatus = DataValidation(type="list", formula1='"待校验,已匹配,未匹配,需补充"', allow_blank=True)
    for dv, col in [(eco, "D"), (direct, "G"), (locked, "H"), (dstatus, "N")]:
        deps.add_data_validation(dv)
        dv.add(f"{col}2:{col}401")

    index = wb.create_sheet("132升级包索引")
    index_headers = ["序号", "优先级", "仓库", "CWE", "目标版本", "语言", "生态",
                     "建议负责团队", "包名", "OSV 生态", "包名来源", "备注"]
    header(index, index_headers, [6, 8, 32, 10, 24, 10, 12, 22, 44, 12, 24, 40])
    for u in upgrades:
        index.append([u["seq"], u["priority"], u["repo"], u["cwe"], u["target"],
                      u["language"], u["ecosystem"], u["owner"], u["package"],
                      u["osv_ecosystem"], u["source"], u["note"]])
    index.auto_filter.ref = f"A1:L{len(upgrades) + 1}"

    example = wb.create_sheet("填写示例")
    example.append(["说明：以下内容仅演示字段，不是真实资产；请勿直接提交。"])
    example.append(["资产编号", "系统/服务", "团队", "联系人", "仓库", "环境", "部署", "语言/生态",
                    "流水线", "清单文件", "版本", "证据", "日期", "状态", "备注"])
    example_rows = [
        ["APP-001", "示例订单服务", "Java 平台组", "张三", "git.example/order",
         "production", "container", "Java/Maven", "pipeline-123", "pom.xml", "v1.2.3",
         "镜像 digest sha256:...", "2026-12-13", "采集中", "示例"],
        ["APP-002", "示例管理后台", "Node/前端组", "李四", "git.example/admin",
         "staging", "host", "Node/npm", "pipeline-456", "package-lock.json", "v2.0.0",
         "/opt/admin/package-lock.json", "2026-12-13", "采集中", "示例"],
    ]
    for row in example_rows:
        example.append(row)
    example.append([])
    example.append(["资产编号", "包名/组件", "当前版本", "生态", "来源文件", "来源路径", "直接/传递",
                    "版本已锁定", "证据", "备注", "匹配工单", "目标版本", "影响结论", "校验状态"])
    example.append(["APP-001", "Django", "3.2.12", "PyPI", "requirements.txt", "requirements.txt",
                    "直接", "是", "行 12", "示例", "", "", "", ""])
    example.append(["APP-002", "org.apache.camel:camel-core", "4.20.0", "Maven", "pom.xml", "pom.xml",
                    "传递", "是", "dependency:tree", "示例", "", "", "", ""])
    for i, width in enumerate([12, 28, 20, 14, 42, 12, 14, 18, 30, 40, 22, 36, 12, 12, 30], 1):
        example.column_dimensions[example.cell(row=2, column=i).column_letter].width = width

    fields = wb.create_sheet("字段说明")
    fields.append(["字段", "必填", "说明", "示例"])
    for cell in fields[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    field_rows = [
        ("资产编号", "是", "唯一标识，建议 APP-001 递增", "APP-001"),
        ("系统/服务名称", "是", "实际部署单元", "order-service"),
        ("负责团队", "是", "业务/平台团队", "Java 平台组"),
        ("部署环境", "是", "生产/预发/测试/开发", "production"),
        ("部署方式", "是", "container/host/vm/package/source", "container"),
        ("依赖清单文件", "是", "实际使用的 manifest/lockfile 名称", "pom.xml"),
        ("包名/组件", "是", "Maven 用 group:artifact；npm/PyPI 用包名", "org.apache.camel:camel-core"),
        ("当前版本", "是", "来自 lockfile/构建产物/运行环境，不填目标版本", "4.20.0"),
        ("生态", "是", "npm/PyPI/Maven/Packagist/其他", "Maven"),
        ("来源文件", "是", "package-lock.json/requirements.txt/pom.xml 等", "pom.xml"),
        ("版本已锁定", "是", "精确版本填是；范围/约束填否并说明", "是"),
        ("直接/传递", "是", "直接依赖或传递依赖", "直接"),
        ("匹配工单", "自动", "校验器回填 132 工单序号", ""),
        ("影响结论", "自动", "校验器按版本比较生成", ""),
    ]
    for row in field_rows:
        fields.append(row)
    for i, width in enumerate([18, 8, 60, 44], 1):
        fields.column_dimensions[fields.cell(row=1, column=i).column_letter].width = width

    summary = wb.create_sheet("汇总")
    summary.append(["项目", "数值"])
    for cell in summary[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    summary.append(["资产数", "=COUNTA(消费方资产!A2:A31)"])
    summary.append(["依赖明细行", "=COUNTA(依赖包明细!A2:A401)"])
    for status in ["待填写", "采集中", "已提交", "已校验", "需补充", "不适用"]:
        summary.append([f"资产状态-{status}", f'=COUNTIF(消费方资产!$N$2:$N$31,"{status}")'])
    summary.append(["132 工单数", len(upgrades)])
    summary.append([])
    summary.append(["包所属团队", "工单数"])
    for owner, count in Counter(u["owner"] for u in upgrades).most_common():
        summary.append([owner, count])
    summary.column_dimensions["A"].width = 30
    summary.column_dimensions["B"].width = 12

    path = BASE / "消费方依赖清单模板_132.xlsx"
    wb.save(path)
    return path


def owner_csvs(upgrades):
    fields = ["序号", "优先级", "仓库", "CWE", "目标版本", "语言", "生态", "建议负责团队",
              "包名", "OSV 生态", "包名来源", "备注"]
    groups = {}
    for u in upgrades:
        groups.setdefault(u["owner"], []).append(u)
    for owner, rows in groups.items():
        safe = owner.replace("/", "_")
        with (BASE / "by_owner" / f"{safe}_包索引.csv").open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(fields)
            for u in rows:
                w.writerow([u["seq"], u["priority"], u["repo"], u["cwe"], u["target"],
                            u["language"], u["ecosystem"], u["owner"], u["package"],
                            u["osv_ecosystem"], u["source"], u["note"]])
    return len(groups)


def main():
    upgrades = upgrade_rows()
    path = make_workbook(upgrades)
    owner_count = owner_csvs(upgrades)
    print("wrote", path, "upgrades", len(upgrades), "owner files", owner_count)


if __name__ == "__main__":
    main()
