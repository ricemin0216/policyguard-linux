"""Resolve the 23 upgrade work packages that had no package coordinate.

Evidence used for each row:
  * repository module path from the static review (which artifact is vulnerable)
  * Maven Central `maven-metadata.xml` / version directory probes
  * npm registry / PyPI JSON endpoints
  * explicit "application-only" classification when no public library exists

Writes:
  upgrade_workpackages.xlsx / .csv   (adds 备注, fills package + ecosystem + source)
  ../asset_inventory/asset_inventory_116.xlsx  (fills 18 matching rows)
  ../asset_inventory/by_owner_*.csv  (regenerated)
  package_resolution.md
"""

from __future__ import annotations

import csv
from collections import Counter
from datetime import date
from pathlib import Path

from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

BASE = Path(__file__).resolve().parent
ASSET = BASE.parent / "asset_inventory"

# repo -> (package, ecosystem, source, note, target_override)
RESOLVED = {
    "apache/tika": (
        "org.apache.tika:tika-core; org.apache.tika:tika-parser-miscoffice-module",
        "Maven",
        "Maven Central 坐标核对",
        "覆盖 10-022 与 10-047；两个模块均需升级到 3.3.2",
        None,
    ),
    "alanshaw/markdown-pdf": (
        "markdown-pdf",
        "npm",
        "npm registry 核对",
        "npm 最新 11.0.0；目标 v9.0.0 为修复 tag",
        None,
    ),
    "apache/lucene-solr": (
        "org.apache.solr:solr-core",
        "Maven",
        "Maven Central 坐标核对",
        "目标 4.1 规范化为 4.1.0（4.1 目录不存在）",
        "4.1.0",
    ),
    "bcgit/bc-java": (
        "org.bouncycastle:bcprov-jdk15on",
        "Maven",
        "Maven Central 坐标核对",
        "core 模块对应 bcprov；1.60 已发布",
        None,
    ),
    "BigBadaboom/androidsvg": (
        "com.caverock:androidsvg",
        "Maven",
        "Maven Central 坐标核对",
        "Release_1.3 对应制品版本 1.3",
        None,
    ),
    "binary-husky/gpt_academic": (
        "（应用自身）",
        "应用",
        "无公开库坐标",
        "GPT Academic 为应用；按修复提交修复 Cookie 反序列化",
        None,
    ),
    "celery/celery": ("celery", "PyPI", "PyPI 核对", "5.2.2 已发布", None),
    "CycloneDX/cyclonedx-core-java": (
        "org.cyclonedx:cyclonedx-core-java",
        "Maven",
        "Maven Central 坐标核对",
        "目标 tag 规范化为 11.0.1",
        "11.0.1",
    ),
    "diffplug/spotless": (
        "com.diffplug.spotless:spotless-plugin-gradle",
        "Maven",
        "Maven Central 坐标核对",
        "3.20.0 为插件版本；受影响代码在 spotless-lib-extra（1.20.0）",
        None,
    ),
    "eXist-db/exist": (
        "org.exist-db:exist-core",
        "Maven",
        "Maven Central 坐标核对",
        "5.1.0 已发布",
        None,
    ),
    "facebook/buck": (
        "（应用自身）",
        "应用",
        "无公开库坐标",
        "Buck 构建工具；按源码补丁修复",
        None,
    ),
    "facebook/create-react-app": (
        "react-dev-utils",
        "npm",
        "npm registry 核对",
        "受影响包为 monorepo 内 react-dev-utils",
        None,
    ),
    "FusionAuth/fusionauth-samlv2": (
        "io.fusionauth:fusionauth-samlv2",
        "Maven",
        "仓库模块坐标；Central 未检索到",
        "0.5.4 未在 Maven Central 检索到，按源码发布核对",
        None,
    ),
    "h2database/h2database": (
        "com.h2database:h2",
        "Maven",
        "Maven Central 坐标核对",
        "2.0.202 已发布",
        None,
    ),
    "kovidgoyal/calibre": (
        "（应用自身）",
        "应用",
        "无公开库坐标",
        "Calibre 桌面应用；PyPI calibre 非本项目",
        None,
    ),
    "mapfish/mapfish-print": (
        "org.mapfish.print:print-lib",
        "Maven",
        "Maven Central 坐标核对",
        "3.25.0 未在 Central 发布（最新 3.22.0），按源码 tag 核对",
        None,
    ),
    "RS485/LogisticsPipes": (
        "（应用自身）",
        "应用",
        "无公开库坐标",
        "Forge 模组；按源码补丁修复",
        None,
    ),
    "spring-projects/spring-amqp": (
        "org.springframework.amqp:spring-amqp",
        "Maven",
        "Maven Central 坐标核对",
        "目标 1.7.4 规范化为 1.7.4.RELEASE",
        "1.7.4.RELEASE",
    ),
    "spring-projects/spring-batch": (
        "org.springframework.batch:spring-batch-core",
        "Maven",
        "Maven Central 坐标核对",
        "受影响模块为 spring-batch-core",
        None,
    ),
    "spring-projects/spring-integration": (
        "org.springframework.integration:spring-integration-xml",
        "Maven",
        "Maven Central 坐标核对",
        "受影响模块为 spring-integration-xml；去掉 v 前缀",
        "6.1.2",
    ),
    "tensorflow/tensorflow": (
        "tensorflow",
        "PyPI",
        "PyPI 核对",
        "受影响的 Python 包为 tensorflow；v2.7.0 去掉 v 前缀",
        "2.7.0",
    ),
    "triplea-game/triplea": (
        "（应用自身）",
        "应用",
        "无公开库坐标",
        "TripleA 游戏应用；按源码补丁修复",
        None,
    ),
    "zmister2016/mrdoc": (
        "（应用自身）",
        "应用",
        "无公开库坐标",
        "MrDoc 应用；按源码补丁修复",
        None,
    ),
}

APP_ACTION = "按修复提交/内部补丁修复；不适用依赖升级；回归相关导入/解析功能"

ACTIONS = {
    "apache/tika": "在 dependencyManagement 中将 org.apache.tika:tika-core 与 tika-parser-miscoffice-module 升级到 3.3.2；mvn test",
    "alanshaw/markdown-pdf": "npm install markdown-pdf@9.0.0；更新 lockfile；npm test",
    "apache/lucene-solr": "将 org.apache.solr:solr-core 升级到 4.1.0；mvn test",
    "bcgit/bc-java": "将 org.bouncycastle:bcprov-jdk15on 升级到 1.60；mvn test",
    "BigBadaboom/androidsvg": "将 com.caverock:androidsvg 升级到 1.3；mvn test",
    "celery/celery": 'pip install "celery>=5.2.2"；更新锁文件；pytest',
    "CycloneDX/cyclonedx-core-java": "将 org.cyclonedx:cyclonedx-core-java 升级到 11.0.1；mvn test",
    "diffplug/spotless": "将 com.diffplug.spotless:spotless-plugin-gradle 升级到 3.20.0（lib-extra 1.20.0）；mvn test",
    "eXist-db/exist": "将 org.exist-db:exist-core 升级到 5.1.0；mvn test",
    "facebook/create-react-app": "npm install react-dev-utils@4.2.2（按分支选 1.0.4/2.0.2/3.1.2/4.2.2）；更新 lockfile；npm test",
    "FusionAuth/fusionauth-samlv2": "将 io.fusionauth:fusionauth-samlv2 升级到 0.5.4（源码构建核对）；mvn test",
    "h2database/h2database": "将 com.h2database:h2 升级到 2.0.202；mvn test",
    "mapfish/mapfish-print": "将 org.mapfish.print:print-lib 升级到 3.25.0（源码 tag 核对）；mvn test",
    "spring-projects/spring-amqp": "将 org.springframework.amqp:spring-amqp 升级到 1.7.4.RELEASE；mvn test",
    "spring-projects/spring-batch": "将 org.springframework.batch:spring-batch-core 升级到 4.2.4.RELEASE；mvn test",
    "spring-projects/spring-integration": "将 org.springframework.integration:spring-integration-xml 升级到 6.1.2；mvn test",
    "tensorflow/tensorflow": 'pip install "tensorflow>=2.7.0"；更新锁文件；pytest',
}


def main():
    wb = load_workbook(BASE / "upgrade_workpackages.xlsx")
    ws = wb["升级工单"]
    header_fill = PatternFill("solid", fgColor="1F3864")
    header_font = Font(color="FFFFFF", bold=True)
    if ws.max_column < 17 or ws.cell(row=1, column=17).value != "备注":
        cell = ws.cell(row=1, column=17, value="备注")
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(17)].width = 52

    counts = Counter()
    for row in ws.iter_rows(min_row=2, max_row=ws.max_row):
        repo = str(row[2].value or "")
        if row[13].value:
            counts["原有包名"] += 1
            continue
        item = RESOLVED.get(repo)
        if not item:
            counts["仍未解决"] += 1
            continue
        package, eco, source, note, target = item
        row[13].value = package
        row[14].value = eco
        row[15].value = source
        row[16].value = note
        if target:
            row[4].value = target
        if eco == "应用":
            row[10].value = APP_ACTION
            counts["应用自身"] += 1
        else:
            if repo in ACTIONS:
                row[10].value = ACTIONS[repo]
            counts["新填包名"] += 1
    for row in ws.iter_rows(min_row=2, max_row=ws.max_row):
        if row[13].value and not row[15].value:
            row[15].value = "既有工单（manifest 解析）"
    wb.save(BASE / "upgrade_workpackages.xlsx")

    # CSV export from the updated sheet
    with (BASE / "upgrade_workpackages.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        for row in ws.iter_rows(values_only=True):
            writer.writerow(row)

    # Propagate to the asset inventory
    awb = load_workbook(ASSET / "asset_inventory_116.xlsx")
    aws = awb["资产盘点"]
    acounts = Counter()
    for row in aws.iter_rows(min_row=2, max_row=aws.max_row):
        repo = str(row[1].value or "")
        if row[11].value:
            continue
        item = RESOLVED.get(repo)
        if not item:
            continue
        package, eco, source, note, _ = item
        row[11].value = package
        row[12].value = eco
        row[15].value = "不适用" if eco == "应用" else "未开始"
        row[16].value = f"包名来源：{source}。{note}"
        row[18].value = date.today().isoformat()
        acounts["应用自身" if eco == "应用" else "已补包名"] += 1
    awb.save(ASSET / "asset_inventory_116.xlsx")

    # Refresh summary counts
    status = Counter(str(r[15] or "") for r in aws.iter_rows(min_row=2, values_only=True))
    summary = awb["汇总"]
    for row in summary.iter_rows(min_row=2):
        label = str(row[0].value or "")
        if label == "状态-包名待确认":
            row[1].value = status.get("包名待确认", 0)
        elif label == "状态-未开始":
            row[1].value = status.get("未开始", 0)
    if not any(str(r[0].value or "") == "状态-不适用" for r in summary.iter_rows(min_row=2)):
        summary.append(["状态-不适用", status.get("不适用", 0)])
    else:
        for row in summary.iter_rows(min_row=2):
            if str(row[0].value or "") == "状态-不适用":
                row[1].value = status.get("不适用", 0)
    awb.save(ASSET / "asset_inventory_116.xlsx")

    # Regenerate per-owner CSVs
    header = ["仓库", "CWE", "样本号", "目标版本", "包名", "生态", "采集方式", "采集命令"]
    groups: dict[str, list[list]] = {}
    for row in aws.iter_rows(min_row=2, values_only=True):
        owner = str(row[10] or "未分配")
        groups.setdefault(owner, []).append(
            [row[1], row[2], row[3], row[4], row[11] or "", row[12] or "", row[13] or "", row[14] or ""]
        )
    for owner, rows in groups.items():
        safe = owner.replace("/", "_").replace("\\", "_")
        with (ASSET / f"by_owner_{safe}.csv").open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(header)
            writer.writerows(rows)

    # Report
    lines = [
        "# 23 个未定位包名的处置结果",
        "",
        f"日期：{date.today().isoformat()}",
        "",
        "依据：静态审查给出的受影响模块路径 + Maven Central / npm / PyPI 实际坐标核对。",
        "没有公开库坐标的应用标为“应用自身”，走源码/内部补丁，不做依赖升级。",
        "",
        f"- 新填库包名：{counts['新填包名']}",
        f"- 判定应用自身：{counts['应用自身']}",
        f"- 仍未解决：{counts['仍未解决']}",
        f"- 资产盘点同步：{dict(acounts)}",
        "",
        "| 仓库 | 包名 | 生态 | 目标版本 | 来源 | 备注 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    targets = {
        str(r[2].value): (r[4].value, r[13].value, r[14].value, r[15].value, r[16].value)
        for r in ws.iter_rows(min_row=2, max_row=ws.max_row)
        if str(r[2].value) in RESOLVED
    }
    for repo in RESOLVED:
        t = targets.get(repo)
        if not t:
            continue
        target, package, eco, source, note = t
        lines.append(f"| {repo} | {package} | {eco} | {target} | {source} | {note} |")
    (BASE / "package_resolution.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("workpackages:", dict(counts))
    print("asset inventory:", dict(acounts))


if __name__ == "__main__":
    main()
