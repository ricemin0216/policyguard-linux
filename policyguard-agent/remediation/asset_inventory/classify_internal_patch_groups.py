"""Classify the 23 no-release asset groups as internal-patch work.

These repositories have no release tag containing the fix, so comparing a
deployed version to a target version is meaningless. Their disposition is an
internal patch from remediation/internal_patches/, not a dependency upgrade.
"""

from __future__ import annotations

import csv
from collections import Counter
from datetime import date
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parent
ASSET = BASE.parent / "asset_inventory"
PATCH_ROOT = BASE.parent / "internal_patches"


def main():
    with (PATCH_ROOT / "internal_patch_plan.csv").open(encoding="utf-8-sig", newline="") as f:
        plan = {r["仓库"]: r for r in csv.DictReader(f)}

    wb = load_workbook(ASSET / "asset_inventory_116.xlsx")
    ws = wb["资产盘点"]
    counts = Counter()
    rows = []
    for row in ws.iter_rows(min_row=2, max_row=ws.max_row):
        repo = str(row[1].value or "")
        if row[15].value != "包名待确认" or repo not in plan:
            continue
        patch = str(plan[repo].get("补丁文件") or "").replace("\\", "/")
        patch = patch.split("remediation/")[-1]
        row[11].value = "（内部补丁）"
        row[12].value = "源码"
        row[13].value = "不适用（无发布版本）"
        row[14].value = "不适用（无发布版本）"
        row[15].value = "内部补丁"
        row[16].value = f"无发布 tag；补丁：remediation/{patch}"
        row[18].value = date.today().isoformat()
        counts["内部补丁"] += 1
        rows.append((repo, row[4].value, patch))

    status = Counter(str(r[15] or "") for r in ws.iter_rows(min_row=2, values_only=True))
    summary = wb["汇总"]
    labels = {
        "状态-包名待确认": status.get("包名待确认", 0),
        "状态-未开始": status.get("未开始", 0),
        "状态-不适用": status.get("不适用", 0),
        "状态-内部补丁": status.get("内部补丁", 0),
    }
    seen = set()
    for row in summary.iter_rows(min_row=2):
        label = str(row[0].value or "")
        if label in labels:
            row[1].value = labels[label]
            seen.add(label)
    for label, value in labels.items():
        if label not in seen:
            summary.append([label, value])
    wb.save(ASSET / "asset_inventory_116.xlsx")

    # per-owner CSV
    header = ["仓库", "CWE", "样本号", "目标版本", "包名", "生态", "采集方式", "采集命令"]
    groups: dict[str, list[list]] = {}
    for row in ws.iter_rows(min_row=2, values_only=True):
        owner = str(row[10] or "未分配").replace("/", "_")
        groups.setdefault(owner, []).append(
            [row[1], row[2], row[3], row[4], row[11] or "", row[12] or "", row[13] or "", row[14] or ""]
        )
    for owner, items in groups.items():
        with (ASSET / f"by_owner_{owner}.csv").open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(header)
            writer.writerows(items)

    lines = [
        "# 23 个无发布版本资产的处置分类",
        "",
        f"日期：{date.today().isoformat()}",
        "",
        "这些组在当前稳定 tag 中均不含修复，无法用“当前版本 vs 目标版本”判定；",
        "处置方式统一为内部补丁，补丁清单见 `remediation/internal_patches/`。",
        "",
        "| 仓库 | 目标/tag | 补丁 |",
        "| --- | --- | --- |",
    ]
    for repo, target, patch in rows:
        lines.append(f"| {repo} | {target} | {patch} |")
    (BASE / "internal_patch_classification.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("classified", dict(counts), "status", dict(status))


if __name__ == "__main__":
    main()
