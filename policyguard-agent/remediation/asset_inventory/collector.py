"""Fill the 116-group asset inventory from a CycloneDX SBOM or a package CSV.

Usage:
  python collector.py --cyclonedx sbom.json --output filled.xlsx
  python collector.py --csv packages.csv --output filled.xlsx

Matching order per inventory package:
  1. exact coordinate  (maven group:artifact / npm & PyPI name)
  2. bare artifact name
  3. maven family prefix (e.g. inventory "dolphinscheduler" vs SBOM
     "dolphinscheduler-api"), reported as "家族匹配" in the evidence column.

Impact column is derived only when the inventory target is a release version.
Rows whose target is "修复提交..." are never marked fixed; they stay
"按内部补丁复核" because there is no released version to compare.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from datetime import date
from pathlib import Path
from urllib.parse import unquote

from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill

BASE = Path(__file__).resolve().parent
INVENTORY = BASE / "asset_inventory_116.xlsx"
VER = re.compile(r"(\d+(?:\.\d+)+)")


def version_key(text: str):
    m = VER.search(str(text or ""))
    if not m:
        return None
    parts = [int(x) for x in m.group(1).split(".")]
    # 4.1 and 4.1.0 are the same release; pad so tuple comparison agrees
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts)


def target_versions(text: str) -> list[tuple[int, ...]]:
    out = []
    for part in str(text or "").replace("；", ";").split(";"):
        if "修复提交" in part:
            continue
        key = version_key(part)
        if key:
            out.append(key)
    return out


def target_for_version(current, targets):
    if not current or not targets:
        return None
    same_minor = [t for t in targets if t[:2] == current[:2]]
    if same_minor:
        return max(same_minor)
    same_major = [t for t in targets if t[0] == current[0]]
    if same_major:
        return max(same_major)
    return max(targets)


def purl_key(purl: str) -> tuple[str, str, str]:
    """Return (coordinate, bare_artifact, ecosystem)."""
    body = purl.split("pkg:", 1)[-1]
    body = body.split("@", 1)[0].split("?", 1)[0]
    parts = [unquote(p) for p in body.split("/") if p]
    kind = parts[0].lower() if parts else ""
    if kind == "maven" and len(parts) >= 3:
        return f"{parts[1]}:{parts[2]}".lower(), parts[2].lower(), "Maven"
    if len(parts) >= 2:
        return parts[-1].lower(), parts[-1].lower(), kind
    return "", "", kind


def components_from_cyclonedx(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for item in data.get("components", []):
        name = str(item.get("name") or "")
        version = str(item.get("version") or "")
        group = str(item.get("group") or "")
        purl = str(item.get("purl") or "")
        key, bare, eco = purl_key(purl) if purl else ("", "", "")
        if not key:
            key = f"{group}:{name}".lower() if group else name.lower()
            bare = name.lower()
            eco = "Maven" if group else ""
        out.append((key, bare, version, eco))
    return out


def components_from_csv(path: Path):
    out = []
    with path.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            name = str(row.get("name") or row.get("package") or "").strip()
            group = str(row.get("group") or "").strip()
            version = str(row.get("version") or "").strip()
            eco = str(row.get("ecosystem") or "").strip()
            key = f"{group}:{name}".lower() if group else name.lower()
            out.append((key, name.lower(), version, eco))
    return out


def build_index(comps):
    by_key: dict[str, list[tuple[str, str]]] = {}
    by_bare: dict[str, list[tuple[str, str]]] = {}
    maven_family: dict[str, list[tuple[str, str, str]]] = {}
    for key, bare, version, eco in comps:
        if key:
            by_key.setdefault(key, []).append((version, eco))
        if bare:
            by_bare.setdefault(bare, []).append((version, eco))
        if ":" in key and (eco.lower() == "maven" or not eco):
            group, artifact = key.split(":", 1)
            maven_family.setdefault(artifact, []).append((key, version, eco))
    return by_key, by_bare, maven_family


def match_package(pkg: str, by_key, by_bare, maven_family):
    """Return (versions, evidence_mode, matched_coordinates)."""
    key = pkg.lower()
    bare = key.split(":")[-1]

    hits = by_key.get(key)
    if hits:
        return [v for v, _ in hits], "精确匹配", [key]

    hits = by_bare.get(bare)
    if hits:
        return [v for v, _ in hits], "按名称匹配", [bare]

    family = []
    if ":" in key:
        group, artifact = key.split(":", 1)
        for cand, versions in maven_family.items():
            if cand.startswith(artifact + "-") or artifact.startswith(cand + "-"):
                for coord, version, _ in versions:
                    if coord.split(":", 1)[0] == group:
                        family.append((coord, version))
    if family:
        coords = sorted({c for c, _ in family})
        return [v for _, v in family], "家族匹配", coords
    return [], "", []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cyclonedx")
    parser.add_argument("--csv")
    parser.add_argument("--output", default=str(INVENTORY.with_name("asset_inventory_filled.xlsx")))
    args = parser.parse_args()
    if not args.cyclonedx and not args.csv:
        parser.error("--cyclonedx or --csv is required")
    source = Path(args.cyclonedx or args.csv)
    comps = (
        components_from_cyclonedx(source)
        if args.cyclonedx
        else components_from_csv(source)
    )
    by_key, by_bare, maven_family = build_index(comps)

    wb = load_workbook(INVENTORY)
    ws = wb["资产盘点"]
    counts = Counter()
    examples = []
    for row in ws.iter_rows(min_row=2, max_row=ws.max_row):
        status = str(row[15].value or "")
        if status in {"不适用", "内部补丁"}:
            counts["非依赖采集-跳过"] += 1
            continue
        packages = [p.strip() for p in str(row[11].value or "").split(";") if p.strip()]
        if not packages:
            counts["包名待确认-跳过"] += 1
            continue
        target = str(row[4].value or "")
        found, modes, coords = [], [], []
        for pkg in packages:
            versions, m, c = match_package(pkg, by_key, by_bare, maven_family)
            if versions:
                found += versions
                modes.append(m)
                coords += c
        priority = {"精确匹配": 0, "按名称匹配": 1, "家族匹配": 2}
        mode = min(modes, key=lambda m: priority.get(m, 9)) if modes else "未匹配"
        found = list(dict.fromkeys(found))
        coords = list(dict.fromkeys(coords))
        if not found:
            counts["未匹配"] += 1
            continue

        current = "; ".join(found)
        row[5].value = current
        row[15].value = "已采集"
        row[18].value = date.today().isoformat()
        src_note = f"{source.name}：{mode}" + (f"（{', '.join(coords[:4])}）" if coords else "")
        row[16].value = src_note

        targets = target_versions(target)
        if "修复提交" in target:
            row[17].value = "目标为修复提交（无发布版本），需内部补丁/代码修复后复核"
            counts["修复提交目标"] += 1
        elif not targets:
            row[17].value = "目标版本无法解析，待确认"
            counts["待确认"] += 1
        else:
            current_v = version_key(found[0])
            if not current_v:
                row[17].value = "当前版本无法解析，待确认"
                counts["待确认"] += 1
            elif current_v >= target_for_version(current_v, targets):
                row[17].value = "当前版本已达到目标分支之一，按部署分支复核（可能已修复）"
                counts["达到目标"] += 1
            else:
                row[17].value = "当前版本低于所有目标修复版本，受影响"
                counts["受影响"] += 1
        if len(examples) < 8:
            examples.append((row[1].value, current, row[17].value))

    # run summary sheet
    if "采集结果" in wb.sheetnames:
        del wb["采集结果"]
    summary = wb.create_sheet("采集结果")
    header_fill = PatternFill("solid", fgColor="1F3864")
    header_font = Font(color="FFFFFF", bold=True)
    summary.append(["项目", "值"])
    for cell in summary[1]:
        cell.fill = header_fill
        cell.font = header_font
    summary.append(["输入文件", str(source)])
    summary.append(["SBOM/包清单组件数", len(comps)])
    summary.append(["采集时间", date.today().isoformat()])
    for k, v in counts.most_common():
        summary.append([k, v])
    summary.column_dimensions["A"].width = 28
    summary.column_dimensions["B"].width = 60
    for row in summary.iter_rows(min_row=2):
        row[0].alignment = Alignment(vertical="center")
        row[1].alignment = Alignment(vertical="center", wrap_text=True)
    wb.save(args.output)

    print("saved", args.output)
    print("components", len(comps), dict(counts))
    for name, current, impact in examples:
        print(f"  {name} -> {current} | {impact}")


if __name__ == "__main__":
    main()
