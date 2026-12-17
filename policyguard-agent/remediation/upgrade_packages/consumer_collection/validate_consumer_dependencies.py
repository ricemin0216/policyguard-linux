"""Validate a filled consumer dependency workbook against the 132 upgrade packages.

Usage:
  python validate_consumer_dependencies.py `
    --input 消费方依赖清单模板_132.xlsx `
    --output consumer_dependency_filled.xlsx `
    --report consumer_dependency_report.csv
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
from pathlib import Path

from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill

BASE = Path(__file__).resolve().parent
SBOM_DIR = BASE.parent.parent / "asset_inventory" / "sbom_collection"
TEMPLATE = BASE / "消费方依赖清单模板_132.xlsx"

spec = importlib.util.spec_from_file_location("pg_sbom_validator", SBOM_DIR / "validate_sbom_submissions.py")
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)


def norm_eco(value: str) -> str:
    v = str(value or "").strip().lower()
    return {"pip": "pypi", "pypi": "pypi", "maven": "maven", "maven/gradle": "maven",
            "npm": "npm", "composer": "packagist", "packagist": "packagist"}.get(v, v)


def load_index(ws):
    out = []
    for row in ws.iter_rows(min_row=2, values_only=True):
        if not row[0]:
            continue
        out.append({
            "seq": row[0], "priority": row[1], "repo": row[2], "cwe": row[3],
            "target": row[4], "language": row[5], "ecosystem": norm_eco(row[6] or row[9]),
            "owner": row[7], "package": str(row[8] or ""), "source": row[10], "note": row[11],
        })
    return out


def _entry_packages(row):
    """Yield (key, bare) for each package entry in an index row (';' separated)."""
    raw = str(row.get("package") or "").replace("；", ";")
    for part in raw.split(";"):
        part = part.strip().lower()
        if not part:
            continue
        key, bare = part, part.split(":")[-1]
        if part.startswith("pkg:"):
            pkey, pbare, _ = validator.purl_key(part)
            if pkey:
                key, bare = pkey, pbare or pkey.split(":")[-1]
        yield key, bare


def match_package(dep_pkg: str, dep_eco: str, index):
    key = dep_pkg.strip().lower()
    if key.startswith("pkg:"):
        pkey, _, p_eco = validator.purl_key(key)
        if pkey:
            key = pkey
            dep_eco = norm_eco(p_eco) or dep_eco
    bare = key.split(":")[-1]
    # exact coordinate/name first
    for row in index:
        if norm_eco(row["ecosystem"]) != dep_eco:
            continue
        for pkg_key, pkg_bare in _entry_packages(row):
            if pkg_key == key or pkg_bare == bare:
                return row
    # Maven family: same group, artifact prefix
    if ":" in key:
        group, artifact = key.split(":", 1)
        for row in index:
            if norm_eco(row["ecosystem"]) != "maven":
                continue
            for pkg_key, _ in _entry_packages(row):
                if ":" not in pkg_key:
                    continue
                g, a = pkg_key.split(":", 1)
                if g == group and (a.startswith(artifact + "-") or artifact.startswith(a + "-")):
                    return row
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=str(TEMPLATE))
    parser.add_argument("--output", default=str(BASE / "consumer_dependency_filled.xlsx"))
    parser.add_argument("--report", default=str(BASE / "consumer_dependency_report.csv"))
    args = parser.parse_args()

    wb = load_workbook(args.input)
    assets_ws = wb["消费方资产"]
    deps_ws = wb["依赖包明细"]
    index = load_index(wb["132升级包索引"])

    assets = {}
    errors = []
    for row in assets_ws.iter_rows(min_row=2, max_row=assets_ws.max_row):
        asset_id = str(row[0].value or "").strip()
        if not asset_id:
            continue
        data = {
            "name": str(row[1].value or "").strip(),
            "owner": str(row[2].value or "").strip(),
            "environment": str(row[5].value or "").strip(),
            "manifest": str(row[9].value or "").strip(),
        }
        assets[asset_id] = data
        for field in ("name", "owner", "environment", "manifest"):
            if not data[field]:
                errors.append(f"{asset_id}: missing {field}")
    if not assets:
        errors.append("no assets in 消费方资产")

    report = []
    matched = affected = fixed = unmatched = 0
    for row in deps_ws.iter_rows(min_row=2, max_row=deps_ws.max_row):
        asset_id = str(row[0].value or "").strip()
        pkg = str(row[1].value or "").strip()
        if not asset_id and not pkg:
            continue
        version = str(row[2].value or "").strip()
        eco = norm_eco(row[3].value)
        source = str(row[4].value or "").strip()
        locked = str(row[7].value or "").strip()
        if asset_id not in assets:
            errors.append(f"dependency row references unknown asset: {asset_id}")
        if not pkg or not version or not eco:
            errors.append(f"dependency row incomplete: asset={asset_id} pkg={pkg}")
            continue
        hit = match_package(pkg, eco, index)
        if not hit:
            row[10].value = ""
            row[11].value = ""
            row[12].value = "未匹配"
            row[13].value = "未匹配"
            unmatched += 1
            report.append([asset_id, pkg, version, eco, "", "", "未匹配", "未匹配", ""])
            continue

        matched += 1
        targets = validator.target_versions(hit["target"])
        current = validator.version_key(version)
        if locked == "否" or not current or not targets:
            conclusion = "待确认"
            status = "需补充"
        elif current >= validator.target_for_version(current, targets):
            conclusion = "可能已修复"
            status = "已匹配"
            fixed += 1
        else:
            conclusion = "受影响"
            status = "已匹配"
            affected += 1
        row[10].value = hit["seq"]
        row[11].value = hit["target"]
        row[12].value = conclusion
        row[13].value = status
        report.append([asset_id, pkg, version, eco, hit["seq"], hit["target"], conclusion, status, source])

    if errors:
        problem = wb.create_sheet("问题")
        problem.append(["问题"])
        for cell in problem[1]:
            cell.fill = PatternFill("solid", fgColor="C00000")
            cell.font = Font(color="FFFFFF", bold=True)
        for error in errors:
            problem.append([error])
        problem.column_dimensions["A"].width = 100

    wb.save(args.output)
    with Path(args.report).open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["资产编号", "包名", "当前版本", "生态", "匹配工单", "目标版本", "影响结论", "校验状态", "来源"])
        w.writerows(report)

    print(f"assets={len(assets)} matched={matched} affected={affected} fixed={fixed} unmatched={unmatched} errors={len(errors)}")
    if errors:
        for error in errors[:20]:
            print("ERROR:", error)
        raise SystemExit(1)
    print("consumer dependency validation passed")


if __name__ == "__main__":
    main()
