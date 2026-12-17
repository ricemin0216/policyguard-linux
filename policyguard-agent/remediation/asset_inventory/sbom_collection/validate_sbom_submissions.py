"""Validate SBOM submissions against the 90-group collection template.

Each submission is a CycloneDX JSON file named with the group ID, e.g.
PG-001_apache__tika.cdx.json. The script finds the vulnerable package in the
SBOM, fills the current version, compares it with the target release, and marks
the group 已校验 or 需补充. It never invents a version when no match is found.

Usage:
  python validate_sbom_submissions.py
  python validate_sbom_submissions.py --submissions submissions --output filled.xlsx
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

BASE = Path(__file__).resolve().parent
VER = re.compile(r"(\d+(?:\.\d+)+)")


def version_key(text: str):
    m = VER.search(str(text or ""))
    if not m:
        return None
    parts = [int(x) for x in m.group(1).split(".")]
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts)


def target_versions(text: str):
    out = []
    for part in str(text or "").replace("；", ";").split(";"):
        if "修复提交" in part:
            continue
        key = version_key(part)
        if key:
            out.append(key)
    return out


def target_for_version(current, targets):
    """Choose the target branch that matches the current major/minor line."""
    if not current or not targets:
        return None
    same_minor = [t for t in targets if t[:2] == current[:2]]
    if same_minor:
        return max(same_minor)
    same_major = [t for t in targets if t[0] == current[0]]
    if same_major:
        return max(same_major)
    return max(targets)


def purl_key(purl: str):
    body = purl.split("pkg:", 1)[-1].split("@", 1)[0].split("?", 1)[0]
    parts = [unquote(p) for p in body.split("/") if p]
    kind = parts[0].lower() if parts else ""
    if kind == "maven" and len(parts) >= 3:
        return f"{parts[1]}:{parts[2]}".lower(), parts[2].lower(), "Maven"
    if kind == "composer" and len(parts) >= 3:
        return f"{parts[1]}/{parts[2]}".lower(), parts[2].lower(), "Packagist"
    if len(parts) >= 2:
        return parts[-1].lower(), parts[-1].lower(), kind
    return "", "", kind


def flatten_components(doc):
    out = []

    def walk(items):
        for item in items or []:
            if not isinstance(item, dict):
                continue
            yield item
            yield from walk(item.get("components"))

    root = (doc.get("metadata") or {}).get("component")
    if isinstance(root, dict):
        yield root
    yield from walk(doc.get("components"))


def build_index(doc):
    by_key: dict[str, list[str]] = {}
    by_bare: dict[str, list[str]] = {}
    family: dict[str, list[tuple[str, str]]] = {}
    for comp in flatten_components(doc):
        name = str(comp.get("name") or "")
        version = str(comp.get("version") or "")
        group = str(comp.get("group") or "")
        purl = str(comp.get("purl") or "")
        key, bare, eco = purl_key(purl) if purl else ("", "", "")
        if not key:
            key = f"{group}:{name}".lower() if group else name.lower()
            bare = name.lower()
            eco = "Maven" if group else eco
        if not key:
            continue
        if version:
            by_key.setdefault(key, []).append(version)
            by_bare.setdefault(bare, []).append(version)
            if ":" in key and (eco.lower() == "maven" or not eco):
                g, artifact = key.split(":", 1)
                family.setdefault(artifact, []).append((g, version))
    return by_key, by_bare, family


def match_package(pkg: str, by_key, by_bare, family):
    key = pkg.lower()
    bare = key.split(":")[-1]
    if key in by_key:
        return by_key[key], "精确匹配", key
    if bare in by_bare:
        return by_bare[bare], "按名称匹配", bare
    versions = []
    coords = []
    if ":" in key:
        group, artifact = key.split(":", 1)
        for cand, items in family.items():
            if cand.startswith(artifact + "-") or artifact.startswith(cand + "-"):
                for g, version in items:
                    if g == group:
                        versions.append(version)
                        coords.append(f"{g}:{cand}")
    if versions:
        return versions, "家族匹配", ", ".join(sorted(set(coords)))
    return [], "", ""


def tool_info(doc):
    tools = (doc.get("metadata") or {}).get("tools")
    names = []
    if isinstance(tools, dict):
        for item in tools.get("components") or []:
            if isinstance(item, dict):
                names.append(" ".join(x for x in [item.get("name"), item.get("version")] if x))
    elif isinstance(tools, list):
        for item in tools:
            if isinstance(item, dict):
                names.append(" ".join(x for x in [item.get("name"), item.get("version")] if x))
    return "; ".join(dict.fromkeys(n for n in names if n))


def merge_note(row, note: str):
    existing = str(row[20].value or "").strip()
    merged = f"{existing}；{note}" if existing else note
    row[20].value = merged[:500]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--submissions", default=str(BASE / "submissions"))
    parser.add_argument("--template", default=str(BASE / "sbom_collection_90.xlsx"))
    parser.add_argument("--output", default=str(BASE / "sbom_collection_90_filled.xlsx"))
    parser.add_argument("--report", default=str(BASE / "validation_report.csv"))
    args = parser.parse_args()

    submissions = Path(args.submissions)
    if not submissions.is_dir():
        raise SystemExit(f"submissions directory not found: {submissions}")

    wb = load_workbook(args.template)
    ws = wb["采集清单"]
    counts = Counter()
    report = []

    for row in ws.iter_rows(min_row=2, max_row=ws.max_row):
        group = str(row[0].value or "")
        if not group.startswith("PG-"):
            continue
        repo = str(row[2].value or "")
        package_text = str(row[6].value or "")
        target_text = str(row[5].value or "")
        files = sorted(p for p in submissions.glob(f"{group}_*.cdx.json") if p.is_file())
        if not files:
            counts["未提交"] += 1
            report.append([group, repo, "", "", "", "未提交", "无 SBOM 文件"])
            continue

        versions: list[str] = []
        tools, timestamps, errors, matches = [], [], [], []
        for path in files:
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
                if str(doc.get("bomFormat") or "").lower() != "cyclonedx":
                    raise ValueError("not CycloneDX")
                by_key, by_bare, family = build_index(doc)
                tool = tool_info(doc)
                if tool:
                    tools.append(tool)
                ts = str((doc.get("metadata") or {}).get("timestamp") or "")
                if ts:
                    timestamps.append(ts)
                for pkg in [p.strip() for p in package_text.split(";") if p.strip()]:
                    found, mode, coord = match_package(pkg, by_key, by_bare, family)
                    if found:
                        versions.extend(found)
                        matches.append(f"{coord}({mode})")
            except Exception as exc:
                errors.append(f"{path.name}: {type(exc).__name__} {exc}")

        versions = list(dict.fromkeys(versions))
        if errors:
            merge_note(row, "; ".join(errors))
            row[23].value = "需补充"
            counts["需补充"] += 1
            report.append([group, repo, ", ".join(p.name for p in files), "", "未判定", "需补充", "; ".join(errors)])
            continue
        if not versions:
            row[18].value = ""
            row[19].value = "未匹配"
            merge_note(row, f"已提交 {len(files)} 个 SBOM，但未找到 {package_text}")
            row[23].value = "需补充"
            counts["未匹配"] += 1
            report.append([group, repo, ", ".join(p.name for p in files), "", "未匹配", "需补充", "组件未找到"])
            continue

        current = "; ".join(versions)
        row[15].value = "; ".join(dict.fromkeys(tools))
        row[16].value = "; ".join(dict.fromkeys(timestamps))
        row[17].value = current
        row[18].value = "多个版本" if len(versions) > 1 else "已匹配"
        targets = target_versions(target_text)
        states = []
        for version in versions:
            current_v = version_key(version)
            if not targets or not current_v:
                states.append("待确认")
            elif current_v >= target_for_version(current_v, targets):
                states.append("可能已修复")
            else:
                states.append("受影响")
        if "受影响" in states:
            conclusion = "受影响"
        elif states and all(s == "可能已修复" for s in states):
            conclusion = "可能已修复"
        else:
            conclusion = "待确认"
        row[19].value = conclusion
        merge_note(row, f"自动校验 {date.today().isoformat()}；{'/'.join(p.name for p in files)}；{', '.join(matches)}")
        row[23].value = "已校验"
        counts["已校验"] += 1
        report.append([group, repo, ", ".join(p.name for p in files), current, conclusion, "已校验", "; ".join(matches)])

    wb.save(args.output)
    with Path(args.report).open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["组 ID", "仓库", "文件", "SBOM 当前版本", "影响结论", "状态", "匹配/错误"])
        writer.writerows(report)

    print("saved", args.output)
    print("counts", dict(counts), "total", sum(counts.values()))


if __name__ == "__main__":
    main()
