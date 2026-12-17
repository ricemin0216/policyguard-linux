"""Verify a consumer upgrade using before/after CycloneDX SBOMs.

Example:
  python verify_upgrade.py --group PG-001 --before before.cdx.json --after after.cdx.json
  python verify_upgrade.py --group PG-001 --after after.cdx.json --allow-no-before

Pass means every component version found in the "after" SBOM is at or above one
of the target fix branches from the 90-group template. This is a version check,
not a substitute for business regression testing.
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
SBOM_DIR = BASE.parent / "asset_inventory" / "sbom_collection"
TEMPLATE = SBOM_DIR / "sbom_collection_90.csv"

spec = importlib.util.spec_from_file_location("pg_sbom_validator", SBOM_DIR / "validate_sbom_submissions.py")
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)


def load_group(group: str):
    with TEMPLATE.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            if row["组 ID"] == group:
                return row
    raise SystemExit(f"unknown group: {group}")


def extract(path: Path, package_text: str):
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SystemExit(f"invalid SBOM {path}: {exc}")
    if str(doc.get("bomFormat", "")).lower() != "cyclonedx":
        raise SystemExit(f"not CycloneDX: {path}")
    by_key, by_bare, family = validator.build_index(doc)
    versions = []
    modes = []
    for pkg in [p.strip() for p in package_text.split(";") if p.strip()]:
        found, mode, coord = validator.match_package(pkg, by_key, by_bare, family)
        if found:
            versions.extend(found)
            modes.append(f"{coord}({mode})")
    return list(dict.fromkeys(versions)), modes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--group", required=True)
    parser.add_argument("--before")
    parser.add_argument("--after", required=True)
    parser.add_argument("--allow-no-before", action="store_true")
    parser.add_argument("--json", default="")
    args = parser.parse_args()

    row = load_group(args.group)
    package_text = row["包名/组件"]
    targets = validator.target_versions(row["目标版本/tag"])
    errors = []

    before_versions = []
    if args.before:
        before_versions, _ = extract(Path(args.before), package_text)
    elif not args.allow_no_before:
        errors.append("before SBOM is required (or pass --allow-no-before)")

    after_versions, modes = extract(Path(args.after), package_text)
    if not after_versions:
        errors.append("component not found in after SBOM")
    if not targets:
        errors.append("target version cannot be parsed")
    for version in after_versions:
        current = validator.version_key(version)
        if not current:
            errors.append(f"after version cannot be parsed: {version}")
        elif targets and current < validator.target_for_version(current, targets):
            errors.append(f"after version {version} is below all target branches")

    result = {
        "group": args.group,
        "repo": row["仓库"],
        "package": package_text,
        "target": row["目标版本/tag"],
        "before_versions": before_versions,
        "after_versions": after_versions,
        "matched_by": modes,
        "status": "failed" if errors else "passed",
        "errors": errors,
    }
    if args.json:
        Path(args.json).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"{args.group} {row['仓库']}")
    print(f"target : {row['目标版本/tag']}")
    print(f"before : {'; '.join(before_versions) or '-'}")
    print(f"after  : {'; '.join(after_versions) or '-'}")
    print(f"status : {result['status']}")
    for error in errors:
        print("FAIL:", error)
    if errors:
        raise SystemExit(1)
    print("upgrade verification passed")


if __name__ == "__main__":
    main()
