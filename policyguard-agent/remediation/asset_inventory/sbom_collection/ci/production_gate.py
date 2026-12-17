"""Production asset SBOM submission gate.

Required per submission:
  PG-xxx_<repo>.cdx.json
  PG-xxx_<repo>.meta.json

The sidecar must contain group_id, asset_unit, environment, deployment,
collected_at, submitter, tool, evidence, and the SBOM sha256. Reference/dry-run
SBOMs are rejected. The gate validates every submitted group, writes a filled
workbook/report, and fails on any invalid or unmatched production submission.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
TEMPLATE = BASE / "sbom_collection_90.csv"
VALIDATOR = BASE / "validate_sbom_submissions.py"
DEFAULT_SUBS = BASE / "submissions"
DEFAULT_OUT = BASE / "ci" / "production"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def load_groups():
    with TEMPLATE.open(encoding="utf-8-sig", newline="") as f:
        return {r["组 ID"]: r for r in csv.DictReader(f)}


def walk(obj):
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from walk(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk(item)


def has_reference_marker(doc) -> bool:
    for item in walk(doc):
        if item.get("name") in {"policyguard.reference", "policyguard.dry_run"}:
            if str(item.get("value", "")).lower() == "true":
                return True
        if item.get("policyguard.reference") is True or item.get("policyguard.dry_run") is True:
            return True
    return False


def validate_one(path: Path, groups, allowed_env):
    gid = path.name.split("_", 1)[0]
    errors = []
    if gid not in groups:
        return gid, ["unknown group id"], None, None
    meta_path = path.with_name(path.name[: -len(".cdx.json")] + ".meta.json")
    if not meta_path.exists():
        return gid, ["missing sidecar .meta.json"], None, None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return gid, [f"meta JSON invalid: {exc}"], None, None

    for key in ("group_id", "asset_unit", "environment", "deployment", "collected_at", "submitter", "tool", "evidence", "sbom_sha256"):
        if not str(meta.get(key, "")).strip():
            errors.append(f"meta missing {key}")
    if str(meta.get("group_id", "")) != gid:
        errors.append("meta group_id mismatch")
    env = str(meta.get("environment", "")).strip().lower()
    if env not in allowed_env:
        errors.append(f"environment '{env}' not allowed (need production)")
    try:
        datetime.fromisoformat(str(meta.get("collected_at", "")).replace("Z", "+00:00"))
    except Exception:
        errors.append("collected_at is not ISO 8601")
    declared = str(meta.get("sbom_sha256", "")).lower()
    actual = sha256(path)
    if declared != actual:
        errors.append("sbom_sha256 mismatch")

    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"SBOM JSON invalid: {exc}")
        return gid, errors, meta, None
    if str(doc.get("bomFormat", "")).lower() != "cyclonedx":
        errors.append("not CycloneDX")
    if has_reference_marker(doc):
        errors.append("reference/dry-run SBOM is not a production asset")
    meta["_sbom"] = path.name
    return gid, errors, meta, doc


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--submissions", default=str(DEFAULT_SUBS))
    parser.add_argument("--output-dir", default=str(DEFAULT_OUT))
    parser.add_argument("--min-coverage", type=int, default=0)
    parser.add_argument("--require-submissions", action="store_true")
    parser.add_argument("--allow-env", default="production,prod,生产")
    args = parser.parse_args()

    subs = Path(args.submissions)
    outdir = Path(args.output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    groups = load_groups()
    allowed_env = {x.strip().lower() for x in args.allow_env.split(",") if x.strip()}
    files = sorted(p for p in subs.glob("*.cdx.json") if p.is_file())

    results = []
    errors = []
    seen = set()
    for path in files:
        gid, file_errors, meta, _ = validate_one(path, groups, allowed_env)
        seen.add(gid)
        status = "passed" if not file_errors else "failed"
        if file_errors:
            errors += [f"{path.name}: {e}" for e in file_errors]
        results.append({
            "file": path.name, "group": gid,
            "repo": groups.get(gid, {}).get("仓库", ""),
            "asset_unit": (meta or {}).get("asset_unit", ""),
            "environment": (meta or {}).get("environment", ""),
            "status": status, "errors": file_errors,
        })

    report = None
    if files:
        filled = outdir / "production_filled.xlsx"
        report_path = outdir / "production_report.csv"
        proc = subprocess.run(
            [sys.executable, str(VALIDATOR), "--submissions", str(subs),
             "--output", str(filled), "--report", str(report_path)],
            capture_output=True, text=True,
        )
        if proc.returncode != 0:
            errors.append(f"validator failed: {proc.stderr[-400:]}")
        else:
            with report_path.open(encoding="utf-8-sig", newline="") as f:
                report = list(csv.DictReader(f))
            bad = [r for r in report if r.get("文件") and r["状态"] != "已校验"]
            errors += [f"{r['组 ID']}: {r['状态']} {r['匹配/错误']}" for r in bad]

    coverage = len(seen & set(groups))
    if coverage < args.min_coverage:
        errors.append(f"coverage {coverage}/90 below minimum {args.min_coverage}")
    if args.require_submissions and not files:
        errors.append("no production SBOM submissions found")

    summary = {
        "status": "failed" if errors else ("empty" if not files else "passed"),
        "checked_files": len(files),
        "coverage": f"{coverage}/90",
        "errors": errors,
        "submissions": results,
        "report": report,
    }
    (outdir / "production_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Production SBOM gate",
        "",
        f"- status: **{summary['status']}**",
        f"- files checked: {len(files)}",
        f"- group coverage: {coverage}/90",
        f"- errors: {len(errors)}",
        "",
        "| file | group | asset_unit | env | status |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in results:
        lines.append(f"| {r['file']} | {r['group']} | {r['asset_unit']} | {r['environment']} | {r['status']} |")
    if errors:
        lines += ["", "## Errors", ""] + [f"- {e}" for e in errors]
    (outdir / "production_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"production files={len(files)} coverage={coverage}/90 errors={len(errors)}")
    if errors:
        for error in errors[:20]:
            print("FAIL:", error)
        raise SystemExit(1)
    print("production gate passed")


if __name__ == "__main__":
    main()
