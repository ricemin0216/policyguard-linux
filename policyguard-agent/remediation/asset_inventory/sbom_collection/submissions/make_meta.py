"""Generate a production SBOM sidecar (.meta.json) with a matching SHA256.

Example:
  python make_meta.py --sbom PG-001_apache__tika.cdx.json \
    --asset-unit cms-api --deployment container \
    --submitter "Zhang San" --tool "syft 1.57.2" \
    --evidence "image sha256:..."
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
TEMPLATE = BASE.parent / "sbom_collection_90.csv"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--asset-unit", required=True)
    parser.add_argument("--deployment", required=True)
    parser.add_argument("--submitter", required=True)
    parser.add_argument("--tool", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--environment", default="production")
    parser.add_argument("--collected-at", default="")
    parser.add_argument("--output", default="")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    sbom = Path(args.sbom)
    if not sbom.exists():
        raise SystemExit(f"SBOM not found: {sbom}")
    if not sbom.name.endswith(".cdx.json"):
        raise SystemExit("SBOM filename must end with .cdx.json")
    group = sbom.name.split("_", 1)[0]

    with TEMPLATE.open(encoding="utf-8-sig", newline="") as f:
        groups = {r["组 ID"] for r in csv.DictReader(f)}
    if group not in groups:
        raise SystemExit(f"unknown group id: {group}")

    try:
        doc = json.loads(sbom.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SystemExit(f"SBOM JSON invalid: {exc}")
    if str(doc.get("bomFormat", "")).lower() != "cyclonedx":
        raise SystemExit("not a CycloneDX SBOM")
    if has_reference_marker(doc):
        raise SystemExit("refusing reference/dry-run SBOM")

    collected = args.collected_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    meta = {
        "group_id": group,
        "asset_unit": args.asset_unit,
        "environment": args.environment,
        "deployment": args.deployment,
        "collected_at": collected,
        "submitter": args.submitter,
        "tool": args.tool,
        "evidence": args.evidence,
        "sbom_sha256": sha256(sbom),
    }
    output = Path(args.output) if args.output else sbom.with_name(sbom.name[: -len(".cdx.json")] + ".meta.json")
    if output.exists() and not args.force:
        raise SystemExit(f"meta exists, use --force: {output}")
    output.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {output}")
    print(f"group={group} sbom_sha256={meta['sbom_sha256']}")


if __name__ == "__main__":
    main()
