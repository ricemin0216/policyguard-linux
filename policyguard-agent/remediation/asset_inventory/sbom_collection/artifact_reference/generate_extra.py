"""Generate SBOMs for the extra resolved groups (Jenkins repo, PyPI fix)."""

from __future__ import annotations

import csv
import json
import hashlib
from pathlib import Path

import generate_sboms as g

BASE = Path(__file__).resolve().parent
SUB = BASE / "submissions"
PLAN = BASE / "artifact_plan_extra.csv"


def sha(p):
    return g.sha256(p)


def main():
    with PLAN.open(encoding="utf-8-sig", newline="") as f:
        rows = [r for r in csv.DictReader(f) if r.get("status") == "ready"]
    prov = []
    for r in rows:
        out = SUB / f"{r['group']}_{r['repo'].replace('/', '__')}.cdx.json"
        try:
            art = g.CACHE / r["filename"]
            g.download(r["url"], art)
            head = art.read_bytes()[:256].lstrip()
            if head.startswith(b"<"):
                raise RuntimeError("downloaded HTML")
            doc = g.build_sbom(r, art, out)
            prov.append({
                "group": r["group"], "repo": r["repo"], "ecosystem": r["ecosystem"],
                "package": r["package"], "target": r["target"], "version": r["version"],
                "policy": r["policy"], "kind": r["kind"], "artifact": art.name,
                "artifact_url": r["url"], "artifact_sha256": sha(art),
                "sbom": out.name, "sbom_sha256": sha(out),
                "generator": "cdxgen 12.9.3", "generated_at": doc.get("metadata", {}).get("timestamp", ""),
                "note": "reference artifact; not a deployed asset",
            })
            print(r["group"], "OK")
        except Exception as exc:
            print(r["group"], "FAIL", exc)
    with (BASE / "provenance_extra.csv").open("w", encoding="utf-8-sig", newline="") as f:
        fields = ["group", "repo", "ecosystem", "package", "target", "version", "policy", "kind", "artifact", "artifact_url", "artifact_sha256", "sbom", "sbom_sha256", "generator", "generated_at", "note"]
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(prov)
    print("extra ok", len(prov))


if __name__ == "__main__":
    main()
