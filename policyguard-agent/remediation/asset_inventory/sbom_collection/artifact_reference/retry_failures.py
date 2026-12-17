"""Retry failed artifact rows, including Maven parent POMs and GitHub zipball URLs."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import generate_sboms as g

BASE = Path(__file__).resolve().parent
SUB = BASE / "submissions"
PLAN = BASE / "artifact_plan.csv"


def main():
    with PLAN.open(encoding="utf-8-sig", newline="") as f:
        plan = {r["group"]: r for r in csv.DictReader(f)}
    with (BASE / "failures.csv").open(encoding="utf-8-sig", newline="") as f:
        failed = [r["group"] for r in csv.DictReader(f)]
    prov = []
    for gid in failed:
        r = plan[gid]
        if gid in {"PG-067", "PG-068"}:
            # GitHub API zipball can be blocked; codeload serves the same tree.
            r["url"] = r["url"].replace("https://api.github.com/repos/", "https://codeload.github.com/").replace("/zipball/", "/zip/")
        out = SUB / f"{gid}_{r['repo'].replace('/', '__')}.cdx.json"
        art = g.CACHE / r["filename"]
        try:
            kind = r["kind"]
            if kind == "jar":
                try:
                    g.download(r["url"], art)
                except Exception:
                    art = g.CACHE / (r["filename"].rsplit(".", 1)[0] + ".pom")
                    g.download(r["fallback_url"], art)
                    kind = "pom"
                else:
                    if art.read_bytes()[:256].lstrip().startswith(b"<"):
                        art = g.CACHE / (r["filename"].rsplit(".", 1)[0] + ".pom")
                        g.download(r["fallback_url"], art)
                        kind = "pom"
            else:
                g.download(r["url"], art)
            r["kind"] = kind
            doc = g.build_sbom(r, art, out)
            prov.append({
                "group": gid, "repo": r["repo"], "ecosystem": r["ecosystem"],
                "package": r["package"], "target": r["target"], "version": r["version"],
                "policy": r["policy"], "kind": kind, "artifact": art.name,
                "artifact_url": r["url"], "artifact_sha256": g.sha256(art),
                "sbom": out.name, "sbom_sha256": g.sha256(out),
                "generator": "cdxgen 12.9.3", "generated_at": doc.get("metadata", {}).get("timestamp", ""),
                "note": "reference artifact; not a deployed asset",
            })
            print(gid, "OK", kind)
        except Exception as exc:
            print(gid, "FAIL", repr(exc)[:200])
    fields = ["group", "repo", "ecosystem", "package", "target", "version", "policy", "kind", "artifact", "artifact_url", "artifact_sha256", "sbom", "sbom_sha256", "generator", "generated_at", "note"]
    with (BASE / "provenance_retry.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(prov)
    print("retry ok", len(prov))


if __name__ == "__main__":
    main()
