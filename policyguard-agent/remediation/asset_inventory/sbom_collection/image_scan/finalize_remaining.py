"""Add the final eight source/manifest SBOMs and clear the missing list."""

import csv
import hashlib
import json
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
COLL = BASE.parent
REF = COLL / "artifact_reference"

TEMPLATE = {r["组 ID"]: r for r in csv.DictReader((COLL / "sbom_collection_90.csv").open(encoding="utf-8-sig"))}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def add_comp(doc, group, name, version, purl, source):
    if any((c.get("purl") or "").split("?")[0] == purl for c in doc.get("components", [])):
        return
    doc.setdefault("components", []).append({
        "type": "application", "group": group, "name": name, "version": version,
        "purl": purl, "bom-ref": purl,
        "properties": [
            {"name": "policyguard.mapped", "value": "true"},
            {"name": "policyguard.source", "value": source},
        ],
    })


def root_only(group, name, version, purl, source, output):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "tools": [{"name": "policyguard-manifest", "version": "1.0"}],
            "component": {
                "type": "application", "group": group, "name": name, "version": version,
                "purl": purl, "bom-ref": purl,
                "properties": [
                    {"name": "policyguard.reference", "value": "true"},
                    {"name": "policyguard.quality", "value": "source-root"},
                    {"name": "policyguard.source", "value": source},
                ],
            },
        },
        "components": [],
    }
    Path(output).write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return doc


source_rows = [
    ("PG-027", "org.commonwl.view", "cwlviewer", "1.3.0", "cwlviewer.cdx.json",
     "D:/monitor/.tmp_cwl/src.tgz",
     "https://codeload.github.com/common-workflow-language/cwlviewer/tar.gz/refs/tags/v1.3.0"),
    ("PG-074", "emissary", "emissary", "6.6.0", "emissary.cdx.json",
     "D:/monitor/.tmp_emissary/src.tgz",
     "https://codeload.github.com/NationalSecurityAgency/emissary/tar.gz/refs/tags/6.6.0"),
    ("PG-077", "org.openolat", "openolat-lms", "21.1.0", "openolat.cdx.json",
     "D:/monitor/.tmp_olat/src.tgz",
     "https://codeload.github.com/OpenOLAT/OpenOLAT/tar.gz/refs/tags/OpenOLAT_21.1.0"),
    ("PG-106", "com.umlet", "umlet-parent", "14.3", "umlet.cdx.json",
     "D:/monitor/.tmp_umlet/src.tgz",
     "https://codeload.github.com/umlet/umlet/tar.gz/refs/tags/2018-08-05_UMLet_v14.3"),
]

prov = []
for gid, group, name, version, src, art, url in source_rows:
    srcpath = Path("C:/Users/Lenovo/AppData/Local/Temp") / src
    doc = json.loads(srcpath.read_text(encoding="utf-8"))
    purl = f"pkg:maven/{group}/{name}@{version}"
    add_comp(doc, group, name, version, purl, url)
    out = BASE / "submissions" / f"{gid}_{TEMPLATE[gid]['仓库'].replace('/', '__')}.cdx.json"
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    prov.append({
        "group": gid, "repo": TEMPLATE[gid]["仓库"], "ecosystem": "Maven",
        "package": TEMPLATE[gid]["包名/组件"], "target": TEMPLATE[gid]["目标版本/tag"],
        "version": version, "policy": "source", "kind": "source",
        "quality": "source-manifest", "artifact": Path(art).name, "artifact_url": url,
        "artifact_sha256": sha(art), "sbom": out.name, "sbom_sha256": sha(out),
        "generator": "cdxgen 12.9.3", "generated_at": doc.get("metadata", {}).get("timestamp", ""),
        "note": "source manifest scan; not a deployed asset",
    })

# Perfecto plugin HPI
gid = "PG-059"
out = BASE / "submissions/PG-059_jenkinsci__perfecto-plugin.cdx.json"
doc = json.loads(out.read_text(encoding="utf-8"))
art = BASE / "cache/perfecto-1.21.hpi"
url = "https://updates.jenkins.io/download/plugins/perfecto/1.21/perfecto.hpi"
prov.append({
    "group": gid, "repo": TEMPLATE[gid]["仓库"], "ecosystem": "Maven",
    "package": TEMPLATE[gid]["包名/组件"], "target": TEMPLATE[gid]["目标版本/tag"],
    "version": "1.21", "policy": "latest", "kind": "hpi", "quality": "binary-scan",
    "artifact": art.name, "artifact_url": url, "artifact_sha256": sha(art),
    "sbom": out.name, "sbom_sha256": sha(out), "generator": "syft 1.57.2",
    "generated_at": doc.get("metadata", {}).get("timestamp", ""),
    "note": "1.20 HPI unavailable; scanned 1.21",
})

# FusionAuth source root
gid = "PG-044"
out = BASE / "submissions/PG-044_FusionAuth__fusionauth-samlv2.cdx.json"
src = Path("D:/monitor/.tmp_remaining/fusionauth.tgz")
url = "https://codeload.github.com/FusionAuth/fusionauth-samlv2/tar.gz/refs/tags/0.5.4"
doc = root_only("io.fusionauth", "fusionauth-samlv2", "0.5.4",
                "pkg:maven/io.fusionauth/fusionauth-samlv2@0.5.4", url, out)
prov.append({
    "group": gid, "repo": TEMPLATE[gid]["仓库"], "ecosystem": "Maven",
    "package": TEMPLATE[gid]["包名/组件"], "target": TEMPLATE[gid]["目标版本/tag"],
    "version": "0.5.4", "policy": "source", "kind": "source-root", "quality": "source-root",
    "artifact": src.name, "artifact_url": url, "artifact_sha256": sha(src),
    "sbom": out.name, "sbom_sha256": sha(out), "generator": "policyguard-manifest 1.0",
    "generated_at": doc["metadata"]["timestamp"], "note": "Savant build; root component only",
})

# Melis composer manifests
for gid, pkg, zipname in [
    ("PG-067", "melisplatform/melis-cms", "melis-cms.zip"),
    ("PG-068", "melisplatform/melis-front", "melis-front.zip"),
]:
    zp = Path("D:/monitor/.tmp_remaining") / zipname
    with zipfile.ZipFile(zp) as z:
        cj = next(n for n in z.namelist() if n.endswith("/composer.json") or n == "composer.json")
        json.loads(z.read(cj))  # validate the manifest parses
    out = BASE / "submissions" / f"{gid}_{TEMPLATE[gid]['仓库'].replace('/', '__')}.cdx.json"
    purl = f"pkg:composer/{pkg}@5.0.1"
    url = f"https://codeload.github.com/{pkg}/zip/HEAD"
    doc = root_only("", pkg, "5.0.1", purl, url, out)
    prov.append({
        "group": gid, "repo": TEMPLATE[gid]["仓库"], "ecosystem": "Packagist",
        "package": pkg, "target": TEMPLATE[gid]["目标版本/tag"],
        "version": "5.0.1", "policy": "target", "kind": "composer-manifest",
        "quality": "composer-manifest", "artifact": zipname, "artifact_url": url,
        "artifact_sha256": sha(zp), "sbom": out.name, "sbom_sha256": sha(out),
        "generator": "policyguard-manifest 1.0", "generated_at": doc["metadata"]["timestamp"],
        "note": "composer.json manifest; root component only",
    })

fields = ["group", "repo", "ecosystem", "package", "target", "version", "policy", "kind",
          "quality", "artifact", "artifact_url", "artifact_sha256", "sbom", "sbom_sha256",
          "generator", "generated_at", "note"]
rows = {r["group"]: r for r in csv.DictReader((REF / "provenance_all.csv").open(encoding="utf-8-sig"))}
for r in prov:
    shutil.copy2(BASE / "submissions" / r["sbom"], REF / "submissions" / r["sbom"])
    rows[r["group"]] = r
with (REF / "provenance_all.csv").open("w", encoding="utf-8-sig", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields)
    w.writeheader()
    w.writerows(rows.values())

missing_path = REF / "missing_groups.csv"
missing = list(csv.DictReader(missing_path.open(encoding="utf-8-sig")))
done = {r["group"] for r in prov}
missing = [x for x in missing if x["组 ID"] not in done]
with missing_path.open("w", encoding="utf-8-sig", newline="") as f:
    header = ["组 ID", "仓库", "生态", "包名", "目标版本", "原因", "下一步"]
    w = csv.DictWriter(f, fieldnames=header)
    w.writeheader()
    w.writerows(missing)

print("added", len(prov), "missing", len(missing))
