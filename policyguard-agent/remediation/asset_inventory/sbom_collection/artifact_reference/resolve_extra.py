"""Resolve the failed Maven/PyPI coordinates with explicit overrides."""

from __future__ import annotations

import csv
import json
import re
import urllib.request
from pathlib import Path

from packaging.version import InvalidVersion, Version

BASE = Path(__file__).resolve().parent
COLLECTION = BASE.parent
TEMPLATE = COLLECTION / "sbom_collection_90.csv"
UA = {"User-Agent": "Mozilla/5.0 PolicyGuard-SBOM"}
VER = re.compile(r"\d+(?:\.\d+)+")
OVERRIDES = {
    "PG-025": {"ecosystem": "Maven", "package": "org.codehaus.plexus:plexus-utils", "repo": "central"},
    "PG-057": {"ecosystem": "Maven", "package": "org.jenkins-ci.plugins:m2release", "repo": "jenkins"},
    "PG-058": {"ecosystem": "Maven", "package": "org.jenkins-ci.plugins:nuget", "repo": "jenkins"},
    "PG-059": {"ecosystem": "Maven", "package": "org.jenkins-ci.plugins:perfecto", "repo": "jenkins"},
    "PG-060": {"ecosystem": "Maven", "package": "org.jenkins-ci.plugins:script-security", "repo": "jenkins"},
    "PG-089": {"ecosystem": "PyPI", "package": "snowflake-connector-python", "repo": "pypi"},
}


def get(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def versions_from_targets(text):
    out = []
    for part in str(text or "").replace("；", ";").split(";"):
        m = VER.search(part)
        if m:
            out.append(m.group(0))
    return out


def choose(versions, targets):
    valid = []
    for v in versions:
        try:
            valid.append((Version(v), v))
        except InvalidVersion:
            pass
    if not valid:
        return "", ""
    for target in sorted(set(targets), key=lambda t: Version(t), reverse=True):
        exact = [v for _, v in valid if v == target]
        if exact:
            return exact[0], "target"
        near = [v for _, v in valid if v.startswith(target + ".")]
        if near:
            return sorted(near, key=Version)[-1], "target"
        below = [(pv, v) for pv, v in valid if pv < Version(target)]
        if below:
            return max(below)[1], "below"
    return max(valid)[1], "latest"


def main():
    with TEMPLATE.open(encoding="utf-8-sig", newline="") as f:
        rows = {r["组 ID"]: r for r in csv.DictReader(f)}
    out = []
    for gid, ov in OVERRIDES.items():
        r = rows[gid]
        targets = versions_from_targets(r["目标版本/tag"])
        try:
            if ov["ecosystem"] == "PyPI":
                data = json.loads(get(f"https://pypi.org/pypi/{ov['package']}/json"))
                releases = data["releases"]
                versions = [v for v, files in releases.items() if files]
                version, policy = choose(versions, targets)
                files = releases[version]
                f = next((x for x in files if x["packagetype"] == "sdist"), None) or next(x for x in files if x["packagetype"] == "bdist_wheel")
                found = {"kind": "sdist" if f["packagetype"] == "sdist" else "wheel", "url": f["url"], "fallback_url": "", "filename": f["filename"]}
            else:
                base = "https://repo.jenkins-ci.org/public/" if ov["repo"] == "jenkins" else "https://repo1.maven.org/maven2/"
                group, artifact = ov["package"].split(":", 1)
                path = f"{group.replace('.', '/')}/{artifact}"
                xml = get(base + path + "/maven-metadata.xml").decode("utf-8", "replace")
                versions = re.findall(r"<version>([^<]+)</version>", xml)
                version, policy = choose(versions, targets)
                jar = f"{base}{path}/{version}/{artifact}-{version}.jar"
                pom = f"{base}{path}/{version}/{artifact}-{version}.pom"
                found = {"kind": "jar", "url": jar, "fallback_url": pom, "filename": f"{artifact}-{version}.jar"}
            out.append({"group": gid, "repo": r["仓库"], "ecosystem": ov["ecosystem"], "target": r["目标版本/tag"],
                        "package": ov["package"], "version": version, "policy": policy, **found,
                        "status": "ready", "error": ""})
            print(gid, ov["package"], version, policy)
        except Exception as exc:
            print(gid, "FAIL", exc)
    with (BASE / "artifact_plan_extra.csv").open("w", encoding="utf-8-sig", newline="") as f:
        fields = ["group", "repo", "ecosystem", "target", "package", "version", "policy", "kind", "url", "fallback_url", "filename", "status", "error"]
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(out)


if __name__ == "__main__":
    main()
