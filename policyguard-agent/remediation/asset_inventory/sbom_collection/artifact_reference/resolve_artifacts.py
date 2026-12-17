"""Resolve real package artifacts for the 84 remaining SBOM groups.

Version policy:
  target     - the exact target release exists
  below      - nearest published release below the target (candidate baseline)
  latest     - no release <= target; fall back to latest with a warning

Writes artifact_plan.csv. Downloads/generation are done separately.
"""

from __future__ import annotations

import csv
import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import quote

from packaging.version import InvalidVersion, Version

BASE = Path(__file__).resolve().parent
COLLECTION = BASE.parent
TEMPLATE = COLLECTION / "sbom_collection_90.csv"
DONE = {"PG-001", "PG-002", "PG-005", "PG-009", "PG-017", "PG-049"}
UA = {"User-Agent": "Mozilla/5.0 PolicyGuard-SBOM"}
VER = re.compile(r"\d+(?:\.\d+)+")


def fetch_json(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def fetch_text(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", "replace")


def versions_from_targets(text):
    out = []
    for part in str(text or "").replace("；", ";").split(";"):
        m = VER.search(part)
        if m:
            out.append(m.group(0))
    return out


def parse_version(v):
    try:
        return Version(v)
    except InvalidVersion:
        return None


def choose(versions, targets):
    """Return (version, policy) from a list of published version strings."""
    valid = []
    for v in versions:
        pv = parse_version(v)
        if pv:
            valid.append((pv, v))
    if not valid:
        return "", "none"
    # highest target first
    for target in sorted(set(targets), key=lambda t: parse_version(t) or Version("0"), reverse=True):
        exact = [v for _, v in valid if v == target]
        if exact:
            return exact[0], "target"
        prefixed = [v for _, v in valid if v.startswith(target + ".")]
        if prefixed:
            return sorted(prefixed, key=lambda v: parse_version(v))[-1], "target"
        below = [(pv, v) for pv, v in valid if pv < (parse_version(target) or Version("0"))]
        if below:
            return max(below)[1], "below"
    latest = max(valid)[1]
    return latest, "latest"


def resolve_maven(pkg, target_text):
    if ":" not in pkg:
        return None, "not a maven coordinate"
    group, artifact = pkg.split(":", 1)
    url = f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
    try:
        xml = fetch_text(url)
    except Exception as exc:
        return None, f"metadata unavailable: {type(exc).__name__}"
    versions = re.findall(r"<version>([^<]+)</version>", xml)
    version, policy = choose(versions, versions_from_targets(target_text))
    if not version:
        return None, "no versions"
    base = f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/{version}/"
    jar = f"{base}{artifact}-{version}.jar"
    pom = f"{base}{artifact}-{version}.pom"
    return {
        "package": pkg, "version": version, "policy": policy,
        "kind": "jar", "url": jar, "fallback_url": pom, "filename": f"{artifact}-{version}.jar",
    }, ""


def resolve_npm(pkg, target_text):
    try:
        data = fetch_json(f"https://registry.npmjs.org/{quote(pkg, safe='@')}")
    except Exception as exc:
        return None, f"metadata unavailable: {type(exc).__name__}"
    versions = list((data.get("versions") or {}).keys())
    version, policy = choose(versions, versions_from_targets(target_text))
    if not version:
        return None, "no versions"
    info = data["versions"][version]
    tarball = (info.get("dist") or {}).get("tarball")
    if not tarball:
        return None, "no tarball"
    return {
        "package": pkg, "version": version, "policy": policy,
        "kind": "npm", "url": tarball, "fallback_url": "", "filename": f"{pkg.replace('/', '__')}-{version}.tgz",
    }, ""


def resolve_pypi(pkg, target_text):
    try:
        data = fetch_json(f"https://pypi.org/pypi/{pkg}/json")
    except Exception as exc:
        return None, f"metadata unavailable: {type(exc).__name__}"
    releases = data.get("releases") or {}
    versions = [v for v, files in releases.items() if files]
    version, policy = choose(versions, versions_from_targets(target_text))
    if not version:
        return None, "no versions"
    files = releases.get(version) or []
    sdist = next((f for f in files if f.get("packagetype") == "sdist"), None)
    wheel = next((f for f in files if f.get("packagetype") == "bdist_wheel"), None)
    chosen = sdist or wheel
    if not chosen:
        return None, "no sdist/wheel"
    return {
        "package": pkg, "version": version, "policy": policy,
        "kind": "sdist" if sdist else "wheel", "url": chosen["url"], "fallback_url": "", "filename": chosen["filename"],
    }, ""


def resolve_packagist(pkg, target_text):
    try:
        data = fetch_json(f"https://repo.packagist.org/p2/{pkg}.json")
    except Exception as exc:
        return None, f"metadata unavailable: {type(exc).__name__}"
    entries = (data.get("packages") or {}).get(pkg) or []
    versions = [e.get("version", "").lstrip("v") for e in entries if e.get("dist")]
    version, policy = choose(versions, versions_from_targets(target_text))
    if not version:
        return None, "no dist versions"
    entry = next(e for e in entries if e.get("version", "").lstrip("v") == version)
    return {
        "package": pkg, "version": version, "policy": policy,
        "kind": "composer", "url": entry["dist"]["url"], "fallback_url": "", "filename": f"{pkg.replace('/', '__')}-{version}.zip",
    }, ""


def resolve(row):
    group = row["组 ID"]
    if group in DONE:
        return group, None, "already in real_pilot"
    packages = [p.strip() for p in row["包名/组件"].split(";") if p.strip()]
    errors = []
    for pkg in packages:
        eco = row["生态"]
        try:
            if eco == "Maven":
                found, err = resolve_maven(pkg, row["目标版本/tag"])
            elif eco == "npm":
                found, err = resolve_npm(pkg, row["目标版本/tag"])
            elif eco == "PyPI":
                found, err = resolve_pypi(pkg, row["目标版本/tag"])
            elif eco == "Packagist":
                found, err = resolve_packagist(pkg, row["目标版本/tag"])
            else:
                found, err = None, f"unsupported ecosystem {eco}"
        except Exception as exc:
            found, err = None, f"{type(exc).__name__}: {exc}"
        if found:
            return group, found, ""
        errors.append(f"{pkg}: {err}")
    return group, None, "; ".join(errors)


def main():
    with TEMPLATE.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    plan = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(resolve, r): r for r in rows}
        for fut in as_completed(futs):
            group, found, err = fut.result()
            r = futs[fut]
            plan.append({
                "group": group, "repo": r["仓库"], "ecosystem": r["生态"], "target": r["目标版本/tag"],
                "package": (found or {}).get("package", ""), "version": (found or {}).get("version", ""),
                "policy": (found or {}).get("policy", ""), "kind": (found or {}).get("kind", ""),
                "url": (found or {}).get("url", ""), "fallback_url": (found or {}).get("fallback_url", ""),
                "filename": (found or {}).get("filename", ""), "status": "ready" if found else "failed",
                "error": err,
            })
    plan.sort(key=lambda x: x["group"])
    fields = list(plan[0].keys())
    with (BASE / "artifact_plan.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(plan)
    ready = [p for p in plan if p["status"] == "ready"]
    print(f"plan {len(plan)} rows, ready={len(ready)}, failed={len(plan)-len(ready)}")
    for p in plan:
        if p["status"] != "ready" and p["group"] not in DONE:
            print("FAIL", p["group"], p["repo"], p["error"][:140])


if __name__ == "__main__":
    main()
