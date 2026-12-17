"""Download real artifacts and generate CycloneDX SBOMs for the 84 groups.

Version policy comes from artifact_plan.csv. Files are cached under cache/;
SBOMs are written to submissions/. Failures are recorded, not fabricated.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
PLAN = BASE / "artifact_plan.csv"
SUB = BASE / "submissions"
CACHE = BASE / "cache"
PROV = BASE / "provenance.csv"
FAIL = BASE / "failures.csv"
UA = {"User-Agent": "Mozilla/5.0 PolicyGuard-SBOM"}
NPX = shutil.which("npx") or shutil.which("npx.cmd") or "npx"
DONE = {"PG-001", "PG-002", "PG-005", "PG-009", "PG-017", "PG-049"}
MAX_BYTES = 250 * 1024 * 1024

MANIFESTS = {
    "sdist": {"pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "poetry.lock", "uv.lock", "PKG-INFO"},
    "npm": {"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"},
    "composer": {"composer.json", "composer.lock"},
}


def sha256(path: Path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: Path):
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        total = int(r.headers.get("Content-Length") or 0)
        if total and total > MAX_BYTES:
            raise RuntimeError(f"artifact too large: {total}")
        tmp = dest.with_suffix(dest.suffix + ".part")
        size = 0
        with tmp.open("wb") as f:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_BYTES:
                    tmp.unlink(missing_ok=True)
                    raise RuntimeError("artifact exceeded size cap")
                f.write(chunk)
        tmp.replace(dest)
    return dest


def safe_extract(archive: Path, target: Path):
    target.mkdir(parents=True, exist_ok=True)
    if archive.suffix.lower() == ".zip" or archive.suffix.lower() == ".whl":
        with zipfile.ZipFile(archive) as z:
            for member in z.infolist():
                dest = (target / member.filename).resolve()
                if target.resolve() not in dest.parents:
                    raise RuntimeError("unsafe zip path")
            z.extractall(target)
    else:
        with tarfile.open(archive) as t:
            t.extractall(target, filter="data")


def extract_manifests(archive: Path, target: Path, kind: str):
    """Extract only package manifests to avoid scanning huge source trees."""
    allowed = MANIFESTS[kind]
    target.mkdir(parents=True, exist_ok=True)
    if archive.suffix.lower() == ".zip" or archive.suffix.lower() == ".whl":
        with zipfile.ZipFile(archive) as z:
            for member in z.infolist():
                base = Path(member.filename).name
                if base not in allowed and not base.startswith("requirements"):
                    continue
                dest = target / Path(member.filename).name
                dest.write_bytes(z.read(member))
    else:
        with tarfile.open(archive) as t:
            for member in t.getmembers():
                if not member.isfile():
                    continue
                base = Path(member.name).name
                if base not in allowed and not base.startswith("requirements"):
                    continue
                dest = target / base
                f = t.extractfile(member)
                if f:
                    dest.write_bytes(f.read())


def scan_root(extracted: Path):
    entries = [p for p in extracted.iterdir() if p.is_dir()]
    if len(entries) == 1:
        return entries[0]
    return extracted


def run_cdx(args, timeout=90):
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        proc.kill()
        raise RuntimeError("cdxgen timeout")
    return proc.returncode, out, err


def build_sbom(row, artifact: Path, out: Path):
    kind = row["kind"]
    work = Path(tempfile.mkdtemp(prefix="pg-art-", dir=str(CACHE)))
    try:
        if kind == "jar":
            scan = artifact
            args = [NPX, "--yes", "@cyclonedx/cdxgen", "-t", "java", "-o", str(out), str(scan)]
        elif kind == "pom":
            scan = work
            shutil.copy2(artifact, scan / "pom.xml")
            args = [NPX, "--yes", "@cyclonedx/cdxgen", "-t", "java", "-o", str(out), str(scan)]
        else:
            if kind in MANIFESTS:
                extract_manifests(artifact, work, kind)
            else:
                safe_extract(artifact, work)
            scan = scan_root(work)
            etype = {"npm": "js", "sdist": "python", "wheel": "python", "composer": "php"}[kind]
            args = [NPX, "--yes", "@cyclonedx/cdxgen", "-t", etype, "--no-install-deps",
                    "--project-name", row["package"], "--project-version", row["version"],
                    "-o", str(out), str(scan)]
        code, stdout, stderr = run_cdx(args)
        if code != 0 or not out.exists():
            raise RuntimeError((stderr or stdout).strip()[-300:])
        doc = json.loads(out.read_text(encoding="utf-8"))
        if str(doc.get("bomFormat", "")).lower() != "cyclonedx":
            raise RuntimeError("output is not CycloneDX")
        return doc
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    with PLAN.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    SUB.mkdir(exist_ok=True)
    CACHE.mkdir(exist_ok=True)
    prov, failures = [], []
    for idx, row in enumerate(rows, 1):
        group = row["group"]
        if group in DONE or row["status"] != "ready":
            continue
        name = f"{group}_{row['repo'].replace('/', '__')}.cdx.json"
        out = SUB / name
        try:
            artifact = CACHE / row["filename"]
            try:
                download(row["url"], artifact)
            except Exception as exc:
                if row.get("fallback_url"):
                    artifact = CACHE / (row["filename"].rsplit(".", 1)[0] + ".pom")
                    download(row["fallback_url"], artifact)
                    row["kind"] = "pom"
                    row["url"] = row["fallback_url"]
                else:
                    raise
            head = artifact.read_bytes()[:256].lstrip()
            if head.startswith(b"<"):
                raise RuntimeError("downloaded HTML/error instead of artifact")
            if out.exists():
                out.unlink()
            doc = build_sbom(row, artifact, out)
            prov.append({
                "group": group, "repo": row["repo"], "ecosystem": row["ecosystem"],
                "package": row["package"], "target": row["target"], "version": row["version"],
                "policy": row["policy"], "kind": row["kind"], "artifact": artifact.name,
                "artifact_url": row["url"], "artifact_sha256": sha256(artifact),
                "sbom": name, "sbom_sha256": sha256(out),
                "generator": "cdxgen 12.9.3", "generated_at": doc.get("metadata", {}).get("timestamp", ""),
                "note": "reference artifact; not a deployed asset" if row["policy"] != "target" else "target-version reference artifact; not a deployed asset",
            })
            print(f"[{idx}/90] {group} {row['repo']} {row['version']} OK")
        except Exception as exc:
            failures.append({"group": group, "repo": row["repo"], "error": str(exc)[:300]})
            print(f"[{idx}/90] {group} {row['repo']} FAIL {exc}")

    fields = ["group", "repo", "ecosystem", "package", "target", "version", "policy", "kind", "artifact", "artifact_url", "artifact_sha256", "sbom", "sbom_sha256", "generator", "generated_at", "note"]
    with PROV.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(prov)
    with FAIL.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["group", "repo", "error"])
        w.writeheader()
        w.writerows(failures)
    print(f"done ok={len(prov)} failed={len(failures)}")


if __name__ == "__main__":
    main()
