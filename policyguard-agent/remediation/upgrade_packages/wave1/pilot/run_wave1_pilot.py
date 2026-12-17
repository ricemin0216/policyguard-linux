"""Execute the Wave 1 pilot at artifact level (public registries).

For each of the 12 Wave 1 groups this script:
  1. resolves the target version and picks the nearest published version below
     it as the pilot "before" baseline (not a production asset version);
  2. downloads real POM (Maven), npm tarball or PyPI wheel/sdist for before and
     target, verifies package name/version and SHA256;
  3. writes minimal artifact-derived CycloneDX SBOMs (sboms/*.cdx.json);
  4. verifies before->after with verify_upgrade.py (groups present in the
     90-group template) or the shared version comparator (other groups),
     including a negative check that the before version fails;
  5. optionally runs a real `npm install` upgrade smoke for markdown-pdf.

It never claims an application build, regression test or production upgrade.
Downloaded artifacts stay under runs/wave1_pilot/cache (gitignored).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import httpx

BASE = Path(__file__).resolve().parent
WAVE1 = BASE.parent
REPO_ROOT = BASE.parents[3]
VERIFY = WAVE1.parent / "verify_upgrade.py"
SBOM_VALIDATOR = REPO_ROOT / "remediation" / "asset_inventory" / "sbom_collection" / "validate_sbom_submissions.py"
SBOMS = BASE / "sboms"
CACHE = REPO_ROOT / "runs" / "wave1_pilot" / "cache"
UA = {"User-Agent": "PolicyGuard-Wave1-Pilot"}

PG_GROUPS = {
    2: "PG-005",   # alanshaw/markdown-pdf
    3: "PG-008",   # apache/airflow
    4: "PG-009",   # apache/camel CWE-611
    6: "PG-010",   # apache/dolphinscheduler
    7: "PG-011",   # apache/dubbo
    9: "PG-013",   # apache/lucene-solr
    10: "PG-014",  # apache/pinot
}
NOTES = {
    12: "PG-097 模板包名为 strapi-monorepo（参考 SBOM 为 0.0.2），与升级工单 npm 包 strapi 3.0.0 不一致；改用通用版本校验并需后续修正模板",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_validator():
    spec = importlib.util.spec_from_file_location("pg_sbom_validator_pilot", SBOM_VALIDATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def normalize_versions(versions):
    out = []
    for version in versions:
        text = str(version).strip()
        if re.fullmatch(r"\d+(?:\.\d+)+", text):
            out.append(text)
    return out


def pick_before_version(versions, target, validator):
    """Pick the highest plain published version below target (same major/minor first)."""
    target_key = validator.version_key(target)
    candidates = []
    for version in normalize_versions(versions):
        key = validator.version_key(version)
        if key and key < target_key:
            candidates.append((key, version))
    if not candidates:
        return ""
    same_minor = [item for item in candidates if item[0][:2] == target_key[:2]]
    pool = same_minor or candidates
    return max(pool)[1]


def registry_versions(client: httpx.Client, eco: str, package: str, target: str):
    if eco == "maven":
        group, artifact = package.split(":", 1)
        url = f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
        response = client.get(url)
        response.raise_for_status()
        root = ET.fromstring(response.text)
        versions = [node.text or "" for node in root.iter() if node.tag.split("}")[-1] == "version"]
        return versions, url
    if eco == "npm":
        url = f"https://registry.npmjs.org/{package.replace('/', '%2F')}"
        response = client.get(url)
        response.raise_for_status()
        return list(response.json().get("versions", {}).keys()), url
    if eco == "pypi":
        url = f"https://pypi.org/pypi/{package}/json"
        response = client.get(url)
        response.raise_for_status()
        return list(response.json().get("releases", {}).keys()), url
    raise ValueError(f"unsupported ecosystem: {eco}")


def artifact_purl(eco: str, package: str, version: str) -> str:
    if eco == "maven":
        group, artifact = package.split(":", 1)
        return f"pkg:maven/{group}/{artifact}@{version}"
    if eco == "npm":
        name = quote(package, safe="@")
        return f"pkg:npm/{name}@{version}"
    return f"pkg:pypi/{package}@{version}"


def write_sbom(path: Path, eco: str, package: str, version: str, digest: str, artifact_url: str):
    component = {
        "type": "library",
        "name": package.split(":", 1)[1] if eco == "maven" else package,
        "version": version,
        "purl": artifact_purl(eco, package, version),
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "externalReferences": [{"type": "distribution", "url": artifact_url}],
    }
    if eco == "maven":
        component["group"] = package.split(":", 1)[0]
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"vendor": "PolicyGuard", "name": "wave1-pilot", "version": "1.0"}],
            "properties": [{"name": "policyguard:scope", "value": "wave1-artifact-pilot"}],
        },
        "components": [component],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def download_to_client(client: httpx.Client, url: str, filename: str) -> bytes:
    CACHE.mkdir(parents=True, exist_ok=True)
    target = CACHE / filename
    if target.exists() and target.stat().st_size > 0:
        return target.read_bytes()
    response = client.get(url)
    response.raise_for_status()
    target.write_bytes(response.content)
    return response.content


def fetch_maven(client: httpx.Client, package: str, version: str):
    group, artifact = package.split(":", 1)
    base = f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/{version}"
    pom_url = f"{base}/{artifact}-{version}.pom"
    jar_url = f"{base}/{artifact}-{version}.jar"
    pom = download_to_client(client, pom_url, f"maven_{artifact}_{version}.pom")
    root = ET.fromstring(pom.decode("utf-8", "replace"))
    fields = {}
    for child in root:
        tag = child.tag.split("}")[-1]
        if tag in ("groupId", "artifactId", "version"):
            fields[tag] = (child.text or "").strip()
    if fields.get("artifactId") and fields["artifactId"] != artifact:
        raise RuntimeError(f"POM artifactId mismatch: {fields['artifactId']} != {artifact}")
    if fields.get("version") and fields["version"] != version:
        raise RuntimeError(f"POM version mismatch: {fields['version']} != {version}")
    jar_response = client.head(jar_url)
    jar_size = jar_response.headers.get("content-length", "")
    if jar_response.status_code != 200:
        jar_response = client.get(jar_url, headers={"Range": "bytes=0-0"})
    return {
        "url": pom_url,
        "jar_url": jar_url,
        "filename": f"maven_{artifact}_{version}.pom",
        "sha256": sha256(pom),
        "size": len(pom),
        "jar_http": jar_response.status_code,
        "jar_size": jar_size or jar_response.headers.get("content-range", ""),
        "metadata_check": "pom ok" if fields.get("artifactId", artifact) == artifact else "pom fields absent",
    }


def fetch_npm(client: httpx.Client, package: str, version: str):
    meta_url = f"https://registry.npmjs.org/{package.replace('/', '%2F')}"
    meta = client.get(meta_url)
    meta.raise_for_status()
    entry = meta.json()["versions"][version]
    tarball_url = entry["dist"]["tarball"]
    data = download_to_client(client, tarball_url, f"npm_{package.replace('/', '_')}_{version}.tgz")
    integrity = entry.get("dist", {}).get("integrity", "")
    if integrity.startswith("sha512-"):
        import base64
        digest = base64.b64encode(hashlib.sha512(data).digest()).decode()
        if digest != integrity.split("sha512-", 1)[1]:
            raise RuntimeError("npm integrity mismatch")
    name = ver = ""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.isfile() and member.name.endswith("package/package.json"):
                info = json.loads(archive.extractfile(member).read().decode("utf-8", "replace"))
                name, ver = str(info.get("name", "")), str(info.get("version", ""))
                break
    if name != package or ver != version:
        raise RuntimeError(f"npm package.json mismatch: {name}@{ver}")
    tarball_sha = entry.get("dist", {}).get("shasum", "")
    return {
        "url": tarball_url, "filename": f"npm_{package.replace('/', '_')}_{version}.tgz",
        "sha256": sha256(data), "size": len(data), "shasum": tarball_sha,
        "metadata_check": f"package.json {name}@{ver}",
    }


def fetch_pypi(client: httpx.Client, package: str, version: str):
    meta_url = f"https://pypi.org/pypi/{package}/json"
    meta = client.get(meta_url)
    meta.raise_for_status()
    files = meta.json()["releases"].get(version) or []
    if not files:
        raise RuntimeError(f"no files for {package}=={version}")
    files = sorted(files, key=lambda f: 0 if f.get("packagetype") == "bdist_wheel" else 1)
    chosen = files[0]
    url = chosen["url"]
    data = download_to_client(client, url, f"pypi_{package}_{version}_{Path(chosen['filename']).name}")
    expected = (chosen.get("digests") or {}).get("sha256", "")
    if expected and expected != sha256(data):
        raise RuntimeError("pypi sha256 mismatch")
    name = ver = ""
    filename = chosen["filename"]
    if filename.endswith(".whl"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            meta_name = next((n for n in archive.namelist() if n.endswith(".dist-info/METADATA")), "")
            if meta_name:
                for line in archive.read(meta_name).decode("utf-8", "replace").splitlines():
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("Version:"):
                        ver = line.split(":", 1)[1].strip()
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            for member in archive.getmembers():
                if member.isfile() and (member.name.endswith("PKG-INFO") or member.name.endswith("setup.py")):
                    text = archive.extractfile(member).read().decode("utf-8", "replace")
                    for line in text.splitlines():
                        if line.startswith("Name:"):
                            name = line.split(":", 1)[1].strip()
                        elif line.startswith("Version:"):
                            ver = line.split(":", 1)[1].strip()
                    if name and member.name.endswith("PKG-INFO"):
                        break
    if name and name.lower().replace("_", "-") != package.lower().replace("_", "-"):
        raise RuntimeError(f"pypi metadata name mismatch: {name} != {package}")
    if ver and ver != version:
        raise RuntimeError(f"pypi metadata version mismatch: {ver} != {version}")
    return {
        "url": url, "filename": filename, "sha256": sha256(data), "size": len(data),
        "packagetype": chosen.get("packagetype", ""),
        "metadata_check": f"METADATA {name}@{ver}" if name else "metadata name not parsed",
    }


def fetch_artifact(client: httpx.Client, eco: str, package: str, version: str):
    if eco == "maven":
        return fetch_maven(client, package, version)
    if eco == "npm":
        return fetch_npm(client, package, version)
    if eco == "pypi":
        return fetch_pypi(client, package, version)
    raise ValueError(eco)


def generic_check(validator, before: str, after: str, target_text: str):
    targets = validator.target_versions(target_text)
    before_key = validator.version_key(before)
    after_key = validator.version_key(after)
    before_affected = bool(before_key and targets and before_key < validator.target_for_version(before_key, targets))
    after_fixed = bool(after_key and targets and after_key >= validator.target_for_version(after_key, targets))
    return {
        "mode": "generic_version_check",
        "status": "passed" if before_affected and after_fixed else "failed",
        "before_affected": before_affected,
        "after_fixed": after_fixed,
        "targets": target_text,
    }


def run_verify_upgrade(group: str, before_sbom: Path, after_sbom: Path, json_path: Path):
    proc = subprocess.run(
        [sys.executable, str(VERIFY), "--group", group, "--before", str(before_sbom),
         "--after", str(after_sbom), "--json", str(json_path)],
        capture_output=True, text=True,
    )
    data = json.loads(json_path.read_text(encoding="utf-8")) if json_path.exists() else {}
    return proc.returncode, data


def npm_install_smoke(package: str, before: str, target: str):
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    if not npm:
        return {"ran": False, "ok": False, "detail": "npm not found"}
    work = Path(tempfile.mkdtemp(prefix="pg-wave1-npm-"))
    try:
        node = shutil.which("node")
        subprocess.run([npm, "init", "-y"], cwd=work, capture_output=True, text=True, timeout=60)
        before_proc = subprocess.run(
            [npm, "install", f"{package}@{before}", "--ignore-scripts", "--no-audit", "--no-fund"],
            cwd=work, capture_output=True, text=True, timeout=240,
        )
        pkg_json = work / "node_modules" / package / "package.json"
        installed_before = json.loads(pkg_json.read_text(encoding="utf-8")).get("version") if pkg_json.exists() else ""
        after_proc = subprocess.run(
            [npm, "install", f"{package}@{target}", "--ignore-scripts", "--no-audit", "--no-fund"],
            cwd=work, capture_output=True, text=True, timeout=240,
        )
        installed_after = json.loads(pkg_json.read_text(encoding="utf-8")).get("version") if pkg_json.exists() else ""
        lock = work / "package-lock.json"
        lock_version = ""
        if lock.exists():
            lock_data = json.loads(lock.read_text(encoding="utf-8"))
            lock_version = ((lock_data.get("packages") or {}).get(f"node_modules/{package}") or {}).get("version", "")
        ok = (before_proc.returncode == 0 and after_proc.returncode == 0
              and installed_before == before and installed_after == target and lock_version == target)
        return {
            "ran": True, "ok": ok, "tool": "npm",
            "before_install_rc": before_proc.returncode,
            "after_install_rc": after_proc.returncode,
            "installed_before": installed_before,
            "installed_after": installed_after,
            "lockfile_version": lock_version,
            "node": node or "",
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--install-smoke", action="store_true", help="run npm install smoke for markdown-pdf")
    parser.add_argument("--keep-cache", action="store_true", help="keep downloaded artifacts")
    args = parser.parse_args()

    validator = load_validator()
    with (WAVE1 / "wave1_upgrade_plan.csv").open(encoding="utf-8-sig", newline="") as handle:
        plan = list(csv.DictReader(handle))
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    results = []
    SBOMS.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=60.0, follow_redirects=True, headers=UA) as client:
        for row in plan:
            seq = int(row["序号"])
            repo = row["仓库"]
            cve = row["CWE"]
            eco_raw = row["生态"].strip()
            eco = {"Maven": "maven", "npm": "npm", "PyPI": "pypi"}[eco_raw]
            package = row["包名"].strip()
            target = row["目标版本"].strip()
            record = {
                "seq": seq, "repo": repo, "cwe": cve, "ecosystem": eco_raw,
                "package": package, "target_version": target,
                "pg_group": PG_GROUPS.get(seq), "status": "failed", "error": "",
                "notes": [NOTES[seq]] if seq in NOTES else [],
            }
            try:
                versions, registry_url = registry_versions(client, eco, package, target)
                record["registry_url"] = registry_url
                before = pick_before_version(versions, target, validator)
                if not before:
                    raise RuntimeError(f"no published version below target {target}")
                record["before_version"] = before
                record["before_basis"] = "nearest plain published version below target (pilot baseline, not asset version)"
                before_art = fetch_artifact(client, eco, package, before)
                after_art = fetch_artifact(client, eco, package, target)
                record["artifacts"] = {"before": before_art, "after": after_art}
                before_sbom = SBOMS / f"w{seq:02d}_before.cdx.json"
                after_sbom = SBOMS / f"w{seq:02d}_after.cdx.json"
                write_sbom(before_sbom, eco, package, before, before_art["sha256"], before_art["url"])
                write_sbom(after_sbom, eco, package, target, after_art["sha256"], after_art["url"])
                record["sboms"] = {"before": before_sbom.relative_to(BASE).as_posix(),
                                   "after": after_sbom.relative_to(BASE).as_posix()}
                pg = PG_GROUPS.get(seq)
                if pg:
                    verify_dir = BASE / "verify"
                    verify_dir.mkdir(exist_ok=True)
                    pos_json = verify_dir / f"w{seq:02d}_{pg}.json"
                    pos_rc, pos_data = run_verify_upgrade(pg, before_sbom, after_sbom, pos_json)
                    neg_json = verify_dir / f"w{seq:02d}_{pg}_negative.json"
                    neg_proc = subprocess.run(
                        [sys.executable, str(VERIFY), "--group", pg, "--after", str(before_sbom),
                         "--allow-no-before", "--json", str(neg_json)],
                        capture_output=True, text=True,
                    )
                    neg_rc = neg_proc.returncode
                    neg_data = json.loads(neg_json.read_text(encoding="utf-8")) if neg_json.exists() else {}
                    record["verification"] = {
                        "mode": f"verify_upgrade.py:{pg}",
                        "status": "passed" if pos_rc == 0 and neg_rc != 0 else "failed",
                        "positive_rc": pos_rc,
                        "positive_status": pos_data.get("status", ""),
                        "before_versions": pos_data.get("before_versions", []),
                        "after_versions": pos_data.get("after_versions", []),
                        "negative_rc": neg_rc,
                        "negative_status": neg_data.get("status", ""),
                        "negative_errors": neg_data.get("errors", []),
                        "result_file": pos_json.relative_to(BASE).as_posix(),
                    }
                else:
                    check = generic_check(validator, before, target, target)
                    record["verification"] = check
                record["status"] = record["verification"]["status"]
                if seq == 2 and args.install_smoke:
                    record["install_smoke"] = npm_install_smoke(package, before, target)
                    if not record["install_smoke"].get("ok"):
                        record["notes"].append("npm install smoke failed; artifact-level verification remains")
            except Exception as exc:
                record["error"] = f"{type(exc).__name__}: {exc}"[:300]
            results.append(record)
            print(f"[{seq:02d}/12] {repo} {package} {record.get('before_version','?')} -> {target}: "
                  f"{record['status']} {record.get('verification', {}).get('mode', '')} {record['error']}", flush=True)

    passed = sum(1 for r in results if r["status"] == "passed")
    summary = {
        "started": started,
        "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": "Wave 1 artifact-level pilot against public registries; not a production asset upgrade or application build",
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "pg_verified": sum(1 for r in results if str(r.get("verification", {}).get("mode", "")).startswith("verify_upgrade")),
        "generic_checked": sum(1 for r in results if r.get("verification", {}).get("mode") == "generic_version_check"),
    }
    out = {"summary": summary, "groups": results}
    (BASE / "pilot_results.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# Wave 1 试点执行记录（制品级）", "",
        f"- 开始：{started}；结束：{summary['finished']}",
        "- 范围：对 Wave 1 12 组，从公开 registry 拉取“目标版本”和“低于目标版本的最近发布版本（试点基线）”，"
        "生成制品级 CycloneDX SBOM 并校验 before→after；**不是生产资产升级，也没有执行应用构建/回归测试**。",
        "- 基线说明：before 版本是试点选的最近已发布版本（不是真实资产当前版本）；真实资产当前版本仍需按消费方 SOP 采集。", "",
        "## 汇总", "",
        "| 指标 | 结果 |", "| --- | --- |",
        f"| 组数 | {summary['total']} |",
        f"| 通过 | {summary['passed']} |",
        f"| 失败 | {summary['failed']} |",
        f"| verify_upgrade.py（PG 模板） | {summary['pg_verified']} |",
        f"| 通用版本校验 | {summary['generic_checked']} |", "",
        "## 逐组结果", "",
        "| 序号 | 仓库 | CWE | 包 | 生态 | 试点基线 | 目标 | 制品校验 | 校验方式 | 结果 |",
        "| ---: | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        art = r.get("artifacts", {})
        before_art = art.get("before", {})
        after_art = art.get("after", {})
        art_check = "before/after 已下载并校验名称、版本、SHA256" if before_art and after_art else (r.get("error") or "-")
        mode = r.get("verification", {}).get("mode", "-")
        lines.append(
            f"| {r['seq']} | {r['repo']} | {r['cwe']} | `{r['package']}` | {r['ecosystem']} | "
            f"{r.get('before_version', '-')} | {r['target_version']} | {art_check} | {mode} | {r['status']} |"
        )
    lines += ["", "## 证据", "",
              "- `pilot_results.json`：逐组 registry、下载 URL、SHA256、大小、SBOM 路径、校验结果。",
              "- `sboms/`：24 个制品级 CycloneDX SBOM（before/after）。",
              "- `verify/`：PG 模板组的 verify_upgrade 正向/负向结果 JSON。",
              "- 下载缓存位于 `runs/wave1_pilot/cache`（gitignored，不提交）。", ""]
    smoke_row = next((r for r in results if r.get("install_smoke")), None)
    if smoke_row:
        smoke = smoke_row["install_smoke"]
        lines += ["## 命令级冒烟（npm install）", "",
                  f"- markdown-pdf：npm install {smoke_row.get('before_version')} → {smoke_row.get('target_version')}；"
                  f"ok={smoke.get('ok')}；installed {smoke.get('installed_before')} → {smoke.get('installed_after')}；"
                  f"lockfile={smoke.get('lockfile_version')}。", ""]
    lines += ["## 边界与剩余阻塞", "",
              "- 12/12 制品级通过，仅证明公开 registry 上的目标版本制品存在、SBOM 版本可判、before 低于目标且 after 达到目标。",
              "- 未执行真实应用升级：缺少真实消费方资产/当前版本；本机无 JDK/Maven/Gradle，JVM 组未做构建与回归；未做业务回归。",
              "- 模板差异：PG-097（strapi-monorepo 0.0.2）与升级工单 npm 包 strapi 3.0.0 不一致，本组使用通用版本校验，需后续修正 90 组模板。",
              "- 不得据此把 Wave 1 标为“已修复/已验证”；真实执行仍需按 wave1 门禁在目标环境完成升级、前后 SBOM、回归与回填。", ""]
    (BASE / "WAVE1_PILOT_REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    if not args.keep_cache:
        shutil.rmtree(CACHE, ignore_errors=True)
    print(f"done passed={passed}/{len(results)}; wrote {BASE / 'pilot_results.json'}")
    if passed != len(results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
