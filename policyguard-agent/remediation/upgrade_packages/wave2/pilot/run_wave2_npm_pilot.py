"""Execute the Wave 2 npm pilot at artifact level (public npm registry).

For each of the 43 npm groups in upgrade_plan_waves.csv this script:
  1. validates every target version exists in the npm registry and picks the
     highest target as the pilot target (multi-branch rows record the note);
  2. picks the nearest plain published version below the lowest target as the
     pilot "before" baseline (not a production asset version);
  3. downloads before/target tarballs, verifies SHA512 integrity and
     package.json name/version;
  4. writes artifact-derived CycloneDX SBOMs (sboms/*.cdx.json) and compares
     before/after with the shared version comparator (target branch aware).

It never claims a production upgrade, application build or regression test.
Downloaded tarballs stay under runs/wave2_npm_pilot/cache (gitignored).
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import importlib.util
import io
import json
import re
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import httpx

BASE = Path(__file__).resolve().parent
UPGRADE = BASE.parents[1]
REPO_ROOT = BASE.parents[3]
PLAN = UPGRADE / "upgrade_plan_waves.csv"
SBOM_VALIDATOR = REPO_ROOT / "remediation" / "asset_inventory" / "sbom_collection" / "validate_sbom_submissions.py"
SBOMS = BASE / "sboms"
CACHE = REPO_ROOT / "runs" / "wave2_npm_pilot" / "cache"
UA = {"User-Agent": "PolicyGuard-Wave2-Npm-Pilot"}
MAX_BYTES = 100 * 1024 * 1024

WARNINGS = {
    77: "工单包坐标与仓库不一致：仓库 knex/knex，但 npm 包为 @curveball/a12n-server（npm repository=curveball/a12n-server）；"
        "疑似历史 manifest 误配，真实升级前需核实/修正工单",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_validator():
    spec = importlib.util.spec_from_file_location("pg_sbom_validator_w2", SBOM_VALIDATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_targets(raw: str):
    out = []
    for part in str(raw or "").replace("；", ";").split(";"):
        text = part.strip().lstrip("vV")
        if text and text not in out:
            out.append(text)
    return out


def plain_versions(versions):
    return [v for v in versions if re.fullmatch(r"\d+(?:\.\d+)+", str(v).strip())]


def pick_before_version(versions, targets, validator):
    """Highest plain published version below the lowest target branch."""
    target_keys = [validator.version_key(t) for t in targets]
    target_keys = [k for k in target_keys if k]
    if not target_keys:
        return "", ""
    lowest = min(target_keys)
    candidates = []
    for version in plain_versions(versions):
        key = validator.version_key(version)
        if key and key < lowest:
            candidates.append((key, version))
    if not candidates:
        return "", "no plain published version below lowest target"
    same_minor = [item for item in candidates if item[0][:2] == lowest[:2]]
    pool = same_minor or candidates
    chosen = max(pool)[1]
    reason = "nearest published version below lowest target (same major/minor first)"
    return chosen, reason


def artifact_purl(package: str, version: str) -> str:
    return f"pkg:npm/{quote(package, safe='/')}@{version}"


def write_sbom(path: Path, package: str, version: str, digest: str, artifact_url: str):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"vendor": "PolicyGuard", "name": "wave2-npm-pilot", "version": "1.0"}],
            "properties": [{"name": "policyguard:scope", "value": "wave2-npm-artifact-pilot"}],
        },
        "components": [{
            "type": "library",
            "name": package,
            "version": version,
            "purl": artifact_purl(package, version),
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "externalReferences": [{"type": "distribution", "url": artifact_url}],
        }],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def download_tarball(client: httpx.Client, package: str, version: str, tarball_url: str, integrity: str):
    CACHE.mkdir(parents=True, exist_ok=True)
    name = f"npm_{package.replace('/', '_').replace('@', '')}_{version}.tgz"
    target = CACHE / name
    if target.exists() and target.stat().st_size > 0:
        data = target.read_bytes()
    else:
        response = client.get(tarball_url)
        response.raise_for_status()
        data = response.content
        if len(data) > MAX_BYTES:
            raise RuntimeError(f"tarball too large: {len(data)} bytes")
        target.write_bytes(data)
    if integrity.startswith("sha512-"):
        digest = base64.b64encode(hashlib.sha512(data).digest()).decode()
        if digest != integrity.split("sha512-", 1)[1]:
            raise RuntimeError("npm integrity mismatch")
    pkg_name = pkg_ver = ""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.isfile() and member.name.endswith("package/package.json"):
                info = json.loads(archive.extractfile(member).read().decode("utf-8", "replace"))
                pkg_name, pkg_ver = str(info.get("name", "")), str(info.get("version", ""))
                break
    if pkg_name != package or pkg_ver != version:
        raise RuntimeError(f"package.json mismatch: {pkg_name}@{pkg_ver} != {package}@{version}")
    return {
        "url": tarball_url,
        "filename": name,
        "sha256": sha256(data),
        "size": len(data),
        "integrity_ok": integrity.startswith("sha512-"),
        "metadata_check": f"package.json {pkg_name}@{pkg_ver}",
    }


def version_check(validator, before: str, after: str, targets_raw: str):
    targets = validator.target_versions(targets_raw)
    before_key = validator.version_key(before)
    after_key = validator.version_key(after)
    before_affected = bool(before_key and targets and before_key < validator.target_for_version(before_key, targets))
    after_fixed = bool(after_key and targets and after_key >= validator.target_for_version(after_key, targets))
    return {
        "mode": "generic_version_check",
        "status": "passed" if before_affected and after_fixed else "failed",
        "before_affected": before_affected,
        "after_fixed": after_fixed,
        "targets": [list(t) for t in targets],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep-cache", action="store_true")
    args = parser.parse_args()
    validator = load_validator()
    with PLAN.open(encoding="utf-8-sig", newline="") as handle:
        rows = [r for r in csv.DictReader(handle) if r["批次"] == "Wave 2"]
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    results = []
    SBOMS.mkdir(parents=True, exist_ok=True)

    with httpx.Client(timeout=90.0, follow_redirects=True, headers=UA) as client:
        for index, row in enumerate(rows, 1):
            seq = int(row["序号"])
            repo = row["仓库"]
            package = row["包名/组件"].strip()
            targets_raw = row["目标版本"].strip()
            targets = parse_targets(targets_raw)
            record = {
                "seq": seq, "repo": repo, "cwe": row["CWE"], "ecosystem": "npm",
                "package": package, "target_raw": targets_raw, "targets": targets,
                "status": "failed", "error": "", "warnings": [], "notes": [],
            }
            if seq in WARNINGS:
                record["warnings"].append(WARNINGS[seq])
            try:
                meta_url = f"https://registry.npmjs.org/{quote(package, safe='@')}"
                response = client.get(meta_url)
                response.raise_for_status()
                meta = response.json()
                versions = list(meta.get("versions", {}).keys())
                record["registry_url"] = meta_url
                missing = [t for t in targets if t not in versions]
                if missing:
                    raise RuntimeError(f"target version(s) not found in registry: {missing}")
                target = max(targets, key=validator.version_key)
                record["pilot_target"] = target
                if len(targets) > 1:
                    record["notes"].append(
                        "multi-target: pilot after uses highest target; before baseline is below the lowest target"
                    )
                before, reason = pick_before_version(versions, targets, validator)
                if not before:
                    raise RuntimeError(reason)
                record["before_version"] = before
                record["before_basis"] = reason
                artifacts = {}
                for side, version in (("before", before), ("after", target)):
                    entry = meta["versions"][version]
                    dist = entry.get("dist", {})
                    artifacts[side] = download_tarball(
                        client, package, version, dist["tarball"], dist.get("integrity", "")
                    )
                    artifacts[side]["integrity"] = dist.get("integrity", "")
                    artifacts[side]["shasum"] = dist.get("shasum", "")
                record["artifacts"] = artifacts
                before_sbom = SBOMS / f"w2_{seq:03d}_before.cdx.json"
                after_sbom = SBOMS / f"w2_{seq:03d}_after.cdx.json"
                write_sbom(before_sbom, package, before, artifacts["before"]["sha256"], artifacts["before"]["url"])
                write_sbom(after_sbom, package, target, artifacts["after"]["sha256"], artifacts["after"]["url"])
                record["sboms"] = {
                    "before": before_sbom.relative_to(BASE).as_posix(),
                    "after": after_sbom.relative_to(BASE).as_posix(),
                }
                record["verification"] = version_check(validator, before, target, targets_raw)
                record["status"] = record["verification"]["status"]
            except Exception as exc:
                record["error"] = f"{type(exc).__name__}: {exc}"[:300]
            results.append(record)
            print(f"[{index:02d}/{len(rows)}] {seq:3d} {package} {record.get('before_version','?')} -> "
                  f"{record.get('pilot_target','?')}: {record['status']} {record['error']}", flush=True)

    passed = sum(1 for r in results if r["status"] == "passed")
    failed = len(results) - passed
    warnings = sum(1 for r in results if r.get("warnings"))
    summary = {
        "started": started,
        "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": "Wave 2 npm artifact-level pilot against public npm registry; not a production asset upgrade or application build",
        "total": len(results), "passed": passed, "failed": failed, "warnings": warnings,
    }
    (BASE / "pilot_results.json").write_text(
        json.dumps({"summary": summary, "groups": results}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    lines = [
        "# Wave 2 npm 试点执行记录（制品级）", "",
        f"- 开始：{started}；结束：{summary['finished']}",
        "- 范围：Wave 2 的 43 个 npm 组，从公开 npm registry 拉取目标版本与试点基线（低于最低目标分支的最近已发布版本），"
        "校验 integrity 与 package.json 后生成制品级 CycloneDX SBOM 并校验 before→after；**不是生产资产升级，也未运行应用构建/回归**。",
        "- 基线说明：before 是试点选的最近已发布版本（不是真实资产当前版本）；多目标分支行以最低目标定基线、最高目标为 after。", "",
        "## 汇总", "", "| 指标 | 结果 |", "| --- | --- |",
        f"| 组数 | {summary['total']} |",
        f"| 通过 | {summary['passed']} |",
        f"| 失败 | {summary['failed']} |",
        f"| 警告（数据/映射需复核） | {summary['warnings']} |", "",
        "## 逐组结果", "",
        "| 序号 | 仓库 | CWE | 包 | 试点基线 | 目标（after） | 制品校验 | 结果 | 备注 |",
        "| ---: | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        art = r.get("artifacts", {})
        art_check = "before/after 已下载并校验 integrity、名称、版本、SHA256" if art.get("before") and art.get("after") else (r.get("error") or "-")
        notes = "；".join((r.get("warnings") or []) + (r.get("notes") or [])) or "-"
        lines.append(
            f"| {r['seq']} | {r['repo']} | {r['cwe']} | `{r['package']}` | {r.get('before_version', '-')} | "
            f"{r.get('pilot_target', '-')} | {art_check} | {r['status']} | {notes} |"
        )
    lines += ["", "## 证据与边界", "",
              "- `pilot_results.json`：逐组 registry、目标列表、下载 URL、tarball SHA256/大小/integrity、SBOM 路径、版本校验结果。",
              "- `sboms/`：制品级 CycloneDX SBOM（before/after，共 86 个）；下载缓存在 `runs/wave2_npm_pilot/cache`（gitignored）。",
              "- 边界：制品级试点只证明目标版本存在、制品可校验、before 低于目标且 after 达到目标；"
              "未执行真实应用升级、npm test 或业务回归，不得据此把 Wave 2 标为“已修复”。",
              "- 数据问题：序号 77（knex/knex）工单包为 @curveball/a12n-server 0.23.0，与仓库明显不一致，已标警告，真实升级前需修正工单；"
              "另有 2 个仓库为同一项目的组织改名（browserify/static-eval、facebook/create-react-app）。", ""]
    (BASE / "WAVE2_NPM_PILOT_REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    if not args.keep_cache:
        shutil.rmtree(CACHE, ignore_errors=True)
    print(f"done passed={passed}/{len(results)} warnings={warnings}; wrote {BASE / 'pilot_results.json'}")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
