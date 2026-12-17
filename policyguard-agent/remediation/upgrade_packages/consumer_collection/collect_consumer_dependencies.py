"""Collect consumer dependencies from SBOMs/manifests into the 132-package template.

Reads an asset spec JSON, extracts components from CycloneDX JSON, `pip list
--format=json`, requirements.txt or a package CSV, keeps only packages that
match the 132 upgrade index, writes the template input workbook, then runs
validate_consumer_dependencies.py for classification and reporting.

Spec example:
  {
    "assets": [
      {
        "assetId": "APP-001",
        "name": "order-service",
        "team": "本人",
        "contact": "",
        "repo": "git.example/order",
        "environment": "production",
        "deployType": "container",
        "stack": "Python/pip",
        "pipeline": "",
        "manifestFile": "requirements.txt",
        "manifestVersion": "v1.0.0",
        "evidence": "requirements.txt",
        "collectedAt": "2026-12-14",
        "status": "已采集",
        "note": "",
        "sources": [
          {"type": "cyclonedx", "path": "sbom.cdx.json"},
          {"type": "pip-list", "python": "D:/Anaconda/python.exe"},
          {"type": "requirements", "path": "requirements.txt"},
          {"type": "csv", "path": "packages.csv"}
        ]
      }
    ]
  }

Relative source paths are resolved against the spec file directory. The
collector never invents versions: unpinned entries are marked 未锁定/否 and
classified as 待确认 by the validator.
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path
from urllib.parse import unquote

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parent
TEMPLATE = BASE / "消费方依赖清单模板_132.xlsx"
VALIDATOR = BASE / "validate_consumer_dependencies.py"

spec = importlib.util.spec_from_file_location("pg_consumer_validator", VALIDATOR)
consumer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(consumer)

ECO_DISPLAY = {"pypi": "PyPI", "maven": "Maven", "npm": "npm", "packagist": "Packagist"}
ASSET_FIELDS = [
    ("assetId", "assetId"), ("name", "name"), ("team", "team"), ("contact", "contact"),
    ("repo", "repo"), ("environment", "environment"), ("deployType", "deployType"),
    ("stack", "stack"), ("pipeline", "pipeline"), ("manifestFile", "manifestFile"),
    ("manifestVersion", "manifestVersion"), ("evidence", "evidence"),
    ("collectedAt", "collectedAt"), ("status", "status"), ("note", "note"),
]
REQUIRED_ASSET_FIELDS = ("assetId", "name", "team", "environment", "manifestFile")


def parse_purl(purl: str):
    """Return (package, ecosystem, version) for common purl types."""
    text = unquote(str(purl or "").strip())
    if not text.lower().startswith("pkg:"):
        return "", "", ""
    body = text[4:].split("?", 1)[0].split("#", 1)[0]
    version = ""
    slash = body.rfind("/")
    at = body.rfind("@")
    if at > slash:
        version = body[at + 1:]
        body = body[:at]
    parts = [part for part in body.split("/") if part]
    if not parts:
        return "", "", ""
    kind = parts[0].lower()
    eco = {"pypi": "pypi", "npm": "npm", "maven": "maven", "composer": "packagist"}.get(kind, kind)
    if kind == "maven" and len(parts) >= 3:
        return f"{parts[1]}:{parts[2]}", "maven", version
    if kind == "npm":
        if len(parts) >= 3 and parts[1].startswith("@"):
            return f"{parts[1]}/{parts[2]}", "npm", version
        if len(parts) >= 2:
            return parts[1], "npm", version
    if kind == "composer" and len(parts) >= 3:
        return f"{parts[1]}/{parts[2]}", "packagist", version
    if len(parts) >= 2:
        return "/".join(parts[1:]), eco, version
    return "", "", ""


def component(package: str, version: str, ecosystem: str, source: str, source_path: str,
              locked: str = "是", evidence: str = ""):
    return {
        "package": package.strip(),
        "version": version.strip(),
        "ecosystem": consumer.norm_eco(ecosystem),
        "source": source,
        "source_path": source_path,
        "relation": "未知",
        "locked": locked,
        "evidence": evidence,
    }


def extract_cyclonedx(path: Path):
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    out = []
    for comp in consumer.validator.flatten_components(doc):
        name = str(comp.get("name") or "").strip()
        version = str(comp.get("version") or "").strip()
        group = str(comp.get("group") or "").strip()
        purl = str(comp.get("purl") or "").strip()
        package, eco, purl_version = parse_purl(purl)
        if not package:
            if group and name:
                package, eco = f"{group}:{name}", "maven"
            else:
                package = name
        if not package or not version:
            continue
        out.append(component(
            package, version, eco or "unknown", path.name, str(path), "是",
            "cyclonedx:" + (str(comp.get("bom-ref") or purl or name))[:120],
        ))
    return out


def extract_pip_list(python: Path, source_path: str):
    proc = subprocess.run(
        [str(python), "-m", "pip", "list", "--format=json"],
        capture_output=True, text=True, timeout=180,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"pip list failed for {python}: {(proc.stderr or proc.stdout).strip()[:200]}")
    out = []
    for item in json.loads(proc.stdout or "[]"):
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        if name and version:
            out.append(component(name, version, "pypi", "pip list --format=json", source_path, "是", "pip-list"))
    return out


def extract_requirements(path: Path):
    out = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        text = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not text or text.startswith("-"):
            continue
        if "==" in text:
            name, version = text.split("==", 1)
            locked = "是"
        else:
            match = re.match(r"([A-Za-z0-9_.\-]+(?:\[[^\]]+\])?)", text)
            if not match:
                continue
            name, version, locked = match.group(1), "未锁定", "否"
        name = name.split("[", 1)[0].strip()
        if name:
            out.append(component(name, version, "pypi", path.name, str(path), locked, "requirements"))
    return out


def extract_csv(path: Path):
    out = []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            package = str(row.get("package") or row.get("name") or "").strip()
            version = str(row.get("version") or "").strip()
            eco = consumer.norm_eco(row.get("ecosystem") or row.get("eco") or "")
            if not package or not eco:
                continue
            if version:
                out.append(component(package, version, eco, path.name, str(path), "是", "csv"))
            else:
                out.append(component(package, "未锁定", eco, path.name, str(path), "否", "csv"))
    return out


def resolve_source(source: dict, base_dir: Path):
    kind = str(source.get("type") or "").strip().lower()
    if kind == "cyclonedx":
        path = Path(source.get("path") or "")
        path = (path if path.is_absolute() else base_dir / path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"cyclonedx file not found: {path}")
        return extract_cyclonedx(path)
    if kind == "pip-list":
        python = Path(source.get("python") or "")
        python = (python if python.is_absolute() else base_dir / python).resolve()
        if not python.is_file():
            raise FileNotFoundError(f"python not found: {python}")
        return extract_pip_list(python, str(python))
    if kind == "requirements":
        path = Path(source.get("path") or "")
        path = (path if path.is_absolute() else base_dir / path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"requirements file not found: {path}")
        return extract_requirements(path)
    if kind == "csv":
        path = Path(source.get("path") or "")
        path = (path if path.is_absolute() else base_dir / path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"csv file not found: {path}")
        return extract_csv(path)
    raise ValueError(f"unsupported source type: {kind!r}")


def write_rows(ws, rows):
    for index, values in enumerate(rows, start=2):
        for column, value in enumerate(values, start=1):
            ws.cell(row=index, column=column, value=value)
    return len(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--spec", required=True, help="asset spec JSON")
    parser.add_argument("--template", default=str(TEMPLATE))
    parser.add_argument("--raw-output", default="", help="optional path to keep the pre-validation workbook")
    parser.add_argument("--output", default=str(BASE / "consumer_dependency_filled.xlsx"))
    parser.add_argument("--report", default=str(BASE / "consumer_dependency_report.csv"))
    args = parser.parse_args()

    spec_path = Path(args.spec).resolve()
    doc = json.loads(spec_path.read_text(encoding="utf-8-sig"))
    assets = doc.get("assets") or []
    errors = []
    if not assets:
        errors.append("spec has no assets")
    seen = set()
    for index, asset in enumerate(assets, start=1):
        for field in REQUIRED_ASSET_FIELDS:
            if not str(asset.get(field) or "").strip():
                errors.append(f"asset #{index}: missing {field}")
        asset_id = str(asset.get("assetId") or "").strip()
        if asset_id and asset_id in seen:
            errors.append(f"duplicate assetId: {asset_id}")
        seen.add(asset_id)
        if not asset.get("sources"):
            errors.append(f"asset #{index} ({asset_id or '?'}): no sources")
    if errors:
        for error in errors:
            print("ERROR:", error)
        raise SystemExit(2)

    template_wb = load_workbook(args.template, read_only=True)
    index_rows = consumer.load_index(template_wb["132升级包索引"])
    template_wb.close()

    asset_rows = []
    dep_rows = []
    scanned_total = 0
    for asset in assets:
        asset_id = str(asset["assetId"]).strip()
        values = {target: asset.get(source, "") for source, target in ASSET_FIELDS}
        values["assetId"] = asset_id
        values["collectedAt"] = values.get("collectedAt") or date.today().isoformat()
        values["status"] = values.get("status") or "已采集"
        asset_rows.append([values.get(target) or "" for _, target in ASSET_FIELDS])

        components = []
        for source in asset["sources"]:
            components.extend(resolve_source(source, spec_path.parent))
        scanned_total += len(components)
        unique = {}
        for item in components:
            key = (item["package"].lower(), item["version"], item["ecosystem"])
            unique.setdefault(key, item)
        for item in unique.values():
            hit = consumer.match_package(item["package"], item["ecosystem"], index_rows)
            if not hit:
                continue
            dep_rows.append([
                asset_id, item["package"], item["version"],
                ECO_DISPLAY.get(item["ecosystem"], item["ecosystem"]),
                item["source"], item["source_path"], item["relation"], item["locked"],
                item["evidence"], f"匹配工单 #{hit['seq']}",
            ])

    workbook = load_workbook(args.template)
    write_rows(workbook["消费方资产"], asset_rows)
    write_rows(workbook["依赖包明细"], dep_rows)
    temp_dir = None
    if args.raw_output:
        raw_path = Path(args.raw_output)
    else:
        temp_dir = tempfile.TemporaryDirectory(prefix="pg-consumer-")
        raw_path = Path(temp_dir.name) / "consumer_dependency_input.xlsx"
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(raw_path)

    print(f"collected assets={len(asset_rows)} components={scanned_total} matched_rows={len(dep_rows)} spec={spec_path.name}")
    cmd = [sys.executable, str(VALIDATOR), "--input", str(raw_path),
           "--output", args.output, "--report", args.report]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()
    print((proc.stdout or "").strip())
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    raise SystemExit(proc.returncode)


if __name__ == "__main__":
    main()
