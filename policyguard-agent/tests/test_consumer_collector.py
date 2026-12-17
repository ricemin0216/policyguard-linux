"""Consumer dependency collector end-to-end tests."""

from __future__ import annotations

import csv
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
CC = BASE / "remediation" / "upgrade_packages" / "consumer_collection"
TEMPLATE = CC / "消费方依赖清单模板_132.xlsx"
VALIDATOR = CC / "validate_consumer_dependencies.py"
COLLECTOR = CC / "collect_consumer_dependencies.py"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_sbom(path: Path):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "components": [
            {"type": "library", "name": "Django", "version": "3.2.12",
             "purl": "pkg:pypi/Django@3.2.12", "bom-ref": "django"},
            {"type": "library", "name": "tika-core", "group": "org.apache.tika", "version": "3.3.2",
             "purl": "pkg:maven/org.apache.tika/tika-core@3.3.2", "bom-ref": "tika-core"},
            {"type": "library", "name": "a12n-server", "version": "0.23.0",
             "purl": "pkg:npm/%40curveball/a12n-server@0.23.0", "bom-ref": "a12n"},
            {"type": "library", "name": "requests", "version": "2.31.0",
             "purl": "pkg:pypi/requests@2.31.0", "bom-ref": "requests"},
        ],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")


def make_spec(tmp_path: Path):
    sbom = tmp_path / "app.cdx.json"
    make_sbom(sbom)
    req = tmp_path / "requirements.txt"
    req.write_text("Django==3.2.12\ncookiecutter\nrequests==2.31.0\n", encoding="utf-8")
    spec = tmp_path / "assets.json"
    spec.write_text(json.dumps({
        "assets": [
            {
                "assetId": "APP-001", "name": "order-service", "team": "本人",
                "environment": "production", "manifestFile": "sbom.cdx.json",
                "collectedAt": "2026-12-14",
                "sources": [{"type": "cyclonedx", "path": str(sbom)}],
            },
            {
                "assetId": "APP-002", "name": "batch-job", "team": "本人",
                "environment": "staging", "manifestFile": "requirements.txt",
                "collectedAt": "2026-12-14",
                "sources": [{"type": "requirements", "path": str(req)}],
            },
        ]
    }), encoding="utf-8")
    return spec


def test_collector_classifies_cyclonedx_and_requirements(tmp_path):
    spec = make_spec(tmp_path)
    out = tmp_path / "filled.xlsx"
    report = tmp_path / "report.csv"
    proc = subprocess.run(
        [sys.executable, str(COLLECTOR), "--spec", str(spec),
         "--output", str(out), "--report", str(report)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "assets=2" in proc.stdout
    rows = list(csv.DictReader(report.open(encoding="utf-8-sig", newline="")))
    conclusions = {(r["资产编号"], r["包名"]): (r["影响结论"], r["校验状态"]) for r in rows}
    assert conclusions[("APP-001", "Django")] == ("受影响", "已匹配")
    assert conclusions[("APP-001", "org.apache.tika:tika-core")] == ("可能已修复", "已匹配")
    assert conclusions[("APP-001", "@curveball/a12n-server")] == ("可能已修复", "已匹配")
    assert conclusions[("APP-002", "Django")] == ("受影响", "已匹配")
    assert conclusions[("APP-002", "cookiecutter")] == ("待确认", "需补充")
    assert len(rows) == 5
    assert all(r["包名"] != "requests" for r in rows)

    wb = load_workbook(out, read_only=True)
    assets = list(wb["消费方资产"].iter_rows(min_row=2, max_row=3, values_only=True))
    deps = list(wb["依赖包明细"].iter_rows(min_row=2, max_row=6, values_only=True))
    wb.close()
    assert [row[0] for row in assets] == ["APP-001", "APP-002"]
    assert len(deps) == 5
    assert {row[12] for row in deps} == {"受影响", "可能已修复", "待确认"}


def test_collector_rejects_missing_asset_fields(tmp_path):
    spec = tmp_path / "bad.json"
    spec.write_text(json.dumps({
        "assets": [{"assetId": "APP-001", "name": "svc", "sources": [{"type": "csv", "path": "x.csv"}]}]
    }), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(COLLECTOR), "--spec", str(spec),
         "--output", str(tmp_path / "out.xlsx"), "--report", str(tmp_path / "r.csv")],
        capture_output=True, text=True,
    )
    assert proc.returncode == 2
    assert "missing team" in proc.stdout
    assert "missing environment" in proc.stdout
    assert "missing manifestFile" in proc.stdout


def test_validator_matches_semicolon_package_and_purl():
    consumer = load_module("pg_consumer_validator_test", VALIDATOR)
    wb = load_workbook(TEMPLATE, read_only=True)
    index = consumer.load_index(wb["132升级包索引"])
    wb.close()
    hit = consumer.match_package("org.apache.tika:tika-core", "maven", index)
    assert hit and hit["seq"] == 4
    hit2 = consumer.match_package("pkg:maven/org.apache.tika/tika-parser-miscoffice-module@1.0", "maven", index)
    assert hit2 and hit2["seq"] == 4


def test_parse_purl_variants():
    collector = load_module("pg_consumer_collector_test", COLLECTOR)
    assert collector.parse_purl("pkg:npm/%40curveball/a12n-server@0.23.0") == (
        "@curveball/a12n-server", "npm", "0.23.0")
    assert collector.parse_purl("pkg:pypi/Django@3.2.12") == ("Django", "pypi", "3.2.12")
    assert collector.parse_purl("pkg:maven/org.apache.tika/tika-core@3.3.2") == (
        "org.apache.tika:tika-core", "maven", "3.3.2")
    assert collector.parse_purl("pkg:composer/vendor/pkg@1.2.3") == ("vendor/pkg", "packagist", "1.2.3")
