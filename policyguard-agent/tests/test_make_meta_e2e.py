"""End-to-end: generate a production sidecar, then validate it through the gate."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SBOM = BASE / "remediation" / "asset_inventory" / "sbom_collection"
MAKE_META = SBOM / "submissions" / "make_meta.py"
GATE = SBOM / "ci" / "production_gate.py"
EXAMPLE = BASE / "examples" / "production_submission" / "PG-001_apache__tika.cdx.json"


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def prepare_submission(tmp_path: Path):
    subs = tmp_path / "submissions"
    subs.mkdir()
    sbom = subs / "PG-001_apache__tika.cdx.json"
    sbom.write_bytes(EXAMPLE.read_bytes())
    return subs, sbom


def test_make_meta_then_production_gate_e2e(tmp_path):
    subs, sbom = prepare_submission(tmp_path)
    make = run([
        sys.executable, str(MAKE_META), "--sbom", str(sbom),
        "--asset-unit", "e2e-cms-api", "--deployment", "container",
        "--submitter", "e2e-test", "--tool", "syft 1.57.2",
        "--evidence", "e2e example",
    ])
    assert make.returncode == 0, make.stderr
    meta_path = subs / "PG-001_apache__tika.meta.json"
    assert meta_path.exists()
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["group_id"] == "PG-001"
    assert meta["environment"] == "production"

    out = tmp_path / "out"
    gate = run([sys.executable, str(GATE), "--submissions", str(subs), "--output-dir", str(out)])
    assert gate.returncode == 0, gate.stderr or gate.stdout

    summary = json.loads((out / "production_summary.json").read_text(encoding="utf-8"))
    assert summary["status"] == "passed"
    assert summary["checked_files"] == 1
    assert summary["coverage"] == "1/90"

    with (out / "production_report.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = {r["组 ID"]: r for r in csv.DictReader(f)}
    assert rows["PG-001"]["SBOM 当前版本"] == "3.2.0"
    assert rows["PG-001"]["影响结论"] == "受影响"
    assert rows["PG-001"]["状态"] == "已校验"


def test_tampered_sbom_fails_after_meta_generation(tmp_path):
    subs, sbom = prepare_submission(tmp_path)
    make = run([
        sys.executable, str(MAKE_META), "--sbom", str(sbom),
        "--asset-unit", "e2e-cms-api", "--deployment", "container",
        "--submitter", "e2e-test", "--tool", "syft 1.57.2",
        "--evidence", "e2e example",
    ])
    assert make.returncode == 0, make.stderr

    doc = json.loads(sbom.read_text(encoding="utf-8"))
    doc.setdefault("metadata", {})["timestamp"] = "2026-12-13T00:00:00Z"
    sbom.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")

    out = tmp_path / "out_tampered"
    gate = run([sys.executable, str(GATE), "--submissions", str(subs), "--output-dir", str(out)])
    assert gate.returncode == 1
    summary = json.loads((out / "production_summary.json").read_text(encoding="utf-8"))
    assert any("sbom_sha256 mismatch" in e for e in summary["errors"])
