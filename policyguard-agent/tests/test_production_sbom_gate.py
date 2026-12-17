"""Production SBOM submission gate regression."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SBOM = BASE / "remediation" / "asset_inventory" / "sbom_collection"
GATE = SBOM / "ci" / "production_gate.py"


def make_meta(sbom: Path, group: str):
    return {
        "group_id": group,
        "asset_unit": "test-service",
        "environment": "production",
        "deployment": "container",
        "collected_at": "2026-12-13T10:00:00+08:00",
        "submitter": "ci-test",
        "tool": "syft test",
        "evidence": "image sha256:test",
        "sbom_sha256": hashlib.sha256(sbom.read_bytes()).hexdigest(),
    }


def run_gate(submissions: Path, outdir: Path):
    return subprocess.run(
        [sys.executable, str(GATE), "--submissions", str(submissions), "--output-dir", str(outdir)],
        capture_output=True, text=True,
    )


def test_production_gate_accepts_complete_submissions(tmp_path):
    subs = tmp_path / "submissions"
    subs.mkdir()
    for group, src in [("PG-001", "PG-001_apache__tika_demo.cdx.json"),
                       ("PG-008", "PG-008_apache__airflow_demo.cdx.json")]:
        data = (SBOM / "testdata" / "submissions" / src).read_bytes()
        target = subs / f"{group}_test.cdx.json"
        target.write_bytes(data)
        (subs / f"{group}_test.meta.json").write_text(
            json.dumps(make_meta(target, group)), encoding="utf-8"
        )
    proc = run_gate(subs, tmp_path / "out")
    assert proc.returncode == 0, proc.stderr or proc.stdout
    summary = json.loads((tmp_path / "out" / "production_summary.json").read_text(encoding="utf-8"))
    assert summary["status"] == "passed"
    assert summary["checked_files"] == 2
    assert summary["coverage"] == "2/90"


def test_production_gate_rejects_missing_meta_and_reference(tmp_path):
    subs = tmp_path / "submissions"
    subs.mkdir()
    src = SBOM / "testdata" / "submissions" / "PG-001_apache__tika_demo.cdx.json"
    target = subs / "PG-001_test.cdx.json"
    target.write_bytes(src.read_bytes())
    proc = run_gate(subs, tmp_path / "out1")
    assert proc.returncode == 1
    summary = json.loads((tmp_path / "out1" / "production_summary.json").read_text(encoding="utf-8"))
    assert any("missing sidecar" in e for e in summary["errors"])

    doc = json.loads(target.read_text(encoding="utf-8"))
    doc.setdefault("metadata", {}).setdefault("properties", []).append(
        {"name": "policyguard.reference", "value": "true"}
    )
    target.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    (subs / "PG-001_test.meta.json").write_text(
        json.dumps(make_meta(target, "PG-001")), encoding="utf-8"
    )
    proc = run_gate(subs, tmp_path / "out2")
    assert proc.returncode == 1
    summary = json.loads((tmp_path / "out2" / "production_summary.json").read_text(encoding="utf-8"))
    assert any("reference/dry-run" in e for e in summary["errors"])


def test_example_submission_passes(tmp_path):
    examples = BASE / "examples" / "production_submission"
    proc = run_gate(examples, tmp_path / "out")
    assert proc.returncode == 0, proc.stderr or proc.stdout
    summary = json.loads((tmp_path / "out" / "production_summary.json").read_text(encoding="utf-8"))
    assert summary["status"] == "passed"
    assert summary["coverage"] == "1/90"


def test_production_gate_rejects_bad_env_hash_group_and_coverage(tmp_path):
    subs = tmp_path / "submissions"
    subs.mkdir()
    src = SBOM / "testdata" / "submissions" / "PG-001_apache__tika_demo.cdx.json"
    target = subs / "PG-001_test.cdx.json"
    target.write_bytes(src.read_bytes())

    meta = make_meta(target, "PG-001")
    meta["environment"] = "staging"
    (subs / "PG-001_test.meta.json").write_text(json.dumps(meta), encoding="utf-8")
    assert run_gate(subs, tmp_path / "env").returncode == 1

    meta = make_meta(target, "PG-001")
    meta["sbom_sha256"] = "0" * 64
    (subs / "PG-001_test.meta.json").write_text(json.dumps(meta), encoding="utf-8")
    assert run_gate(subs, tmp_path / "hash").returncode == 1

    unknown = subs / "PG-999_test.cdx.json"
    unknown.write_bytes(src.read_bytes())
    umeta = make_meta(unknown, "PG-999")
    (subs / "PG-999_test.meta.json").write_text(json.dumps(umeta), encoding="utf-8")
    assert run_gate(subs, tmp_path / "unknown").returncode == 1

    meta = make_meta(target, "PG-001")
    (subs / "PG-001_test.meta.json").write_text(json.dumps(meta), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(GATE), "--submissions", str(subs),
         "--output-dir", str(tmp_path / "coverage"), "--min-coverage", "2"],
        capture_output=True, text=True,
    )
    assert proc.returncode == 1
    summary = json.loads((tmp_path / "coverage" / "production_summary.json").read_text(encoding="utf-8"))
    assert any("below minimum" in e for e in summary["errors"])

