"""Wave 2 npm artifact-level pilot invariants."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
PILOT = BASE / "remediation" / "upgrade_packages" / "wave2" / "pilot"
SCRIPT = PILOT / "run_wave2_npm_pilot.py"


def load_script():
    spec = importlib.util.spec_from_file_location("wave2_npm_pilot", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_wave2_pilot_results_and_evidence():
    data = json.loads((PILOT / "pilot_results.json").read_text(encoding="utf-8"))
    summary = data["summary"]
    assert summary["total"] == 43
    assert summary["passed"] == 43
    assert summary["failed"] == 0
    assert summary["warnings"] == 1

    groups = data["groups"]
    assert len(groups) == 43
    assert len({g["seq"] for g in groups}) == 43
    assert all(g["ecosystem"] == "npm" for g in groups)
    for group in groups:
        assert group["status"] == "passed", group["package"]
        assert group["before_version"] != group["pilot_target"]
        artifacts = group["artifacts"]
        for side in ("before", "after"):
            artifact = artifacts[side]
            assert len(artifact["sha256"]) == 64
            assert artifact["size"] > 0
            assert artifact["url"].startswith("https://registry.npmjs.org/")
            assert artifact["metadata_check"].startswith("package.json ")
            assert artifact["integrity_ok"] is True
        before_sbom = json.loads((PILOT / group["sboms"]["before"]).read_text(encoding="utf-8"))
        after_sbom = json.loads((PILOT / group["sboms"]["after"]).read_text(encoding="utf-8"))
        assert before_sbom["bomFormat"] == "CycloneDX"
        assert before_sbom["components"][0]["version"] == group["before_version"]
        assert after_sbom["components"][0]["version"] == group["pilot_target"]
        verification = group["verification"]
        assert verification["mode"] == "generic_version_check"
        assert verification["status"] == "passed"
        assert verification["before_affected"] is True
        assert verification["after_fixed"] is True

    by_seq = {g["seq"]: g for g in groups}
    assert by_seq[5]["pilot_target"] == "3.4.8"
    assert by_seq[5]["targets"] == ["3.4.7", "3.4.8"]
    assert by_seq[45]["pilot_target"] == "4.2.2"
    assert len(by_seq[45]["targets"]) == 4
    assert by_seq[77]["warnings"]
    assert "knex/knex" in by_seq[77]["warnings"][0]
    assert "@curveball/a12n-server" in by_seq[77]["package"]

    report = (PILOT / "WAVE2_NPM_PILOT_REPORT.md").read_text(encoding="utf-8")
    for needle in ("Wave 2 npm 试点执行记录（制品级）", "不是生产资产升级", "knex/knex",
                   "不得据此把 Wave 2 标为", "43"):
        assert needle in report, needle


def test_wave2_helpers():
    module = load_script()
    validator = module.load_validator()
    assert module.parse_targets("1.0.4; 2.0.2; v3.1.2") == ["1.0.4", "2.0.2", "3.1.2"]
    before, reason = module.pick_before_version(["3.4.5", "3.4.6", "3.4.7", "3.4.8"], ["3.4.7", "3.4.8"], validator)
    assert before == "3.4.6" and reason
    before2, _ = module.pick_before_version(["8.8.1", "8.8.2", "8.8.3", "9.0.0"], ["8.8.3"], validator)
    assert before2 == "8.8.2"
    check = module.version_check(validator, "3.4.6", "3.4.8", "3.4.7; 3.4.8")
    assert check["status"] == "passed" and check["before_affected"] and check["after_fixed"]
