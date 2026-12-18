"""Regression checks for the 2026-12-18 expanded internal sample batches."""

import json
from pathlib import Path

import pytest

from policyguard_engine.core.generator import generate_policy
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.models.policy import Policy, PolicyRule
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.scanning import discover_core, scan_directory

SAMPLES = Path(__file__).resolve().parent / "data" / "samples"
EXPANSION_SPLIT = "expansion_2026_12_18"
GO_SPLIT = "go_support_2026_12_18"
requires_engine = pytest.mark.skipif(discover_core() is None, reason="Native Semgrep core is not installed")


def _split_scan_cases(split):
    manifest = json.loads((SAMPLES / "scanning_cases" / "manifest.json").read_text(encoding="utf-8"))
    return [case for case in manifest["cases"] if case.get("evaluation_split") == split]


def _expansion_scan_cases():
    return _split_scan_cases(EXPANSION_SPLIT)


def test_expansion_manifest_counts_and_split_balance():
    manifest = json.loads((SAMPLES / "scanning_cases" / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["cases"]) == 310
    assert manifest["supported_surface_cases"] == 281
    assert manifest["declared_gap_cases"] == 29
    cases = _expansion_scan_cases()
    assert len(cases) == 20
    assert sum(case["expected_positive"] for case in cases) == 10
    assert {case["language"] for case in cases} == {"python", "java", "javascript", "typescript", "php"}
    metadata = manifest["expansion_2026_12_18"]
    assert metadata["cases"] == 20
    assert metadata["expected_positive_cases"] == 10
    assert metadata["expected_negative_cases"] == 10
    assert metadata["labels_authored_before_engine_observation"] is True
    go_cases = _split_scan_cases(GO_SPLIT)
    assert len(go_cases) == 12
    assert sum(case["expected_positive"] for case in go_cases) == 6
    assert sum(not case["expected_positive"] for case in go_cases) == 6
    assert {case["language"] for case in go_cases} == {"go"}
    go_meta = manifest["go_support_2026_12_18"]
    assert go_meta["cases"] == 12
    assert go_meta["expected_positive_cases"] == 6
    assert go_meta["expected_negative_cases"] == 6
    assert go_meta["labels_frozen_before_engine_observation"] is True
    assert len(list((SAMPLES / "vulns").glob("expansion_2026_12_18_*.json"))) == 12
    assert len(list((SAMPLES / "policy_cases").glob("expansion_case_*.json"))) == 12
    workflow = json.loads((SAMPLES / "workflow_cases" / "manifest.json").read_text(encoding="utf-8"))
    assert len(workflow["cases"]) == 16
    assert all(case.get("description") for case in workflow["cases"])
    assert any(case["id"] == "expansion_python_ssrf_update" for case in workflow["cases"])


@requires_engine
def test_expansion_scan_cases_match_frozen_labels():
    root = SAMPLES / "scanning_cases"
    for case in _expansion_scan_cases():
        result = scan_directory(root / case["case_id"])
        assert result["status"] == "completed", case["case_id"]
        expected = {(item["vuln_type"], item["file"], item["line"]) for item in case["expected_findings"]}
        actual = {(item["vuln_type"], item["file"], item["line"]) for item in result["findings"]}
        assert actual == expected, case["case_id"]


@requires_engine
def test_go_support_scan_cases_match_frozen_labels():
    root = SAMPLES / "scanning_cases"
    for case in _split_scan_cases(GO_SPLIT):
        result = scan_directory(root / case["case_id"])
        assert result["status"] == "completed", case["case_id"]
        assert result["languages"] == ["go"], case["case_id"]
        expected = {(item["vuln_type"], item["file"], item["line"]) for item in case["expected_findings"]}
        actual = {(item["vuln_type"], item["file"], item["line"]) for item in result["findings"]}
        assert actual == expected, case["case_id"]


def test_expansion_confirmed_records_generate_valid_policies():
    files = sorted((SAMPLES / "vulns").glob("expansion_2026_12_18_*.json"))
    assert len(files) == 12
    success = 0
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        vuln = VulnRecord(**data)
        policy = generate_policy(vuln)
        report = validate_policy(policy, vuln)
        actual_types = {rule.type for rule in policy.rules}
        assert policy.rules, path.name
        assert policy.target_host == data["expected_target_host"], path.name
        assert policy.target_path == data["expected_target_path"], path.name
        assert set(data["expected_required_strategy_types"]) <= actual_types, path.name
        assert not (set(data["expected_forbidden_strategy_types"]) & actual_types), path.name
        assert report.integrity_passed and report.conflict_free, path.name
        success += 1
    assert success == 12


def test_expansion_policy_cases_match_exact_issues_and_conflicts():
    files = sorted((SAMPLES / "policy_cases").glob("expansion_case_*.json"))
    assert len(files) == 12
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        policy = Policy(**data["policy"])
        vuln = VulnRecord(**data["vuln"]) if data.get("vuln") else None
        existing = [PolicyRule(**item) for item in data.get("existing_rules", [])]
        report = validate_policy(policy, vuln, existing)
        actual_issues = sorted((issue.rule_id, issue.code, issue.severity) for issue in report.integrity_issues)
        expected_issues = sorted(
            (item["rule_id"], item["code"], item["severity"]) for item in data["expected_integrity_issues"]
        )
        actual_conflicts = sorted((item.rule_a, item.rule_b, item.code) for item in report.conflict_issues)
        expected_conflicts = sorted((item["a"], item["b"], item["code"]) for item in data["expected_conflicts"])
        assert actual_issues == expected_issues, path.name
        assert actual_conflicts == expected_conflicts, path.name
        assert sorted({item[1] for item in actual_issues}) == sorted(data["expected_integrity_codes"]), path.name
