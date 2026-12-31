"""Upload scope: only findings listed in the description document are analyzed."""

from __future__ import annotations

import json

from policyguard_engine.core import code_workflow


def test_save_scan_limits_findings_to_description_list(tmp_path):
    code_workflow.set_data_dir(tmp_path / "engine")
    try:
        scan = {
            "engine": "test", "warnings": [],
            "description_document": {"filename": "说明.md", "locations": [
                {"file": "app.py", "line": 12, "end_line": 12, "vuln_type": "sql_injection"}]},
            "findings": [
                {"rule_id": "r1", "file": "app.py", "line": 12, "vuln_type": "sql_injection",
                 "description_hint": True, "detection_source": "semgrep+description"},
                {"rule_id": "r2", "file": "run.py", "line": 6, "vuln_type": "rce",
                 "detection_source": "semgrep"},
            ],
        }
        saved = code_workflow.save_scan("scoped", "https://service.internal", scan)
    finally:
        code_workflow.set_data_dir(None)
    assert [item["vuln_type"] for item in saved["findings"]] == ["sql_injection"]
    assert saved["analysis_scope"] == {"mode": "description-list", "listed": 1, "kept": 1, "excluded": 1}
    assert any("限定分析范围" in warning and "已忽略" in warning for warning in saved["warnings"])
    stored = json.loads((tmp_path / "engine" / "scans" / f"{saved['scan_id']}.json").read_text(encoding="utf-8"))
    assert stored["analysis_scope"] == saved["analysis_scope"]
    assert [item["vuln_type"] for item in stored["findings"]] == ["sql_injection"]


def test_save_scan_keeps_all_findings_without_description(tmp_path):
    code_workflow.set_data_dir(tmp_path / "engine")
    try:
        scan = {"warnings": [], "findings": [
            {"rule_id": "r1", "file": "app.py", "line": 2, "vuln_type": "sql_injection"},
            {"rule_id": "r2", "file": "run.py", "line": 6, "vuln_type": "rce"},
        ]}
        saved = code_workflow.save_scan("input-list", "https://service.internal", scan)
    finally:
        code_workflow.set_data_dir(None)
    assert [item["vuln_type"] for item in saved["findings"]] == ["sql_injection", "rce"]
    assert saved["analysis_scope"] == {"mode": "input-list", "kept": 2, "excluded": 0}


def test_save_scan_mixed_input_keeps_confirmed_records_and_listed_findings(tmp_path):
    code_workflow.set_data_dir(tmp_path / "engine")
    try:
        scan = {
            "input_type": "mixed", "warnings": [],
            "description_document": {"locations": [
                {"file": "app.py", "line": 12, "end_line": 12, "vuln_type": "sql_injection"}]},
            "findings": [
                {"rule_id": "r1", "file": "app.py", "line": 12, "vuln_type": "sql_injection",
                 "description_hint": True},
                {"rule_id": "r2", "file": "run.py", "line": 6, "vuln_type": "rce"},
                {"rule_id": "record", "file": "a.json", "line": 1, "vuln_type": "xss",
                 "vuln": {"vuln_id": "V-1"}},
            ],
        }
        saved = code_workflow.save_scan("mixed", "https://service.internal", scan)
    finally:
        code_workflow.set_data_dir(None)
    assert [item["vuln_type"] for item in saved["findings"]] == ["sql_injection", "xss"]
    assert saved["findings"][1]["status"] == "confirmed"
    assert saved["analysis_scope"] == {"mode": "description-list", "listed": 1, "kept": 2, "excluded": 1}
