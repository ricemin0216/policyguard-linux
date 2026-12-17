import re

from policyguard_engine.core.code_workflow import create_revision, route_pattern


def test_flask_path_converter_covers_nested_paths():
    pattern = route_pattern("/files/<path:name>")
    assert re.fullmatch(pattern, "/files/a/b.txt")
    assert not re.fullmatch(pattern, "/other/a/b.txt")


def test_fastapi_and_spring_catch_all_scope():
    assert re.fullmatch(route_pattern("/files/{name:path}"), "/files/a/b.txt")
    assert re.fullmatch(route_pattern("/files/{name:path}"), "/files/")
    assert re.fullmatch(route_pattern("/files/{*rest}"), "/files")
    assert re.fullmatch(route_pattern("/files/{*rest}"), "/files/a/b.txt")


def _scan(findings):
    return {"project_id": "a" * 20, "project_name": "scope", "target_base_url": "https://app.example.com",
            "findings": [{"finding_id": str(i), "vuln_type": kind, "file": "app.py", "line": i,
                          "route": path, "method": "GET"} for i, (kind, path) in enumerate(findings, 1)]}


def test_runtime_rules_on_distinct_routes_are_not_redundant(tmp_path, monkeypatch):
    monkeypatch.setenv("POLICY_GUARD_DATA_DIR", str(tmp_path))
    result = create_revision(_scan([("rce", "/one"), ("rce", "/two")]), ["1", "2"], {}, 72, None)
    assert result["combined_validation"]["conflict_free"]


def test_distinct_runtime_checkpoints_are_not_redundant(tmp_path, monkeypatch):
    monkeypatch.setenv("POLICY_GUARD_DATA_DIR", str(tmp_path))
    result = create_revision(_scan([("rce", "/same"), ("sql_injection", "/same")]), ["1", "2"], {}, 72, None)
    issues = result["combined_validation"]["conflict_issues"]
    assert issues  # request-layer route isolation is genuinely redundant
    assert all("sink-isolate" not in i["rule_a"] and "sink-isolate" not in i["rule_b"] for i in issues)
