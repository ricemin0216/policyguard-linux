"""Bounded source context for agent strategy analysis."""

import copy

import pytest

from app.core import source_context
from app.core.finding_generation import generate_finding


def test_context_from_lines_bounds_and_line_numbers():
    lines = [f"line-{index}" for index in range(1, 21)]
    context = source_context.context_from_lines("app.py", 10, lines)
    assert context["file"] == "app.py"
    assert context["line"] == 10
    assert context["start_line"] == 7
    assert context["end_line"] == 13
    assert "  10: line-10" in context["code"]
    first = source_context.context_from_lines("app.py", 1, lines)
    assert first["start_line"] == 1 and first["end_line"] == 4
    last = source_context.context_from_lines("app.py", 20, lines)
    assert last["start_line"] == 17 and last["end_line"] == 20
    assert source_context.context_from_lines("app.py", 0, lines) is None
    assert source_context.context_from_lines("app.py", "bad", lines) is None
    long_line = "x" * 500
    capped = source_context.context_from_lines("app.py", 1, [long_line])
    assert capped["code"].endswith("…")
    assert len(capped["code"]) < 300


def test_enabled_auto_follows_agent_backend(monkeypatch):
    monkeypatch.delenv("POLICY_GUARD_SOURCE_CONTEXT", raising=False)
    monkeypatch.delenv("POLICY_GUARD_CORE_BACKEND", raising=False)
    assert source_context.enabled() is False
    monkeypatch.setenv("POLICY_GUARD_CORE_BACKEND", "agent")
    assert source_context.enabled() is True
    monkeypatch.setenv("POLICY_GUARD_SOURCE_CONTEXT", "off")
    assert source_context.enabled() is False
    monkeypatch.setenv("POLICY_GUARD_CORE_BACKEND", "builtin")
    monkeypatch.setenv("POLICY_GUARD_SOURCE_CONTEXT", "on")
    assert source_context.enabled() is True


def test_attach_contexts_only_when_enabled_and_safe(monkeypatch, tmp_path):
    (tmp_path / "app.py").write_text("\n".join(f"row {i}" for i in range(1, 12)), encoding="utf-8")
    outside = tmp_path.parent / "outside.py"
    outside.write_text("secret", encoding="utf-8")
    findings = [
        {"file": "app.py", "line": 6},
        {"file": "missing.py", "line": 3},
        {"file": "../outside.py", "line": 1},
    ]
    monkeypatch.setenv("POLICY_GUARD_SOURCE_CONTEXT", "off")
    source_context.attach_contexts(tmp_path, findings)
    assert all("source_context" not in item for item in findings)
    monkeypatch.setenv("POLICY_GUARD_SOURCE_CONTEXT", "on")
    source_context.attach_contexts(tmp_path, findings)
    assert findings[0]["source_context"]["start_line"] == 3
    assert "row 6" in findings[0]["source_context"]["code"]
    assert "source_context" not in findings[1]
    assert "source_context" not in findings[2]


def test_generate_finding_sends_source_context_to_agent(monkeypatch):
    from test_agent_core_backend import _agent_server, _draft_inputs

    scan, finding = _draft_inputs()
    expected = generate_finding(scan, finding, {}, 72)
    proposal = copy.deepcopy(expected["policy"])
    proposal["rules"][0]["note"] = "智能体结合源码片段生成"
    context = {"file": "app.py", "line": 7, "start_line": 4, "end_line": 10,
               "code": "   7: db.execute(user_input)"}
    with _agent_server(monkeypatch, lambda payload: (200, {"policy": proposal, "analysis": {"mode": "llm"}})) as captured:
        item = generate_finding(scan, {**finding, "source_context": context}, {}, 72)
    assert item["generation_status"] == "success"
    assert item["policy"]["rules"][0]["note"] == "智能体结合源码片段生成"
    assert captured[0]["json"]["source_context"] == context
    assert "source_context" not in item


def test_defect_adapter_attaches_context_when_enabled(monkeypatch, tmp_path):
    from app.core.defect_adapter import adapt_defect
    from app.core.integration_store import Store
    from test_integration_projects import add_project
    from test_integration_results import SOURCE, task_for

    monkeypatch.setenv("POLICY_GUARD_SOURCE_CONTEXT", "on")
    store = Store(tmp_path)
    add_project(store, "P", {"src/app.py": SOURCE})
    task, _token = task_for(store)
    scan, finding = adapt_defect(store, store.task(task))
    assert finding["source_context"]["file"] == "src/app.py"
    assert "return" in finding["source_context"]["code"]
    assert scan["input_type"] == "upstream_static"
