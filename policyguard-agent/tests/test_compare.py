"""Static rule-engine baseline vs Agent (LLM) comparison script/core tests."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from policyguard_agent.compare import (
    build_confirmed_payload,
    compare_payloads,
    compare_project_samples,
    context_from_zip,
    default_samples_dir,
    draft_demo_payload,
    load_sample_manifest,
    project_cases,
    render_markdown,
    render_multi_markdown,
    select_samples,
    static_baseline,
)
from test_analysis import _llm_server


def test_compare_payloads_with_fake_llm_reports_both_sides(monkeypatch):
    samples = default_samples_dir()
    cases = [
        build_confirmed_payload(samples, "sql_injection_query.json", "sql"),
        draft_demo_payload(),
    ]
    answer = json.dumps({"explanation": "结合 app.py:11 的 db.execute(q)，阻断危险 SQL 拼接。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]):
        report = compare_payloads(cases, rounds=2)
    summary = report["summary"]
    assert summary["cases"] == 2
    assert summary["static_valid_cases"] == 2
    assert summary["agent_valid_cases"] == 2
    assert summary["mode_counts"] == {"llm-explanation": 2}
    assert summary["explanation_calls"] == 2
    assert summary["valid_rounds"] == 0
    assert summary["llm_rounds"] == 4
    assert summary["changed_cases"] == 0
    assert summary["source_context_cases"] == 1
    assert report["llm_configured"] is True
    assert summary["speed_ratio_avg"] is not None
    draft = next(item for item in report["results"] if item["case"] == "draft_demo_sql_injection")
    assert draft["source_context_used"] is True
    assert draft["static"]["rules"] >= 1
    assert draft["agent"]["diff"]["same_as_baseline"] is True
    assert draft["agent"]["explanation"].startswith("结合 app.py:11")
    markdown = render_markdown(report)
    assert "# 静态分析 vs 智能体对比" in markdown
    assert "## 逐例对比" in markdown
    assert "## 智能体策略解释" in markdown
    assert "sql" in markdown and "draft_demo_sql_injection" in markdown
    assert "llm-explanation" in markdown
    assert "结合 app.py:11" in markdown
    assert "未配置" not in markdown.split("## 总览")[1]


def test_static_baseline_is_deterministic_for_same_payload():
    payload = draft_demo_payload()[2]
    first = static_baseline(payload)
    second = static_baseline(payload)
    assert first["generation_status"] == "success"
    assert first["integrity_passed"] and first["conflict_free"]
    assert first["fingerprint"] == second["fingerprint"]
    assert first["rules"] == second["rules"]


def test_context_from_zip_and_project_cases(monkeypatch, tmp_path):
    zip_path = tmp_path / "src.zip"
    lines = [f"line {index}" for index in range(1, 15)]
    lines[2] = "@app.route(\"/run\")"
    lines[3] = "def run():"
    lines[4] = "    return db.execute(user_input)"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("pkg/app.py", "\n".join(lines))

    context = context_from_zip(zip_path, "pkg/app.py", 5)
    assert context is not None
    assert context["start_line"] == 2 and context["end_line"] == 8
    assert "db.execute(user_input)" in context["code"]
    assert context_from_zip(zip_path, "../escape.py", 1) is None
    assert context_from_zip(zip_path, "missing.py", 1) is None

    def fake_scan(path):
        return {
            "engine": "fake-scan",
            "findings": [{
                "rule_id": "rule.sql", "file": "pkg/app.py", "line": 5, "vuln_type": "sql_injection",
                "route": "/run", "method": "GET", "severity": "high", "message": "SQL sink",
            }],
            "warnings": ["demo warning"],
        }

    monkeypatch.setattr("policyguard_agent.compare.scan_source", fake_scan)
    cases, info = project_cases(zip_path, "https://demo.internal")
    assert info["engine"] == "fake-scan"
    assert info["findings"] == 1
    assert info["warnings"] == ["demo warning"]
    assert len(cases) == 1
    case_id, kind, payload = cases[0]
    assert kind == "draft"
    assert case_id.startswith("scan-001-sql_injection")
    assert payload["finding"]["source_context"]["line"] == 5
    assert "db.execute(user_input)" in payload["finding"]["source_context"]["code"]
    assert payload["scan"]["project_id"]
    assert payload["scan"]["target_status"] == "bound"


def test_compare_rejects_empty_cases_and_bad_rounds():
    with pytest.raises(ValueError, match="至少需要一个对比用例"):
        compare_payloads([], rounds=1)
    with pytest.raises(ValueError, match="rounds"):
        compare_payloads([draft_demo_payload()], rounds=6)


def _write_manifest(directory: Path) -> None:
    for name in ("complex.zip", "concurrency.zip"):
        with zipfile.ZipFile(directory / name, "w") as archive:
            archive.writestr("pkg/app.py", "print('demo')\n")
    manifest = {
        "samples": [
            {
                "id": "complex",
                "name": "多语言复杂样本",
                "kind": "complex",
                "archive": "complex.zip",
                "cve": "CVE-2025-0001",
                "repository": "demo/complex",
                "category": "身份认证与身份可信性",
                "dataset_sample": "01-001",
                "fix_summary": "复杂样本修复摘要",
                "stats": {
                    "files": 12,
                    "languages": {"go": 3, "python": 2},
                    "formats": [".md", ".yml"],
                    "distinct_extensions": 5,
                },
            },
            {
                "id": "concurrency",
                "name": "高并发样本",
                "kind": "concurrency",
                "archive": "concurrency.zip",
                "cve": "CVE-2025-0002",
                "repository": "demo/concurrency",
                "category": "并发、时序与原子性",
                "dataset_sample": "14-002",
                "fix_summary": "并发样本修复摘要",
                "stats": {
                    "files": 20,
                    "languages": {"java": 12},
                    "formats": [".xml", ".properties"],
                    "distinct_extensions": 8,
                },
            },
        ]
    }
    (directory / "samples.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")


def test_load_sample_manifest_and_select_samples(tmp_path):
    _write_manifest(tmp_path)
    samples = load_sample_manifest(tmp_path)
    assert [item["id"] for item in samples] == ["complex", "concurrency"]
    assert [item["id"] for item in select_samples(samples, "all")] == ["complex", "concurrency"]
    assert [item["id"] for item in select_samples(samples, "complex")] == ["complex"]
    assert [item["id"] for item in select_samples(samples, "concurrency")] == ["concurrency"]
    with pytest.raises(ValueError, match="未找到样本"):
        select_samples(samples, "missing")

    with pytest.raises(FileNotFoundError, match="samples manifest not found"):
        load_sample_manifest(tmp_path / "absent")

    (tmp_path / "samples.json").write_text('{"samples": [{"id": "x"}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="id and archive"):
        load_sample_manifest(tmp_path)

    (tmp_path / "samples.json").write_text(json.dumps({"samples": [{"id": "x", "archive": "gone.zip", "kind": "complex"}]}), encoding="utf-8")
    with pytest.raises(FileNotFoundError, match="sample archive not found"):
        load_sample_manifest(tmp_path)


def test_project_cases_filters_unsupported_findings(monkeypatch, tmp_path):
    zip_path = tmp_path / "src.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("pkg/app.py", "print('demo')\n")

    def fake_scan(path):
        return {
            "engine": "fake-scan",
            "findings": [
                {"rule_id": "r1", "file": "pkg/app.py", "line": 1, "vuln_type": "sql_injection", "severity": "high"},
                {"rule_id": "r2", "file": "pkg/app.py", "line": 1, "vuln_type": "buffer_overflow", "severity": "medium"},
                {"rule_id": "r3", "file": "pkg/app.py", "line": 1, "vuln_type": "uninitialized_memory", "severity": "medium"},
            ],
            "warnings": [],
        }

    monkeypatch.setattr("policyguard_agent.compare.scan_source", fake_scan)
    cases, info = project_cases(zip_path)
    assert len(cases) == 1
    assert cases[0][0] == "scan-001-sql_injection"
    assert info["findings"] == 1
    assert info["findings_total"] == 3
    assert info["findings_supported"] == 1
    assert info["findings_unmapped"] == 2
    assert info["findings_skipped_unsupported"] == 2
    assert info["skipped_types"] == {"buffer_overflow": 1, "uninitialized_memory": 1}
    assert info["include_unmapped"] is False

    cases_all, info_all = project_cases(zip_path, include_unsupported=True)
    assert [case[0] for case in cases_all] == [
        "scan-001-sql_injection", "scan-002-buffer_overflow", "scan-003-uninitialized_memory",
    ]
    assert info_all["include_unmapped"] is True
    assert info_all["findings"] == 3
    assert info_all["findings_total"] == 3
    assert info_all["findings_supported"] == 1
    assert info_all["findings_unmapped"] == 2
    assert info_all["findings_skipped_unsupported"] == 0
    assert info_all["skipped_types"] == {}
    assert info_all["unmapped_types"] == {"buffer_overflow": 1, "uninitialized_memory": 1}


def test_compare_project_samples_and_multi_markdown(monkeypatch, tmp_path):
    for key in ("PG_AGENT_LLM_BASE_URL", "PG_AGENT_LLM_MODEL", "PG_AGENT_ANALYSIS_MODE"):
        monkeypatch.delenv(key, raising=False)
    _write_manifest(tmp_path)
    samples = load_sample_manifest(tmp_path)
    calls: list[str] = []

    def fake_project_cases(zip_path, target_base_url="https://demo.internal", include_unsupported=False):
        calls.append(Path(zip_path).name)
        _, _, base_payload = draft_demo_payload()
        payload = json.loads(json.dumps(base_payload))
        payload["finding"]["finding_id"] = f"fake-{len(calls)}"
        info = {
            "path": str(zip_path),
            "engine": "fake-scan",
            "findings": 1,
            "findings_total": 3,
            "findings_skipped_unsupported": 2,
            "skipped_types": {"insecure_tls": 2},
            "elapsed_ms": 4.5,
            "warnings": [],
        }
        return [(f"scan-001-sql_injection", "draft", payload)], info

    monkeypatch.setattr("policyguard_agent.compare.project_cases", fake_project_cases)
    report = compare_project_samples([(item, tmp_path / str(item["archive"])) for item in samples], rounds=1)
    assert calls == ["complex.zip", "concurrency.zip"]
    assert [sub["sample"]["id"] for sub in report["samples"]] == ["complex", "concurrency"]
    assert report["samples"][0]["project"]["findings_total"] == 3
    assert report["samples"][0]["project"]["findings"] == 1
    assert report["samples"][0]["project"]["name"] == "多语言复杂样本"
    assert report["summary"]["cases"] == 2
    assert report["summary"]["static_valid_cases"] == 2
    assert report["summary"]["agent_valid_cases"] == 2
    assert report["summary"]["mode_counts"] == {"engine": 2}
    assert report["summary"]["llm_rounds"] == 0
    assert report["summary"]["source_context_cases"] == 2

    markdown = render_multi_markdown(report)
    assert "# 静态分析 vs 智能体对比（复杂样本 + 高并发样本）" in markdown
    assert "## 总体对比" in markdown
    assert "## 样本 1：多语言复杂样本" in markdown
    assert "## 样本 2：高并发样本" in markdown
    assert "### 总览" in markdown and "### 逐例对比" in markdown
    assert "CVE-2025-0001" in markdown and "CVE-2025-0002" in markdown
    assert "go:3/python:2" in markdown
    assert "跳过不在策略映射 2 条" in markdown
    assert "复杂样本修复摘要" in markdown and "并发样本修复摘要" in markdown
    assert "修复摘要：None" not in markdown
    assert "| 1/3 |" in markdown
    assert "| **合计** |" in markdown


def test_compare_script_loads_agent_env_file(tmp_path):
    import os
    import subprocess
    import sys

    env_file = tmp_path / "agent.env"
    env_file.write_text(
        "PG_AGENT_LLM_BASE_URL=http://127.0.0.1:9/v1\n"
        "PG_AGENT_LLM_MODEL=env-model\n"
        "PG_AGENT_LLM_TIMEOUT_SECONDS=1\n",
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("PG_AGENT_LLM_")
        and key not in {"PG_AGENT_ANALYSIS_MODE", "PG_AGENT_ANALYSIS_ROUNDS", "PG_AGENT_ENV_FILE"}
    }
    env["PG_AGENT_ENV_FILE"] = str(env_file)
    out = tmp_path / "report.json"
    script = Path(__file__).resolve().parents[1] / "scripts" / "compare_static_vs_agent.py"
    proc = subprocess.run(
        [sys.executable, str(script), "--cases", "sql_injection_query.json", "--rounds", "1", "--out", str(out)],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["llm_configured"] is True
    assert report["model"] == "env-model"
    assert report["base_url"] == "http://127.0.0.1:9/v1"
    assert report["results"][0]["agent"]["mode"] == "engine-fallback"


def test_curated_compare_samples_manifest_is_valid():
    samples_dir = Path(__file__).resolve().parents[1] / "examples" / "compare_samples"
    samples = load_sample_manifest(samples_dir)
    assert [item["id"] for item in samples] == ["complex", "concurrency"]
    assert {item["kind"] for item in samples} == {"complex", "concurrency"}
    for item in samples:
        assert item["cve"] and item["repository"] and item["dataset_sample"]
        stats = item["stats"]
        archive = samples_dir / str(item["archive"])
        assert archive.stat().st_size == stats["archive_bytes"]
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == stats["archive_sha256"]
        assert stats["supported_files"] == sum(stats["languages"].values())
    complex_stats = samples[0]["stats"]
    assert len(complex_stats["languages"]) >= 2
    assert len(complex_stats["formats"]) >= 5
    assert "并发" in samples[1]["category"]


def test_compare_payloads_with_unmapped_finding_uses_generic_baseline(monkeypatch):
    for key in ("PG_AGENT_LLM_BASE_URL", "PG_AGENT_LLM_MODEL", "PG_AGENT_ANALYSIS_MODE"):
        monkeypatch.delenv(key, raising=False)
    _, _, base_payload = draft_demo_payload()
    payload = json.loads(json.dumps(base_payload))
    payload["finding"]["vuln_type"] = "buffer_overflow"
    payload["finding"]["finding_id"] = "unmapped-demo-001"
    answer = json.dumps({"explanation": "通用 draft 隔离基线说明"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]):
        report = compare_payloads([("unmapped_demo", "draft", payload)], rounds=1)
    item = report["results"][0]
    assert item["static"]["generation_status"] == "failed"
    assert item["static"]["error"]["code"] == "UNSUPPORTED_VULNERABILITY"
    assert item["static"]["rules"] == 0
    assert item["agent"]["error"] is None
    assert item["agent"]["mode"] == "llm-explanation"
    assert item["agent"]["generic_baseline"] is True
    assert item["agent"]["rules"] == 2
    assert item["agent"]["integrity_passed"] and item["agent"]["conflict_free"]
    assert report["summary"]["cases"] == 1
    assert report["summary"]["static_valid_cases"] == 0
    assert report["summary"]["agent_valid_cases"] == 1
    assert report["summary"]["mode_counts"] == {"llm-explanation": 1}
    assert report["summary"]["generic_baseline_cases"] == 1
    markdown = render_markdown(report)
    assert "unmapped_demo" in markdown
    assert "通用 draft 基线（无策略映射）" in markdown
