"""In-process local engine backend (engine=local): no PolicyGuard service, no gateway, no token."""

from __future__ import annotations

import json
from pathlib import Path

from policyguard_agent.cli import main
from policyguard_agent.client import PolicyGuardClient, build_client
from policyguard_agent.config import AgentConfig
from policyguard_agent.demo import build_demo_assets
from policyguard_agent.local_engine import LocalEngineClient
from policyguard_agent.models import load_defects
from policyguard_agent.orchestrator import Orchestrator
from policyguard_agent.package import inspect_package, summary_text
from policyguard_agent.tools import ToolRegistry
from policyguard_engine import ENGINE_VERSION
from policyguard_engine.paths import engine_root

PUBLIC_METHODS = ("health", "upload_project", "create_task", "task_status", "task_progress",
                  "project_progress", "download_package", "cancel_task",
                  "v2_upload_project", "v2_upload_verification_package", "v2_create_batch",
                  "v2_batch_status", "v2_batch_package", "v2_cancel_batch")


def _local_config(tmp_path, **overrides):
    values = dict(
        engine="local",
        engine_data_dir=tmp_path / "engine",
        workers=2,
        poll_initial=0.05,
        poll_max=0.2,
        task_timeout=20.0,
        retries=1,
        approval="strict",
        output_dir=tmp_path / "runs",
    )
    values.update(overrides)
    return AgentConfig(**values)


def test_vendored_engine_assets_and_version():
    assert ENGINE_VERSION == "0.5.7"
    root = engine_root()
    assert (root / "assets" / "rules" / "scanning.yml").is_file()
    assert (root / "assets" / "cacert.pem").is_file()
    assert (root / "assets" / "third-party" / "NOTICE.txt").is_file()


def test_local_client_contract_matches_remote_client():
    for name in PUBLIC_METHODS:
        assert callable(getattr(PolicyGuardClient, name))
        assert callable(getattr(LocalEngineClient, name))
    config = AgentConfig(engine="local")
    assert isinstance(build_client(config), LocalEngineClient)
    assert isinstance(build_client(AgentConfig(engine="remote")), PolicyGuardClient)
    assert isinstance(build_client(AgentConfig()), LocalEngineClient)


def test_local_engine_run_demo_end_to_end(assets, tmp_path):
    zip_path, defects_path = assets
    defects = load_defects(defects_path)
    orchestrator = Orchestrator(_local_config(tmp_path))
    try:
        summary = orchestrator.run("P-LOCAL", zip_path, defects, run_dir=tmp_path / "run")
    finally:
        orchestrator.close()

    by_id = {item.defect.defect_id: item for item in summary.outcomes}
    assert summary.counts == {
        "TEMPLATE": 4, "FAILED": 1, "total": 5, "reused": 0,
    }
    for defect_id in ("D-OK-001", "D-OK-002", "D-TEMPLATE-003", "D-FLAKY-005"):
        assert by_id[defect_id].status == "TEMPLATE"
        assert by_id[defect_id].generation_status == "TEMPLATE"
        assert by_id[defect_id].missing_fields == ["targetBaseUrl"]
    assert by_id["D-UNSUPPORTED-004"].status == "FAILED"
    assert by_id["D-UNSUPPORTED-004"].error_kind == "permanent"

    package = Path(summary.run_dir) / "packages" / "D-OK-001"
    assert (package / "防护报告.md").is_file()
    assert (package / "配置包清单.json").is_file()
    assert (package / "防护策略.json").is_file()
    assert (package / "临时防护配置使用说明.txt").is_file()
    assert summary.config["engine"] == "local"
    assert Path(summary.run_dir, "run_summary.json").is_file()


def test_local_engine_package_includes_thinking_visual_report(assets, tmp_path):
    zip_path, defects_path = assets
    defects = load_defects(defects_path)
    orchestrator = Orchestrator(_local_config(tmp_path))
    try:
        summary = orchestrator.run("P-VISUAL", zip_path, defects, run_dir=tmp_path / "run")
    finally:
        orchestrator.close()
    outcome = {item.defect.defect_id: item for item in summary.outcomes}["D-OK-001"]
    package = Path(outcome.package_dir)
    visual_html = package / "防护报告.html"
    assert visual_html.is_file()
    assert outcome.to_dict()["visualReportPath"] == str(visual_html)
    html = visual_html.read_text(encoding="utf-8")
    assert "防护分析报告" in html
    assert "思考过程" in html and "智能体 · 规则基线" in html
    visual_pdf = package / "防护报告.pdf"
    assert visual_pdf.is_file()
    pdf_bytes = visual_pdf.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    assert pdf_bytes.rstrip().endswith(b"%%EOF")
    assert outcome.to_dict()["visualReportPdfPath"] == str(visual_pdf)
    summary_json = json.loads((Path(summary.run_dir) / "run_summary.json").read_text(encoding="utf-8"))
    entry = next(item for item in summary_json["outcomes"] if item["defectId"] == "D-OK-001")
    assert entry["visualReportPdfPath"] == str(visual_pdf)
    report = (package / "防护报告.md").read_text(encoding="utf-8")
    assert "思考过程（Harness 编排 + 智能体推理）" in report
    assert "1. [Harness] 接收分析请求" in report
    assert "规则基线" in report
    info = inspect_package(package)
    assert info["visualReportPath"] == str(visual_html)
    assert info["visualReportPdfPath"] == str(visual_pdf)
    text = summary_text(info)
    assert "可视化报告" in text and "PDF 报告" in text and "防护报告.pdf" in text
    run_summary = (Path(summary.run_dir) / "run_summary.md").read_text(encoding="utf-8")
    assert "可视化报告" in run_summary and "防护报告.html" in run_summary
    assert "原生 PDF 报告" in run_summary and "防护报告.pdf" in run_summary


def test_local_engine_with_bindings_stops_at_approval_gate(assets, tmp_path):
    zip_path, defects_path = assets
    defects = load_defects(defects_path)
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    (engine_dir / "bindings.json").write_text(
        json.dumps(
            {
                "P-BOUND": {
                    "targetBaseUrl": "https://demo.internal",
                    "routes": {"app.py:13": {"path": "/search", "method": "GET"}},
                }
            }
        ),
        encoding="utf-8",
    )
    orchestrator = Orchestrator(_local_config(tmp_path, workers=1, retries=0))
    try:
        summary = orchestrator.run("P-BOUND", zip_path, [defects[0]], run_dir=tmp_path / "run")
    finally:
        orchestrator.close()
    outcome = summary.outcomes[0]
    assert outcome.status == "AWAITING_APPROVAL"
    assert outcome.deployable is True
    assert outcome.approval_required is True
    package = Path(outcome.package_dir)
    assert (package / "waf" / "modsecurity.conf").is_file()
    assert (package / "gateway" / "apisix.json").is_file()


def test_local_engine_reuse_is_idempotent(assets, tmp_path):
    zip_path, defects_path = assets
    defects = load_defects(defects_path)
    config = _local_config(tmp_path)
    first = Orchestrator(config)
    try:
        one = first.run("P-REUSE", zip_path, defects, run_dir=tmp_path / "run")
    finally:
        first.close()
    second = Orchestrator(config)
    try:
        two = second.run("P-REUSE", zip_path, defects, run_dir=tmp_path / "run")
    finally:
        second.close()
    assert one.counts["TEMPLATE"] == 4 and one.counts["FAILED"] == 1
    assert two.counts["reused"] == 4
    assert two.counts["FAILED"] == 1


def test_cli_local_health_and_run(assets, tmp_path, capsys):
    assert main(["health", "--engine", "local", "--engine-data", str(tmp_path / "engine")]) == 0
    health = json.loads(capsys.readouterr().out)
    assert health["alive"] is True
    assert health["engine"] == "local"
    assert health["engineVersion"] == "0.5.7"

    zip_path, defects_path = assets
    code = main(
        [
            "run", "--engine", "local", "--engine-data", str(tmp_path / "engine"),
            "--project-id", "P-CLI", "--source", str(zip_path), "--defects", str(defects_path),
            "--out", str(tmp_path / "runs"), "--workers", "2", "--task-timeout", "20",
            "--poll-initial", "0.05", "--poll-max", "0.1", "--approval", "strict",
        ]
    )
    # The demo set contains one unsupported defect -> FAILED, so the CLI exits 2 by contract.
    assert code == 2
    summaries = list((tmp_path / "runs").glob("*/run_summary.json"))
    assert len(summaries) == 1
    data = json.loads(summaries[0].read_text(encoding="utf-8"))
    assert data["counts"]["total"] == 5
    assert data["counts"]["TEMPLATE"] == 4
    assert data["counts"]["FAILED"] == 1
    assert data["baseUrl"] == "local://engine"
    assert data["config"]["engine"] == "local"


def test_cli_default_engine_is_local(assets, tmp_path, capsys):
    assert main(["health", "--engine-data", str(tmp_path / "engine")]) == 0
    health = json.loads(capsys.readouterr().out)
    assert health["alive"] is True
    assert health["engine"] == "local"

    zip_path, defects_path = assets
    code = main(
        [
            "run", "--engine-data", str(tmp_path / "engine"),
            "--project-id", "P-CLI-DEFAULT", "--source", str(zip_path), "--defects", str(defects_path),
            "--out", str(tmp_path / "runs"), "--workers", "2", "--task-timeout", "20",
            "--poll-initial", "0.05", "--poll-max", "0.1", "--approval", "strict",
        ]
    )
    assert code == 2
    summaries = list((tmp_path / "runs").glob("*/run_summary.json"))
    assert len(summaries) == 1
    data = json.loads(summaries[0].read_text(encoding="utf-8"))
    assert data["baseUrl"] == "local://engine"
    assert data["config"]["engine"] == "local"
    assert data["counts"]["total"] == 5


def test_local_engine_mcp_tools_without_service(tmp_path):
    config = _local_config(tmp_path)
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    zip_path, _ = build_demo_assets(tmp_path / "assets")
    try:
        health = registry.call("pg_health", {})
        assert health["ok"] is True and health["data"]["engine"] == "local"
        upload = registry.call(
            "pg_upload_project", {"project_id": "PM", "zip_path": str(zip_path)}
        )
        assert upload["ok"] is True and upload["data"]["projectId"] == "PM"
        created = registry.call(
            "pg_create_task",
            {
                "project_id": "PM",
                "defect": {
                    "defectId": "D1", "filePath": "app.py", "lineNum": 13,
                    "ruleName": "sql_injection", "cweId": "CWE-89",
                },
            },
        )
        assert created["ok"] is True
        task_id = created["data"]["taskId"]
        status = None
        for _ in range(200):
            status = registry.call("pg_task_status", {"task_id": task_id})
            if status["data"]["status"] in ("SUCCESS", "FAILED", "CANCELED"):
                break
            import time

            time.sleep(0.05)
        assert status["data"]["status"] == "SUCCESS"
        downloaded = registry.call("pg_download_package", {"task_id": task_id, "dest_dir": str(tmp_path / "pkg")})
        assert downloaded["ok"] is True
        assert downloaded["data"]["package"]["fileCount"] >= 1
        binding = registry.call(
            "pg_plan_binding",
            {"project_id": "PM", "target_base_url": "https://demo.internal", "out_path": str(tmp_path / "frag.json")},
        )
        assert binding["ok"] is True
        assert "bindings.json" in binding["data"]["note"]
    finally:
        registry.close()



def _v2_zip(entries):
    import io
    import zipfile
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return stream.getvalue()


def _v2_bundle(task_id, verdict="TP"):
    import hashlib
    import json

    data = json.dumps({"schema": "investigation-result-v1", "task_id": task_id, "verdict": verdict}).encode("utf-8")
    manifest = {"format": "sast-evidence-bundle-v2", "entries": {"result": "result.json"},
                "files": {"result.json": {"size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}}}
    return _v2_zip([("session/manifest.json", json.dumps(manifest).encode("utf-8")),
                    ("session/result.json", data)])


def _v2_handoff(project_id, archive_sha, job_id, evidence):
    import hashlib
    import json

    manifest = {"format": "cobot-verification-handoff", "schemaVersion": "1.0", "projectId": project_id,
                "dynamicVerifyJobId": job_id, "sourceArchiveSha256": archive_sha, "evidence": []}
    entries = []
    for index, (defect_id, task_id, payload) in enumerate(evidence, 1):
        path = f"dynamic-verification-evidence/evidence-{index}.zip"
        entries.append((path, payload))
        manifest["evidence"].append({"defectId": defect_id, "dynamicVerificationTaskId": task_id,
                                     "path": path, "sha256": hashlib.sha256(payload).hexdigest()})
    return _v2_zip([("manifest.json", json.dumps(manifest).encode("utf-8"))] + entries)


def test_local_engine_v2_batch_flow(tmp_path):
    import hashlib
    import time
    import zipfile

    zip_path, _ = build_demo_assets(tmp_path / "assets")
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out",
                         workers=2, poll_initial=0.05, poll_max=0.1, task_timeout=20, retries=0)
    client = LocalEngineClient(config)
    try:
        archive = client.v2_upload_project("P-v2", zip_path)
        assert archive["sourceArchiveId"].startswith("src-")
        assert archive["sha256"] == hashlib.sha256(zip_path.read_bytes()).hexdigest()
        handoff = tmp_path / "handoff.zip"
        handoff.write_bytes(_v2_handoff("P-v2", archive["sha256"], "dv-job", [
            ("D-tp", "dv-1", _v2_bundle("dv-1", "TP")),
            ("D-fp", "dv-2", _v2_bundle("dv-2", "FP")),
        ]))
        package = client.v2_upload_verification_package("P-v2", archive["sourceArchiveId"], handoff)
        assert package["dynamicVerifyJobId"] == "dv-job" and package["evidenceCount"] == 2
        payload = {
            "sourceArchiveId": archive["sourceArchiveId"],
            "verificationPackageId": package["verificationPackageId"],
            "dynamicVerifyJobId": "dv-job",
            "defects": [
                {"defectId": "D-tp", "filePath": "app.py", "lineNum": 12, "ruleName": "SQL注入",
                 "dynamicVerificationCompleted": True, "dynamicVerificationResult": "TP",
                 "dynamicVerificationTaskId": "dv-1"},
                {"defectId": "D-fp", "filePath": "app.py", "lineNum": 12, "ruleName": "SQL注入",
                 "dynamicVerificationCompleted": True, "dynamicVerificationResult": "FP"},
            ],
        }
        created = client.v2_create_batch("P-v2", payload, "key-1")
        assert created["status"] == "PENDING"
        deadline = time.monotonic() + 15
        status = client.v2_batch_status(created["taskId"])
        while status["status"] in {"PENDING", "RUNNING"} and time.monotonic() < deadline:
            time.sleep(0.05)
            status = client.v2_batch_status(created["taskId"])
        assert status["status"] == "PARTIAL_SUCCESS", status
        assert status["data"]["progress"]["succeeded"] == 1
        assert status["data"]["progress"]["skipped"] == 1
        dest = client.v2_batch_package(created["taskId"], tmp_path / "delivery.zip")
        with zipfile.ZipFile(dest) as delivery:
            manifest = json.loads(delivery.read("manifest.json"))
            assert manifest["format"] == "cobot-temp-protection-delivery"
            assert any(name.startswith("policies/") for name in delivery.namelist())
    finally:
        client.close()
