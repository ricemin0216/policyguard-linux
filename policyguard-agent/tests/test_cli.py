"""CLI entrypoint acceptance using the local contract stub."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from policyguard_agent.cli import main


def test_cli_health(stub, capsys):
    assert main(["health", "--base-url", stub]) == 0
    out = capsys.readouterr().out
    assert '"alive": true' in out


def test_cli_run_single_defect(stub, assets, tmp_path):
    zip_path, _ = assets
    defects = tmp_path / "defects_cli.json"
    defects.write_text(json.dumps([{
        "defectId": "D-CLI-001",
        "filePath": "app.py",
        "lineNum": 13,
        "ruleName": "sql_injection",
        "cweId": "CWE-89",
    }]), encoding="utf-8")
    code = main([
        "run", "--engine", "remote", "--base-url", stub,
        "--project-id", "P-CLI", "--source", str(zip_path),
        "--defects", str(defects), "--out", str(tmp_path / "runs"),
        "--workers", "1", "--approval", "strict", "--task-timeout", "3",
        "--poll-initial", "0.05", "--poll-max", "0.1",
    ])
    assert code == 0
    summaries = list((tmp_path / "runs").glob("*/run_summary.json"))
    assert len(summaries) == 1
    data = json.loads(summaries[0].read_text(encoding="utf-8"))
    assert data["counts"]["total"] == 1
    assert data["outcomes"][0]["status"] == "AWAITING_APPROVAL"


def test_cli_demo_package_includes_visual_report(tmp_path, capsys):
    assert main(["demo", "--out", str(tmp_path / "demo")]) == 0
    capsys.readouterr()
    package = tmp_path / "demo" / "run" / "packages" / "D-OK-001"
    html_path = package / "防护报告.html"
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")
    assert "防护分析报告" in html
    assert "stub-demo" in html
    assert "离线 stub 演示包" in html
    pdf_path = package / "防护报告.pdf"
    assert pdf_path.is_file()
    pdf = pdf_path.read_bytes()
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")


def _v2_handoff(project: str, archive_sha: str, job: str, defect_ids: list[str]) -> bytes:
    import io
    import zipfile

    manifest = {
        "format": "cobot-verification-handoff", "schemaVersion": "1.0",
        "projectId": project, "dynamicVerifyJobId": job,
        "sourceArchiveSha256": archive_sha,
        "evidence": [{"defectId": item, "dynamicVerificationTaskId": f"dv-{item}",
                      "path": f"dynamic-verification-evidence/{item}.zip", "sha256": "a" * 64}
                     for item in defect_ids],
    }
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False))
    return stream.getvalue()


def test_cli_v2_batch_flow(stub, assets, tmp_path, capsys):
    zip_path, _ = assets
    archive_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    handoff = tmp_path / "handoff.zip"
    handoff.write_bytes(_v2_handoff("P-CLI-V2", archive_sha, "dv-cli-1", ["D-tp"]))
    defects = tmp_path / "defects_v2.json"
    defects.write_text(json.dumps([
        {"defectId": "D-tp", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection",
         "dynamicVerificationCompleted": True, "dynamicVerificationResult": "TP"},
        {"defectId": "D-fp", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection",
         "dynamicVerificationCompleted": True, "dynamicVerificationResult": "FP"},
    ]), encoding="utf-8")
    base = ["--engine", "remote", "--base-url", stub]
    assert main(["v2", "upload", "--project", "P-CLI-V2", "--source", str(zip_path), "--json", *base]) == 0
    archive = json.loads(capsys.readouterr().out)
    assert archive["sourceArchiveId"].startswith("src-")
    assert main(["v2", "evidence", "--project", "P-CLI-V2", "--archive", archive["sourceArchiveId"],
                 "--handoff", str(handoff), "--json", *base]) == 0
    package = json.loads(capsys.readouterr().out)
    out = tmp_path / "cli_delivery.zip"
    code = main(["v2", "create", "--project", "P-CLI-V2", "--archive", archive["sourceArchiveId"],
                 "--evidence", package["verificationPackageId"], "--job", "dv-cli-1",
                 "--defects", str(defects), "--idempotency-key", "cli-key-1",
                 "--watch", "--interval", "0.05", "--wait-timeout", "5",
                 "--out", str(out), "--json", *base])
    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"]["status"] == "PARTIAL_SUCCESS"
    assert result["packagePath"] == str(out) and out.is_file()
    task_id = result["batch"]["taskId"]
    assert main(["v2", "status", "--task", task_id, "--json", *base]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["status"] == "PARTIAL_SUCCESS"
    again = tmp_path / "again.zip"
    assert main(["v2", "package", "--task", task_id, "--out", str(again), "--json", *base]) == 0
    pkg = json.loads(capsys.readouterr().out)
    assert pkg["taskId"] == task_id and Path(pkg["path"]).is_file()
    hang = tmp_path / "defects_hang.json"
    hang.write_text(json.dumps([
        {"defectId": "D-hang", "filePath": "app.py", "lineNum": 13, "ruleName": "HANG",
         "dynamicVerificationCompleted": True, "dynamicVerificationResult": "TP"},
    ]), encoding="utf-8")
    assert main(["v2", "create", "--project", "P-CLI-V2", "--archive", archive["sourceArchiveId"],
                 "--evidence", package["verificationPackageId"], "--job", "dv-cli-1",
                 "--defects", str(hang), "--idempotency-key", "cli-key-2", "--json", *base]) == 0
    pending = json.loads(capsys.readouterr().out)
    pending_id = pending["batch"]["taskId"]
    assert main(["v2", "cancel", "--task", pending_id, "--json", *base]) == 0
    canceled = json.loads(capsys.readouterr().out)
    assert canceled["status"] == "CANCELED" and canceled["cancellationRequested"] is True
