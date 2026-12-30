"""CLI entrypoint acceptance using the local contract stub."""

from __future__ import annotations

import json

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
