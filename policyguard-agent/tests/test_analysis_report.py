"""Agent-side analysis report: PPT-style visual HTML and CLI text thinking rendering."""

from __future__ import annotations

import json
from pathlib import Path

from policyguard_agent.analysis import analyze_policy
from policyguard_agent.analysis_report import analysis_item, analysis_visual_report, render_analysis_text
from policyguard_agent.cli import main

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "tests" / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"


def _vuln() -> dict:
    return json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))


def _finding_payload() -> dict:
    from test_analysis import _draft_payload

    payload = _draft_payload()
    payload["source_context"] = {
        "file": "app.py", "line": 7, "start_line": 5, "end_line": 8,
        "code": "   5: def login():\n   6:     user = request.json\n   7:     db.execute(user)\n   8:     return ok",
    }
    payload["finding"] = {
        **payload["finding"],
        "related_locations": [{"role": "sql_sink", "file": "app.py", "line": 8}],
    }
    return payload


def test_analysis_visual_report_vulnerability_engine_mode():
    payload = {"kind": "vulnerability", "vuln": _vuln()}
    result = analyze_policy(payload)
    html = analysis_visual_report(payload, result)
    assert html.lstrip().lower().startswith("<!doctype html>")
    for needle in (
        "防护分析报告", "策略分析", "VULN-2026-0001", "POL-VULN-2026-0001",
        "思考过程", "Harness 编排 4 步", "智能体 · 规则基线", "规则基线（未调用 LLM）",
        "未附带源码上下文", "单条策略分析结果", "打印 / 导出 PDF", "Agent 原生生成的 PDF",
    ):
        assert needle in html, needle


def test_analysis_pdf_native_output():
    from policyguard_agent.analysis_report import analysis_pdf

    payload = {"kind": "vulnerability", "vuln": _vuln()}
    result = analyze_policy(payload)
    content = analysis_pdf(payload, result)
    assert content.startswith(b"%PDF-")
    assert content.rstrip().endswith(b"%%EOF")
    assert len(content) > 8000

    finding_payload = _finding_payload()
    finding_result = analyze_policy(finding_payload)
    finding_pdf = analysis_pdf(finding_payload, finding_result)
    assert finding_pdf.startswith(b"%PDF-")
    assert len(finding_pdf) > 8000


def test_analysis_visual_report_finding_with_source_context():
    payload = _finding_payload()
    result = analyze_policy(payload)
    item, project_name = analysis_item(payload, result)
    assert project_name == "app.py:7"
    assert item["generation_status"] == "success" and item["deployable"] is True
    assert item["validation"]["integrity_passed"] is True
    assert set(item["rendered"]) == {"abstract", "modsecurity", "openrasp", "apisix"}
    analysis = item["strategy_analysis"]
    assert analysis["engine"] == "agent" and analysis["used"] is True
    assert analysis["mode"] == "engine"
    assert [step["stage"] for step in analysis["thinking"]] == ["input", "facts", "baseline", "decide"]
    assert all(step["actor"] == "harness" for step in analysis["thinking"])
    assert item["finding"]["source_context"]["code"].startswith("5:")

    html = analysis_visual_report(payload, result)
    for needle in (
        "app.py:7", "sql_injection", "命中行", "sink-tag", "行 5-8", "db.execute(user)",
        "sql_sink", "思考过程", "智能体 · 规则基线",
    ):
        assert needle in html, needle


def test_analysis_item_template_when_target_missing():
    payload = _finding_payload()
    payload["scan"] = {**payload["scan"], "target_base_url": "", "target_status": "placeholder"}
    result = analyze_policy(payload)
    item, _ = analysis_item(payload, result)
    assert item["generation_status"] == "template"
    assert item["missing_fields"] == ["target_base_url"]
    assert item["deployable"] is False
    assert item["strategy_analysis"]["mode"] == "engine"
    html = analysis_visual_report(payload, result)
    assert "待绑定" in html and "思考过程" in html


def test_analysis_report_with_llm_generic_baseline(monkeypatch):
    from test_analysis import _draft_payload, _llm_server

    payload = _draft_payload()
    payload["finding"] = {**payload["finding"], "vuln_type": "integer_overflow"}
    answer = json.dumps({"explanation": "该类型无专门映射，使用通用 draft 隔离基线。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        result = analyze_policy(payload)
    assert result["analysis"]["mode"] == "llm-explanation"
    assert result["analysis"]["generic_baseline"] is True
    assert len(captured) == 1

    text = render_analysis_text(result)
    assert "基线类型：通用 draft" in text
    assert "分析模式：LLM 解释（策略沿用基线）（llm-explanation）" in text
    assert "策略解释：该类型无专门映射" in text
    assert "思考过程（Harness 编排 6 步 · 智能体推理 1 步）：" in text
    assert "[Harness] 生成通用 draft 隔离基线" in text
    assert "[智能体] 第 1 轮 · 模型 test-model" in text

    html = analysis_visual_report(payload, result)
    assert "通用 draft" in html and "无专门映射" in html
    assert "智能体 · LLM 解释" in html
    assert "该类型无专门映射" in html


def test_render_analysis_text_and_report_with_llm_proposal(monkeypatch):
    from test_analysis import _confirmed_payload, _llm_server, _proposal

    payload = _confirmed_payload()
    proposal = _proposal(analyze_policy(payload)["policy"], "智能体复核：优先阻断该接口")
    answer = json.dumps(
        {"explanation": "提案说明：采用更窄条件并保留 RASP 兜底。", "policy": proposal}, ensure_ascii=False
    )
    with _llm_server(monkeypatch, [answer]) as captured:
        result = analyze_policy({**payload, "rounds": 1})
    assert result["analysis"]["mode"] == "llm"
    assert len(captured) == 1

    text = render_analysis_text(result)
    assert "分析模式：LLM 策略提案（llm）" in text
    assert "策略来源：LLM 提案（llm-proposal）" in text
    assert "模型：test-model" in text
    assert "多轮结果：1 轮 / 有效 1 轮 / 一致 1 轮 / 稳定" in text
    assert "策略解释：提案说明：采用更窄条件并保留 RASP 兜底。" in text
    assert "[智能体] 第 1 轮 · 模型 test-model" in text
    assert "推理节选" not in text  # proposals return output, not separate reasoning
    assert "输出节选" in text

    html = analysis_visual_report(payload, result)
    assert "智能体 · LLM 提案" in html
    assert "提案说明：采用更窄条件并保留 RASP 兜底。" in html
    assert "第 1 轮 · 模型 test-model" in html


def test_cli_analyze_vuln_writes_json_and_visual_html(tmp_path, capsys):
    out = tmp_path / "analysis.json"
    assert main(["analyze", "--vuln", str(VULN_SAMPLE), "--out", str(out)]) == 0
    stdout = capsys.readouterr().out
    html_path = out.with_suffix(".html")
    pdf_path = out.with_suffix(".pdf")
    assert "策略编号：POL-VULN-2026-0001 规则数：5" in stdout
    assert "分析模式：规则基线（未调用 LLM）（engine）" in stdout
    assert "思考过程（Harness 编排 4 步 · 智能体推理 0 步）：" in stdout
    assert "1. [Harness] 接收分析请求" in stdout
    assert f"可视化报告：{html_path}" in stdout
    assert f"PDF 报告：{pdf_path}" in stdout
    assert f"结果已写入：{out}" in stdout
    output = json.loads(out.read_text(encoding="utf-8"))
    assert output["visualReportPath"] == str(html_path)
    assert output["visualReportPdfPath"] == str(pdf_path)
    assert set(output) == {"policy", "analysis", "visualReportPath", "visualReportPdfPath"}
    assert output["analysis"]["mode"] == "engine"
    html = html_path.read_text(encoding="utf-8")
    assert "思考过程" in html and "智能体 · 规则基线" in html and "POL-VULN-2026-0001" in html
    pdf = pdf_path.read_bytes()
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")


def test_cli_analyze_finding_input_with_source_context_and_json(tmp_path, capsys):
    from test_analysis import _draft_payload

    payload = _draft_payload()
    input_path = tmp_path / "request.json"
    input_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    context_path = tmp_path / "snippet.txt"
    context_path.write_text("   6: user = request.json\n   7: db.execute(user)\n", encoding="utf-8")
    visual = tmp_path / "report" / "custom.html"
    assert main([
        "analyze", "--input", str(input_path), "--source-context", str(context_path),
        "--ttl-hours", "48", "--visual-report-out", str(visual), "--json",
    ]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["analysis"]["mode"] == "engine"
    assert output["policy"]["ttl_hours"] == 48
    assert output["visualReportPath"] == str(visual)
    pdf_path = visual.with_suffix(".pdf")
    assert output["visualReportPdfPath"] == str(pdf_path)
    html = visual.read_text(encoding="utf-8")
    assert "db.execute(user)" in html and "命中行" in html and "思考过程" in html
    assert pdf_path.read_bytes().startswith(b"%PDF-")


def test_cli_analyze_default_visual_report_and_no_visual_flag(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["analyze", "--vuln", str(VULN_SAMPLE), "--no-visual-report", "--no-pdf-report"]) == 0
    stdout = capsys.readouterr().out
    assert "可视化报告：" not in stdout and "PDF 报告：" not in stdout
    assert not (tmp_path / "exports").exists()

    assert main(["analyze", "--vuln", str(VULN_SAMPLE), "--no-visual-report"]) == 0
    stdout = capsys.readouterr().out
    default_pdf = tmp_path / "exports" / "防护报告.pdf"
    assert default_pdf.is_file() and default_pdf.read_bytes().startswith(b"%PDF-")
    assert "可视化报告：" not in stdout
    assert f"PDF 报告：{Path('exports') / '防护报告.pdf'}" in stdout
    assert not (tmp_path / "exports" / "防护报告.html").exists()

    assert main(["analyze", "--vuln", str(VULN_SAMPLE)]) == 0
    stdout = capsys.readouterr().out
    default_html = tmp_path / "exports" / "防护报告.html"
    assert default_html.is_file()
    assert default_pdf.is_file()
    assert f"可视化报告：{Path('exports') / '防护报告.html'}" in stdout
    assert f"PDF 报告：{Path('exports') / '防护报告.pdf'}" in stdout
    assert "思考过程" in default_html.read_text(encoding="utf-8")


def test_cli_analyze_custom_pdf_path_and_no_pdf_flag(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "out" / "vuln-report.pdf"
    assert main([
        "analyze", "--vuln", str(VULN_SAMPLE), "--pdf-report-out", str(custom), "--no-visual-report",
    ]) == 0
    stdout = capsys.readouterr().out
    assert f"PDF 报告：{custom}" in stdout
    assert custom.is_file() and custom.read_bytes().startswith(b"%PDF-")
    assert not (tmp_path / "exports").exists()

    out = tmp_path / "only.json"
    assert main(["analyze", "--vuln", str(VULN_SAMPLE), "--out", str(out), "--no-pdf-report"]) == 0
    output = json.loads(out.read_text(encoding="utf-8"))
    assert "visualReportPdfPath" not in output
    assert output["visualReportPath"] == str(out.with_suffix(".html"))
    assert not out.with_suffix(".pdf").exists()


def test_cli_analyze_errors(tmp_path, capsys):
    from test_analysis import _draft_payload

    assert main(["analyze"]) == 1
    assert "请提供 --input 或 --vuln" in capsys.readouterr().err

    both = tmp_path / "request.json"
    both.write_text("{}", encoding="utf-8")
    assert main(["analyze", "--input", str(both), "--vuln", str(VULN_SAMPLE)]) == 1
    assert "请提供 --input 或 --vuln" in capsys.readouterr().err

    not_object = tmp_path / "bad.json"
    not_object.write_text("[1, 2]", encoding="utf-8")
    assert main(["analyze", "--input", str(not_object)]) == 1
    assert "必须是对象" in capsys.readouterr().err

    payload = _draft_payload()
    payload["finding"] = {**payload["finding"], "vuln_type": "integer_overflow"}
    unsupported = tmp_path / "unsupported.json"
    unsupported.write_text(json.dumps(payload), encoding="utf-8")
    assert main(["analyze", "--input", str(unsupported), "--no-visual-report", "--no-pdf-report"]) == 1
    err = capsys.readouterr().err
    assert "分析失败：UNSUPPORTED_VULNERABILITY" in err
