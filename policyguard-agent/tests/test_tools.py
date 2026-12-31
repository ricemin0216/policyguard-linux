import json
import os
from pathlib import Path

from policyguard_agent.config import AgentConfig
from policyguard_agent.tools import ToolRegistry


def test_plan_binding_writes_fragment_only(stub, tmp_path):
    registry = ToolRegistry(AgentConfig(base_url=stub, engine="remote"), work_dir=tmp_path)
    try:
        result = registry.call(
            "pg_plan_binding",
            {
                "project_id": "P1",
                "target_base_url": "https://demo.internal",
                "routes": {"app.py:11": {"path": "/search", "method": "get"}},
            },
        )
        assert result["ok"] is True
        fragment_path = tmp_path / "bindings_fragment.json"
        assert fragment_path.is_file()
        data = json.loads(fragment_path.read_text(encoding="utf-8"))
        assert data["P1"]["targetBaseUrl"] == "https://demo.internal"
        assert data["P1"]["routes"]["app.py:11"]["method"] == "GET"
        assert "不会修改服务端" in result["data"]["note"]
    finally:
        registry.close()


def test_plan_binding_rejects_bad_target(stub, tmp_path):
    registry = ToolRegistry(AgentConfig(base_url=stub), work_dir=tmp_path)
    try:
        result = registry.call(
            "pg_plan_binding", {"project_id": "P1", "target_base_url": "demo.internal"}
        )
        assert result["ok"] is False
        assert result["error"]["type"] == "ValueError"
    finally:
        registry.close()


def test_pg_advise_calls_openai_compatible_endpoint(monkeypatch, stub, tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    captured = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            captured["path"] = self.path
            captured["auth"] = self.headers.get("Authorization")
            captured["json"] = json.loads(self.rfile.read(length).decode("utf-8"))
            payload = json.dumps(
                {"choices": [{"message": {"content": "审核提示：人工确认模板绑定，不要自动部署。"}}]},
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("PG_AGENT_LLM_BASE_URL", f"http://127.0.0.1:{server.server_address[1]}/v1")
    monkeypatch.setenv("PG_AGENT_LLM_API_KEY", "test-key")
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "env-model")
    registry = ToolRegistry(AgentConfig(base_url=stub), work_dir=tmp_path)
    try:
        result = registry.call(
            "pg_advise", {"summary": {"counts": {"TEMPLATE": 2}}, "model": "override-model"}
        )
        assert result["ok"] is True
        assert result["data"]["note"].startswith("审核提示")
        assert result["data"]["model"] == "override-model"
        assert result["data"]["advisoryOnly"] is True
        assert captured["path"] == "/v1/chat/completions"
        assert captured["auth"] == "Bearer test-key"
        assert captured["json"]["model"] == "override-model"
        assert "TEMPLATE" in captured["json"]["messages"][0]["content"]
    finally:
        registry.close()
        server.shutdown()
        server.server_close()


def test_pg_advise_disabled_and_input_validation(monkeypatch, stub, tmp_path):
    for key in ("PG_AGENT_LLM_BASE_URL", "PG_AGENT_LLM_API_KEY", "PG_AGENT_LLM_MODEL"):
        monkeypatch.delenv(key, raising=False)
    registry = ToolRegistry(AgentConfig(base_url=stub), work_dir=tmp_path)
    try:
        disabled = registry.call("pg_advise", {"summary": {"counts": {}}})
        assert disabled["ok"] is False
        assert "未启用" in disabled["error"]["message"]

        monkeypatch.setenv("PG_AGENT_LLM_BASE_URL", "http://127.0.0.1:1/v1")
        monkeypatch.setenv("PG_AGENT_LLM_MODEL", "env-model")
        monkeypatch.setattr(
            "policyguard_agent.brain.LLMAdvisor.review",
            lambda self, summary: f"reviewed:{summary.get('marker')}",
        )
        run_dir = tmp_path / "run"
        run_dir.mkdir()
        (run_dir / "run_summary.json").write_text(
            json.dumps({"marker": 7, "counts": {"TEMPLATE": 1}}, ensure_ascii=False), encoding="utf-8"
        )
        ok = registry.call("pg_advise", {"run_dir": str(run_dir)})
        assert ok["ok"] is True
        assert ok["data"]["note"] == "reviewed:7"
        assert ok["data"]["model"] == "env-model"

        missing = registry.call("pg_advise", {})
        assert missing["ok"] is False and missing["error"]["type"] == "ValueError"
        both = registry.call("pg_advise", {"summary": {}, "run_dir": str(run_dir)})
        assert both["ok"] is False and both["error"]["type"] == "ValueError"
    finally:
        registry.close()


def test_pg_advise_package_dir_uses_inspect_summary(monkeypatch, stub, tmp_path):
    monkeypatch.setenv("PG_AGENT_LLM_BASE_URL", "http://127.0.0.1:1/v1")
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "env-model")
    seen = {}

    def fake_review(self, summary):
        seen.update(summary)
        return "package review"

    monkeypatch.setattr("policyguard_agent.brain.LLMAdvisor.review", fake_review)
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "配置包清单.json").write_text(
        json.dumps({"files": [{"path": "waf/modsecurity.conf"}]}, ensure_ascii=False), encoding="utf-8"
    )
    (pkg / "防护报告.md").write_text("# 报告\n\n- 目标：demo.internal\n", encoding="utf-8")
    registry = ToolRegistry(AgentConfig(base_url=stub), work_dir=tmp_path)
    try:
        result = registry.call("pg_advise", {"package_dir": str(pkg)})
        assert result["ok"] is True
        assert result["data"]["note"] == "package review"
        assert "package" in seen and "summary" in seen
    finally:
        registry.close()

def _analyze_policy_args():
    return {
        "kind": "finding",
        "scan": {"project_id": "a" * 20, "target_base_url": "https://demo.internal",
                 "target_status": "bound", "input_type": "source_scan"},
        "finding": {"finding_id": "b" * 20, "vuln_type": "xss", "route": "/api/login", "method": "POST"},
        "override": {}, "ttl_hours": 48,
    }


def test_pg_analyze_policy_tool_engine_and_validation(tmp_path, monkeypatch):
    for key in ("PG_AGENT_LLM_BASE_URL", "PG_AGENT_LLM_MODEL", "PG_AGENT_ANALYSIS_MODE", "PG_AGENT_LLM_PROFILES"):
        monkeypatch.delenv(key, raising=False)
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        args = _analyze_policy_args()
        result = registry.call("pg_analyze_policy", args)
        assert result["ok"] is True
        data = result["data"]
        assert data["analysis"]["mode"] == "engine"
        assert [rule["type"] for rule in data["policy"]["rules"]] == ["block_uri", "rasp_hook"]
        assert data["policy"]["ttl_hours"] == 48

        bad = registry.call("pg_analyze_policy", {"kind": "finding"})
        assert bad["ok"] is False and bad["error"]["type"] == "ValueError"
        bad_profile = registry.call("pg_analyze_policy", {**args, "llm_profile": "missing"})
        assert bad_profile["ok"] is False and "llm_profile" in bad_profile["error"]["message"]

        vuln_path = Path(__file__).resolve().parents[1] / "tests" / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"
        vuln = json.loads(vuln_path.read_text(encoding="utf-8"))
        vuln_result = registry.call("pg_analyze_policy", {"kind": "vulnerability", "vuln": vuln})
        assert vuln_result["ok"] is True
        assert vuln_result["data"]["policy"]["policy_id"] == "POL-VULN-2026-0001"

        unsupported = {**args, "finding": {**args["finding"], "vuln_type": "buffer_overflow"}}
        failed = registry.call("pg_analyze_policy", unsupported)
        assert failed["ok"] is False
        assert failed["error"]["type"] == "AnalysisFailure"
        assert failed["error"]["code"] == "UNSUPPORTED_VULNERABILITY"
    finally:
        registry.close()


def test_pg_analyze_policy_tool_with_llm_profile(tmp_path, monkeypatch):
    from test_analysis import _llm_server

    payload = _analyze_policy_args()
    answer = json.dumps({"explanation": "工具解释：针对 /api/login 输出编码。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        base = os.environ["PG_AGENT_LLM_BASE_URL"]
        monkeypatch.setenv("PG_AGENT_LLM_PROFILES", json.dumps({
            "fast": {"base_url": base, "model": "tool-model"},
        }))
        monkeypatch.delenv("PG_AGENT_LLM_BASE_URL", raising=False)
        monkeypatch.delenv("PG_AGENT_LLM_MODEL", raising=False)
        monkeypatch.setenv("PG_AGENT_ANALYSIS_MODE", "auto")
        config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
        registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
        try:
            result = registry.call("pg_analyze_policy", {**payload, "llm_profile": "fast", "rounds": 1})
            assert result["ok"] is True
            analysis = result["data"]["analysis"]
            assert analysis["mode"] == "llm-explanation"
            assert analysis["model"] == "tool-model"
            assert analysis["explanation"] == "工具解释：针对 /api/login 输出编码。"
            assert captured[0]["json"]["model"] == "tool-model"
            assert captured[0]["auth"] is None
        finally:
            registry.close()


def test_pg_analyze_policy_tool_writes_visual_report(tmp_path, monkeypatch):
    from policyguard_agent.tools import PATH_ARG_KEYS

    for key in ("PG_AGENT_LLM_BASE_URL", "PG_AGENT_LLM_MODEL", "PG_AGENT_ANALYSIS_MODE", "PG_AGENT_LLM_PROFILES"):
        monkeypatch.delenv(key, raising=False)
    assert "visual_report_out" in PATH_ARG_KEYS
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        specs = {spec["name"]: spec for spec in registry.specs()}
        properties = specs["pg_analyze_policy"]["inputSchema"]["properties"]
        assert "visual_report_out" in properties

        args = _analyze_policy_args()
        plain = registry.call("pg_analyze_policy", args)
        assert plain["ok"] is True and "visualReport" not in plain["data"]

        out_path = tmp_path / "reports" / "xss.html"
        result = registry.call("pg_analyze_policy", {**args, "visual_report_out": str(out_path)})
        assert result["ok"] is True
        data = result["data"]
        visual = data["visualReport"]
        assert visual["path"] == str(out_path)
        assert visual["filename"] == "防护报告.html"
        html = out_path.read_text(encoding="utf-8")
        assert visual["bytes"] == len(html.encode("utf-8"))
        assert "思考过程" in html and "智能体 · 规则基线" in html
        assert "/api/login" in html
        assert data["analysis"]["thinking"][0]["stage"] == "input"
    finally:
        registry.close()


def test_pg_analyze_policy_tool_writes_native_pdf(tmp_path, monkeypatch):
    from policyguard_agent.tools import PATH_ARG_KEYS

    for key in ("PG_AGENT_LLM_BASE_URL", "PG_AGENT_LLM_MODEL", "PG_AGENT_ANALYSIS_MODE", "PG_AGENT_LLM_PROFILES"):
        monkeypatch.delenv(key, raising=False)
    assert "pdf_report_out" in PATH_ARG_KEYS
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        specs = {spec["name"]: spec for spec in registry.specs()}
        spec = specs["pg_analyze_policy"]
        assert "pdf_report_out" in spec["inputSchema"]["properties"]
        assert "pdf_report_out" in spec["description"]
        args = _analyze_policy_args()
        out_path = tmp_path / "reports" / "xss.pdf"
        result = registry.call("pg_analyze_policy", {**args, "pdf_report_out": str(out_path)})
        assert result["ok"] is True
        data = result["data"]
        pdf = data["visualReportPdf"]
        assert pdf["path"] == str(out_path)
        assert pdf["filename"] == "防护报告.pdf"
        assert pdf["mediaType"] == "application/pdf"
        content = out_path.read_bytes()
        assert content.startswith(b"%PDF-")
        assert pdf["bytes"] == len(content)
        assert "visualReport" not in data
    finally:
        registry.close()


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


def test_v2_tools_flow_with_stub(stub, assets, tmp_path):
    import hashlib

    zip_path, _ = assets
    archive_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    handoff = tmp_path / "handoff.zip"
    handoff.write_bytes(_v2_handoff("P-MCP-V2", archive_sha, "dv-mcp-1", ["D-tp"]))
    defects = [
        {"defectId": "D-tp", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection",
         "dynamicVerificationCompleted": True, "dynamicVerificationResult": "TP"},
        {"defectId": "D-fp", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection",
         "dynamicVerificationCompleted": True, "dynamicVerificationResult": "FP"},
    ]
    config = AgentConfig(base_url=stub, engine="remote")
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        names = {spec["name"] for spec in registry.specs()}
        assert {"pg_v2_batch", "pg_v2_batch_status", "pg_v2_cancel_batch"} <= names
        out = tmp_path / "delivery.zip"
        result = registry.call("pg_v2_batch", {
            "project_id": "P-MCP-V2", "source_zip": str(zip_path), "handoff_zip": str(handoff),
            "defects": defects, "idempotency_key": "mcp-key-1", "wait": True,
            "timeout_seconds": 5, "package_out": str(out),
        })
        assert result["ok"] is True, result
        data = result["data"]
        assert data["status"]["status"] == "PARTIAL_SUCCESS"
        assert data["packagePath"] == str(out) and out.is_file()
        task_id = data["batch"]["taskId"]
        status = registry.call("pg_v2_batch_status", {"task_id": task_id})
        assert status["ok"] is True and status["data"]["status"] == "PARTIAL_SUCCESS"
        conflict = registry.call("pg_v2_cancel_batch", {"task_id": task_id})
        assert conflict["ok"] is False and conflict["error"]["status"] == 409
        pending = registry.call("pg_v2_batch", {
            "project_id": "P-MCP-V2", "source_zip": str(zip_path), "handoff_zip": str(handoff),
            "defects": [defects[0]], "idempotency_key": "mcp-key-2", "wait": False,
        })
        assert pending["ok"] is True and pending["data"]["batch"]["status"] == "PENDING"
        canceled = registry.call("pg_v2_cancel_batch", {"task_id": pending["data"]["batch"]["taskId"]})
        assert canceled["ok"] is True and canceled["data"]["status"] == "CANCELED"
    finally:
        registry.close()
