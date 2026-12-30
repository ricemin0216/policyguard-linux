"""Unified logging configuration, secret redaction and CLI error handling."""

from __future__ import annotations

import io
import json
import logging

import httpx
import pytest

from policyguard_agent.cli import main
from policyguard_agent.config import AgentConfig
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_agent.logging_setup import configure_logging, redact
from policyguard_agent.mcp_server import McpServer
from policyguard_agent.models import load_defects
from policyguard_agent.orchestrator import Orchestrator
from policyguard_agent.tools import ToolRegistry


def _quiet_logging():
    configure_logging(level="CRITICAL", stream=io.StringIO())


def test_configure_logging_text_and_redaction(monkeypatch):
    monkeypatch.setenv("PG_AGENT_TOKEN", "supersecrettoken123")
    buf = io.StringIO()
    configure_logging(level="INFO", stream=buf, fmt="text")
    try:
        logger = logging.getLogger("policyguard_agent.test_redaction")
        logger.info("token=%s", "supersecrettoken123")
        logger.info("Authorization: Bearer abcdefghijklmnop")
        output = buf.getvalue()
        assert "supersecrettoken123" not in output
        assert "token=***" in output
        assert "Bearer ***" in output
        assert "INFO policyguard_agent.test_redaction:" in output
    finally:
        _quiet_logging()


def test_configure_logging_json_file(tmp_path, monkeypatch):
    monkeypatch.delenv("PG_AGENT_LOG_FILE", raising=False)
    log_path = tmp_path / "nested" / "agent.log"
    configure_logging(level="DEBUG", fmt="json", log_file=log_path, stream=False)
    try:
        logging.getLogger("policyguard_agent.json_test").info("hello %s", "world")
        records = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert records[-1]["level"] == "INFO"
        assert records[-1]["logger"] == "policyguard_agent.json_test"
        assert records[-1]["message"] == "hello world"
        assert "ts" in records[-1]
    finally:
        _quiet_logging()


def test_configure_logging_invalid_level_or_format():
    with pytest.raises(ValueError):
        configure_logging(level="NOPE", stream=False)
    with pytest.raises(ValueError):
        configure_logging(level="INFO", fmt="xml", stream=False)
    _quiet_logging()


def test_redact_helper(monkeypatch):
    monkeypatch.setenv("PG_AGENT_SERVE_TOKEN", "serve-secret-0123456789")
    monkeypatch.setenv("PG_PROXY_TOKEN", "proxy-secret-0123456789")
    text = redact(
        "serve=serve-secret-0123456789 proxy=proxy-secret-0123456789 "
        "Authorization: Bearer abcdefgh12345678"
    )
    assert "serve-secret" not in text and "proxy-secret" not in text
    assert "Bearer ***" in text
    assert redact("plain message") == "plain message"


def test_cli_transport_error_is_concise(monkeypatch, capsys):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    code = main(["health", "--engine", "remote", "--base-url", "http://127.0.0.1:9"])
    assert code == 1
    captured = capsys.readouterr()
    assert "错误" in captured.err
    assert "Traceback" not in captured.err


def test_cli_input_error_is_concise(tmp_path, capsys):
    code = main(
        [
            "run", "--engine", "local", "--project-id", "P",
            "--source", str(tmp_path / "missing.zip"),
            "--defects", str(tmp_path / "missing.json"),
        ]
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "错误" in captured.err and "文件不存在" in captured.err
    assert "Traceback" not in captured.err


def test_cli_unexpected_error_is_concise_unless_debug(monkeypatch, capsys):
    import policyguard_agent.cli as cli_module

    def boom(_path):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli_module, "load_defects", boom)
    args = ["run", "--engine", "local", "--project-id", "P", "--source", "s.zip", "--defects", "d.json"]
    assert main(args) == 1
    err = capsys.readouterr().err
    assert "未预期异常 RuntimeError: boom" in err
    assert "Traceback" not in err

    monkeypatch.setenv("PG_AGENT_DEBUG", "1")
    with pytest.raises(RuntimeError):
        main(args)


def test_orchestrator_logs_run_lifecycle(assets, tmp_path):
    buf = io.StringIO()
    configure_logging(level="INFO", stream=buf)
    try:
        zip_path, defects_path = assets
        defects = load_defects(defects_path)
        config = AgentConfig(
            engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "runs",
            workers=1, poll_initial=0.05, poll_max=0.1, task_timeout=20, retries=0,
        )
        orchestrator = Orchestrator(config, stream=io.StringIO())
        try:
            summary = orchestrator.run("P-LOG", zip_path, defects, run_dir=tmp_path / "run")
        finally:
            orchestrator.close()
        output = buf.getvalue()
        assert "run start project=P-LOG" in output
        assert "run finished project=P-LOG" in output
        assert str(summary.counts) in output
    finally:
        _quiet_logging()


def test_local_api_logs_auth_and_rate_limit(tmp_path):
    buf = io.StringIO()
    configure_logging(level="INFO", stream=buf)
    try:
        config = AgentConfig(
            engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out",
            serve_token="tok-0123456789", http_rate_limit=1,
        )
        server, url, _thread = start_local_api(
            config, host="127.0.0.1", port=0, work_dir=tmp_path / "api", stream=io.StringIO()
        )
        try:
            with httpx.Client(base_url=url, timeout=10.0, trust_env=False) as client:
                assert client.get("/api/v1/tools").status_code == 401
                headers = {"Authorization": "Bearer tok-0123456789"}
                assert client.get("/api/v1/tools", headers=headers).status_code == 200
                assert client.get("/api/v1/tools", headers=headers).status_code == 429
        finally:
            stop_local_api(server)
        output = buf.getvalue()
        assert "unauthorized request" in output
        assert "rate limited" in output
        assert "tok-0123456789" not in output
    finally:
        _quiet_logging()


def test_mcp_server_logs_internal_error(tmp_path):
    buf = io.StringIO()
    configure_logging(level="INFO", stream=buf)
    registry = ToolRegistry(
        AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out"),
        work_dir=tmp_path / "mcp",
    )
    try:
        def boom(*_args, **_kwargs):
            raise RuntimeError("mcp boom")

        registry.call = boom
        out = io.StringIO()
        stdin = io.StringIO(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "pg_health", "arguments": {}},
                }
            )
            + "\n"
        )
        McpServer(registry, stdin=stdin, stdout=out).serve()
        response = json.loads(out.getvalue().splitlines()[-1])
        assert "internal error" in response["error"]["message"]
        assert "RuntimeError: mcp boom" in buf.getvalue()
    finally:
        registry.close()
        _quiet_logging()
