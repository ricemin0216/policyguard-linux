"""Minimal MCP stdio server (JSON-RPC 2.0, newline-delimited) for PolicyGuard.

No third-party MCP SDK is required. Enable it in any harness that supports MCP
stdio, or use the built-in `pg-agent run` orchestrator.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .config import AgentConfig
from .logging_setup import configure_logging
from .tools import ToolRegistry
from .type_aliases import JsonDict

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = "2024-11-05"


def _result_payload(request_id: object, result: JsonDict) -> JsonDict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error_payload(request_id: object, code: int, message: str) -> JsonDict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


class McpServer:
    def __init__(self, registry: ToolRegistry, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        self.registry = registry
        self.stdin: TextIO = stdin or sys.stdin
        self.stdout: TextIO = stdout or sys.stdout

    # ---------------------------------------------------------------- io
    def send(self, payload: JsonDict) -> None:
        self.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self.stdout.flush()

    def error(self, request_id: object, code: int, message: str) -> None:
        self.send(_error_payload(request_id, code, message))

    # ------------------------------------------------------------ dispatch
    def handle(self, message: object) -> None:
        payload = self._handle_message(message)
        if payload is not None:
            self.send(payload)

    def _handle_message(self, message: object) -> JsonDict | None:
        if not isinstance(message, dict):
            return _error_payload(None, -32600, "invalid request")
        method = message.get("method")
        request_id = message.get("id")
        is_notification = "id" not in message
        if method == "initialize":
            return _result_payload(
                request_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "policyguard-agent", "version": __version__},
                    "instructions": (
                        "PolicyGuard 工具服务：上传源码 ZIP、批量编排(pg_run)、逐缺陷创建任务、轮询状态、下载并检查交付包、"
                        "本地静态扫描(pg_scan_source)、策略生成/校验/渲染(pg_generate_policy/pg_validate_policy/pg_render_policy)、"
                        "运行监控与报告(pg_monitor/pg_runs/pg_run_report)，"
                        "可用 pg_advise 调用可选 OpenAI 兼容 LLM 审核运行摘要/交付包。"
                        "只生成临时防护配置，不自动部署；TEMPLATE 表示缺少 targetBaseUrl/targetPath。"
                    ),
                },
            )
        if method in ("notifications/initialized", "initialized", "notifications/cancelled"):
            return None
        if method == "ping":
            return _result_payload(request_id, {})
        if method == "tools/list":
            return _result_payload(request_id, {"tools": self.registry.specs()})
        if method == "tools/call":
            params = message.get("params") or {}
            name = params.get("name")
            arguments = params.get("arguments") or {}
            if not name:
                return _error_payload(request_id, -32602, "missing tool name")
            result = self.registry.call(name, arguments)
            return _result_payload(
                request_id,
                {
                    "content": [
                        {"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}
                    ],
                    "structuredContent": result,
                    "isError": not result.get("ok", False),
                },
            )
        if method in ("resources/list", "prompts/list"):
            key = "resources" if method == "resources/list" else "prompts"
            return _result_payload(request_id, {key: []})
        if is_notification:
            return None
        return _error_payload(request_id, -32601, f"method not found: {method}")

    def serve(self) -> None:
        for line in self.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                self.error(None, -32700, "parse error")
                continue
            try:
                self.handle(message)
            except Exception as exc:  # keep the server alive
                logger.exception("policyguard-agent mcp request failed")
                request_id = message.get("id") if isinstance(message, dict) else None
                if request_id is not None:
                    self.error(request_id, -32603, f"internal error: {exc}")


def process_message(registry: ToolRegistry, message: object) -> JsonDict | None:
    """Handle one JSON-RPC message without stdio; returns the response or None for notifications."""
    try:
        return McpServer(registry)._handle_message(message)
    except Exception as exc:  # keep HTTP requests isolated
        logger.exception("policyguard-agent mcp request failed")
        request_id = message.get("id") if isinstance(message, dict) else None
        if request_id is None:
            return None
        return _error_payload(request_id, -32603, f"internal error: {exc}")


def run_stdio(config: AgentConfig | None = None, work_dir: str | Path | None = None) -> None:
    configure_logging()
    config = config or AgentConfig.from_env()
    work_dir = work_dir or os.environ.get("PG_AGENT_MCP_DIR", "pg_agent_mcp")
    registry = ToolRegistry(config, work_dir=work_dir)
    try:
        McpServer(registry).serve()
    finally:
        registry.close()
