"""Command line entry point for the PolicyGuard agent."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
import traceback
from pathlib import Path
from typing import Any, cast

from policyguard_engine.scanning import ScannerError

from . import __version__
from .brain import LLMAdvisor
from .client import build_client
from .config import AgentConfig
from .errors import PolicyGuardError
from .logging_setup import configure_logging
from .models import load_defects
from .orchestrator import Orchestrator
from .type_aliases import JsonDict

logger = logging.getLogger(__name__)


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _config(args: argparse.Namespace) -> AgentConfig:
    overrides = {}
    for name in ("base_url", "token", "timeout", "workers", "poll_initial", "poll_max", "task_timeout", "retries", "approval", "output_dir", "engine", "engine_data_dir",
                 "tool_scopes", "allowed_tools", "denied_tools", "tool_rate_limit", "tool_rate_window", "tool_rate_limits",
                 "serve_token", "instance_id", "http_rate_limit", "http_rate_window", "http_route_limits",
                 "scan_max_concurrency", "scan_queue_timeout", "allowed_roots"):
        value = getattr(args, name, None)
        if value is not None:
            overrides[name] = value
    config = AgentConfig.from_env(**overrides)
    if getattr(args, "no_verify_tls", False):
        config.verify_tls = False
    if getattr(args, "no_reuse", False):
        config.reuse = False
    return config


def _advisor(args: argparse.Namespace) -> LLMAdvisor | None:
    if not getattr(args, "advise", False):
        return None
    return LLMAdvisor.from_env()


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--base-url", help="PolicyGuard 地址，默认 http://127.0.0.1:27080（remote 模式）")
    parser.add_argument("--token", help="反向代理 Bearer Token（可选，remote 模式）")
    parser.add_argument("--timeout", type=float, help="HTTP 超时秒数，默认 30（remote 模式）")
    parser.add_argument("--no-verify-tls", action="store_true", help="跳过 TLS 证书校验（仅内网自签）")
    parser.add_argument("--engine", choices=["remote", "local"],
                        help="引擎模式：local=进程内本地引擎（默认），无需服务/网关/Token；remote=调用 PolicyGuard 服务")
    parser.add_argument("--engine-data", dest="engine_data_dir",
                        help="local 引擎数据目录（sources/tasks/bindings.json），默认 pg_agent_engine 或 PG_AGENT_ENGINE_DATA")


def _tool_policy(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--scopes", dest="tool_scopes",
                        help="工具权限 scope：逗号分隔 read,scan,task,llm，或 profile readonly|standard|full（默认全部）")
    parser.add_argument("--allow-tools", dest="allowed_tools", help="工具白名单（逗号分隔；空表示不限）")
    parser.add_argument("--deny-tools", dest="denied_tools", help="工具黑名单（逗号分隔；优先于白名单与 scope）")
    parser.add_argument("--rate-limit", dest="tool_rate_limit", type=int,
                        help="全局速率限制：每窗口最大工具调用次数，0 关闭（默认 120）")
    parser.add_argument("--rate-window", dest="tool_rate_window", type=float, help="速率限制窗口秒数（默认 60）")
    parser.add_argument("--tool-rate-limits", dest="tool_rate_limits",
                        help="按工具限速，如 pg_run=4,pg_scan_source=6,pg_advise=10")


def _task_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--out", dest="output_dir", help="运行输出目录，默认 pg_agent_runs")
    parser.add_argument("--workers", type=int,
                        help="并发任务数，1-32，默认 4（--workers > 运行配置文件 agent_workers > PG_AGENT_WORKERS）")
    parser.add_argument("--approval", choices=["strict", "report"], help="strict=可部署包进入待审批；report=仅标记")
    parser.add_argument("--task-timeout", type=float, help="单任务超时秒数，默认 90")


def _batch(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--source", required=True, help="源码 ZIP 路径")
    parser.add_argument("--defects", required=True, help="缺陷 JSON / JSONL / 目录")
    _task_options(parser)
    parser.add_argument("--poll-initial", type=float, help="首次轮询间隔秒，默认 0.5")
    parser.add_argument("--poll-max", type=float, help="最大轮询间隔秒，默认 5")
    parser.add_argument("--retries", type=int, help="可恢复失败重试次数，默认 2")
    parser.add_argument("--no-reuse", action="store_true", help="忽略幂等账本，强制重建任务")
    parser.add_argument("--advise", action="store_true", help="启用可选 LLM 审核（需 PG_AGENT_LLM_* 环境变量）")
    parser.add_argument("--json", action="store_true", help="stdout 输出完整 JSON 摘要")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pg-agent",
        description="PolicyGuard 的独立 Agent 运行时与 MCP 工具服务（不修改 PolicyGuard 本体）",
    )
    parser.add_argument("--version", action="version", version=f"policyguard-agent {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    health = sub.add_parser("health", help="探活 PolicyGuard 服务")
    _common(health)

    doctor = sub.add_parser("doctor", help="环境自检：Python、引擎规则、semgrep-core、目录可写性、服务探活与生效策略")
    _common(doctor)
    doctor.add_argument("--out", dest="output_dir", help="运行输出目录（检查可写性），默认 pg_agent_runs")
    doctor.add_argument("--no-service", action="store_true", help="跳过服务探活（纯离线检查）")
    doctor.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    runs = sub.add_parser("runs", help="列出历史运行（只读，按时间倒序；可按项目过滤）")
    runs.add_argument("--out", dest="output_dir", help="运行输出根目录，默认 pg_agent_runs")
    runs.add_argument("--project-id", help="可选：按项目 ID 过滤")
    runs.add_argument("--limit", type=int, default=20, help="最多显示条数，默认 20")
    runs.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    report = sub.add_parser("report", help="查看一次运行的完整报告（计数、逐条结果与需人工处理分组）")
    report.add_argument("--run-dir", dest="run_dir", help="运行目录（与 --run-id 二选一）")
    report.add_argument("--run-id", dest="run_id", help="运行 ID（在输出目录下查找；与 --run-dir 二选一）")
    report.add_argument("--out", dest="output_dir", help="run-id 查找时的输出根目录，默认 pg_agent_runs")
    report.add_argument("--no-markdown", action="store_true", help="JSON 中不包含 run_summary.md 全文")
    report.add_argument("--markdown-out", dest="markdown_out", help="可选：将 run_summary.md 另存到指定路径")
    report.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    prune = sub.add_parser("prune", help="清理旧运行目录（默认预演；仅处理带 run_summary.json 且超出 --keep 的运行）")
    prune.add_argument("--out", dest="output_dir", help="运行输出根目录，默认 pg_agent_runs")
    prune.add_argument("--keep", type=int, default=10, help="保留最近 N 个运行，默认 10")
    prune.add_argument("--older-than", dest="older_than_days", type=float, default=None, help="仅清理早于 N 天的运行")
    prune.add_argument("--apply", action="store_true", help="真正删除候选目录；不加时仅预演")
    prune.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    run = sub.add_parser("run", help="上传源码、批量创建任务、轮询、取包并生成报告")
    _common(run)
    _batch(run)

    resume = sub.add_parser("resume", help="复用已有运行目录与账本，继续未完成/失败条目")
    _common(resume)
    _batch(resume)
    resume.add_argument("--run-dir", required=True, help="已有运行目录（包含 ledger.sqlite）")

    inspect = sub.add_parser("inspect", help="只读检查已解压的交付包")
    inspect.add_argument("package_dir")

    mcp = sub.add_parser("mcp", help="启动 stdio MCP 服务（供本地 harness 调用）")
    _common(mcp)
    _tool_policy(mcp)
    mcp.add_argument("--mcp-dir", dest="work_dir", help="工具工作目录，默认 PG_AGENT_MCP_DIR 或 pg_agent_mcp")
    mcp.add_argument("--allowed-roots", dest="allowed_roots",
                     help="限制工具可访问的本地路径根目录（os.pathsep 分隔；默认不限，也可用 PG_AGENT_ALLOWED_ROOTS）")

    serve = sub.add_parser("serve", help="启动本地 HTTP API（默认 127.0.0.1:27100，默认本地引擎）")
    _common(serve)
    _tool_policy(serve)
    serve.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1（仅回环）")
    serve.add_argument("--port", type=int, default=27100, help="监听端口，默认 27100")
    _task_options(serve)
    serve.add_argument("--mcp-dir", dest="work_dir", help="工具/临时文件工作目录，默认 <out>/api")
    serve.add_argument("--allowed-roots", dest="allowed_roots",
                       help="限制工具可访问的本地路径根目录（os.pathsep 分隔；默认不限，也可用 PG_AGENT_ALLOWED_ROOTS）")
    serve.add_argument("--verbose", action="store_true", help="输出 HTTP 访问日志")
    serve.add_argument("--api-token", dest="serve_token", help="启用 Bearer 鉴权（除 /healthz 外需 Authorization: Bearer <token>）")
    serve.add_argument("--http-rate-limit", dest="http_rate_limit", type=int, help="HTTP 全局限速：每窗口最大请求数，0 关闭（默认 600）")
    serve.add_argument("--http-rate-window", dest="http_rate_window", type=float, help="HTTP 限速窗口秒数（默认 60）")
    serve.add_argument("--http-route-limits", dest="http_route_limits", help="按路由桶限速，如 scan=20,run=10,generate=40（桶：run,scan,generate,task,tools,read）")
    serve.add_argument("--tls-cert", dest="tls_cert", help="TLS 证书文件（与 --tls-key 同时提供则启用 HTTPS）")
    serve.add_argument("--tls-key", dest="tls_key", help="TLS 私钥文件")
    serve.add_argument("--scan-max-concurrency", dest="scan_max_concurrency", type=int,
                       help="最大并行扫描数；0=自动（默认，按 CPU 取 min(4, CPU//4)，如 10 核为 2）")
    serve.add_argument("--scan-queue-timeout", dest="scan_queue_timeout", type=float,
                       help="扫描排队等待超时秒数（默认 300）")
    serve.add_argument("--instance-id", dest="instance_id", default=None,
                       help="实例标识（/healthz 的 instanceId，供 DSH 路由/审计；也可用 PG_AGENT_INSTANCE_ID）")

    dsh = sub.add_parser("dsh", help="启动 DSH 调度层（SQLite 任务队列 + 多 Agent worker 负载路由 + HTTP 控制面）")
    dsh.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1")
    dsh.add_argument("--port", type=int, default=27090, help="监听端口，默认 27090")
    dsh.add_argument("--worker", dest="worker_urls", action="append", default=None,
                     help="Agent worker URL（可重复；也可用 PG_AGENT_DSH_WORKERS 逗号分隔）")
    dsh.add_argument("--db", dest="dsh_db", default=None, help="SQLite 任务库路径（默认 PG_AGENT_DSH_DB 或 pg_agent_dsh.sqlite3）")
    dsh.add_argument("--max-tasks", dest="dsh_max_tasks", type=int, default=None, help="DSH 并发任务数（默认 PG_AGENT_DSH_MAX_TASKS 或 4）")
    dsh.add_argument("--task-timeout", dest="dsh_task_timeout", type=float, default=None, help="单任务超时秒数（默认 PG_AGENT_DSH_TASK_TIMEOUT 或 600）")
    dsh.add_argument("--retries", dest="dsh_retries", type=int, default=None, help="瞬时失败重试次数（默认 PG_AGENT_DSH_RETRIES 或 2）")
    dsh.add_argument("--worker-token", dest="dsh_worker_token", default=None, help="访问 Agent worker 的 Bearer Token（默认 PG_AGENT_DSH_WORKER_TOKEN）")
    dsh.add_argument("--api-token", dest="dsh_api_token", default=None, help="DSH HTTP API Bearer Token（默认 PG_AGENT_DSH_API_TOKEN）")
    dsh.add_argument("--analysis-timeout", dest="dsh_analysis_timeout", type=float, default=None, help="/api/v1/analyze/policy 代理超时秒数（默认 PG_AGENT_DSH_ANALYSIS_TIMEOUT 或 600）")
    dsh.add_argument("--verbose", action="store_true", help="输出访问日志")
    dsh_mcp = sub.add_parser("dsh-mcp", help="启动 DSH stdio MCP 代理（供本地 harness 调用）")
    dsh_mcp.add_argument("--dsh-url", dest="dsh_url", default=None, help="DSH HTTP 地址（默认 PG_AGENT_DSH_URL 或 http://127.0.0.1:27090）")
    dsh_mcp.add_argument("--dsh-token", dest="dsh_token", default=None, help="DSH API Bearer Token（默认 PG_AGENT_DSH_API_TOKEN）")
    dsh_mcp.add_argument("--timeout", dest="dsh_client_timeout", type=float, default=None, help="等待 DSH 任务完成超时秒数（默认 PG_AGENT_DSH_CLIENT_TIMEOUT 或 900）")

    scan = sub.add_parser("scan", help="本地静态扫描源码 ZIP/目录（内置引擎 + semgrep-core），输出候选发现")
    scan.add_argument("--source", required=True, help="源码 ZIP 或目录")
    scan.add_argument("--description", help="可选：代码说明文件（TXT/MD/DOCX）")
    scan.add_argument("--out", dest="output", help="可选：扫描结果 JSON 输出路径")
    scan.add_argument("--defects-out", dest="defects_out",
                      help="可选：导出缺陷清单 JSON（可直接作为 pg-agent run --defects 输入）")
    scan.add_argument("--scan-timeout", dest="scan_timeout", type=float,
                      help="扫描总预算秒数，默认 60 或 POLICY_GUARD_SCAN_TIMEOUT/PG_AGENT_SCAN_TIMEOUT")
    scan.add_argument("--scan-rule-timeout", dest="scan_rule_timeout", type=float,
                      help="单规则单文件 Semgrep 超时秒数，默认 3")
    scan.add_argument("--scan-max-file-mb", dest="scan_max_file_mb", type=float,
                      help="单文件大小上限 MiB，默认 2")
    scan.add_argument("--scan-jobs", dest="scan_jobs", type=int,
                      help="Semgrep 并发核数，默认 min(4, CPU)，最大 16")
    scan.add_argument("--scan-max-findings", dest="scan_max_findings", type=int,
                      help="最大发现数，0 表示不限，默认 0")
    scan.add_argument("--scan-memory-mb", dest="scan_memory_mb", type=int,
                      help="Semgrep 内存上限 MiB，默认 512")
    scan.add_argument("--include-tests", action="store_true",
                      help="包含测试目录/测试文件（默认排除，可用 POLICY_GUARD_SCAN_INCLUDE_TESTS 覆盖）")
    scan.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    sub.add_parser("strategy-types", help="列出内置策略类型与漏洞类型到策略类型的映射（JSON）")

    verify_llm = sub.add_parser(
        "verify-llm", help="验证 LLM 配置与策略提案（内置有映射 XSS 与无映射 buffer_overflow 用例）"
    )
    verify_llm.add_argument("--rounds", type=int, help="LLM 轮数 1-5，默认沿用 PG_AGENT_ANALYSIS_ROUNDS")
    verify_llm.add_argument(
        "--case", default="all",
        help="用例：all、supported_xss 或 unmapped_buffer_overflow（默认 all）",
    )
    verify_llm.add_argument("--out", help="可选：将完整 JSON 报告写入指定路径")
    verify_llm.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    analyze = sub.add_parser(
        "analyze",
        help="策略分析核心：输出 Harness/智能体思考过程，并生成 PPT 风格可视化分析报告 HTML 与 Agent 原生 PDF（对应 /api/v1/analyze/policy）",
    )
    analyze.add_argument(
        "--input",
        help="分析请求 JSON 文件（/api/v1/analyze/policy 请求体：kind/scan/finding/vuln/override/ttl_hours/source_context/rounds/llm_profile）",
    )
    analyze.add_argument("--vuln", help="已确认漏洞 VulnRecord JSON 文件（快捷方式，等价于 kind=vulnerability；与 --input 二选一）")
    analyze.add_argument("--source-context", dest="source_context",
                         help="可选：源码上下文文件（纯文本，或含 code/file/start_line/end_line 的 JSON 对象）")
    analyze.add_argument("--rounds", type=int, help="LLM 轮数 1-5（默认沿用 PG_AGENT_ANALYSIS_ROUNDS）")
    analyze.add_argument("--ttl-hours", dest="ttl_hours", type=int, help="可选：策略有效期（小时），默认 72")
    analyze.add_argument("--llm-profile", dest="llm_profile",
                         help="可选：PG_AGENT_LLM_PROFILES 白名单中的模型配置名")
    analyze.add_argument("--out", help="可选：完整分析结果 JSON 输出路径")
    analyze.add_argument(
        "--visual-report-out", dest="visual_report_out",
        help="可选：PPT 风格可视化报告 HTML 输出路径（默认与 --out 同名的 .html，否则 exports/防护报告.html）",
    )
    analyze.add_argument("--no-visual-report", action="store_true", help="不生成可视化报告 HTML")
    analyze.add_argument(
        "--pdf-report-out", dest="pdf_report_out",
        help="可选：原生 PDF 报告输出路径（Agent 直接生成，可在 harness 内打开/下载；默认与可视化报告同名的 .pdf，否则 exports/防护报告.pdf）",
    )
    analyze.add_argument("--no-pdf-report", action="store_true", help="不生成原生 PDF 报告")
    analyze.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    generate = sub.add_parser(
        "generate", help="由已确认漏洞生成策略 IR、执行校验并渲染配置（对应 /api/v1/policies/generate）"
    )
    generate.add_argument("--vuln", required=True, help="已确认漏洞 VulnRecord JSON 文件路径")
    generate.add_argument(
        "--targets", default="all",
        help="渲染目标：all 或逗号分隔 abstract,modsecurity,openrasp,apisix（默认 all）",
    )
    generate.add_argument("--existing-rules", dest="existing_rules", help="可选：已有策略规则 JSON 数组文件")
    generate.add_argument("--ttl-hours", dest="ttl_hours", type=int, help="可选：策略有效期（小时），默认 72")
    generate.add_argument("--out", help="可选：将完整生成结果 JSON（policy/validation/rendered）写入指定路径")
    generate.add_argument("--policy-out", dest="policy_out", help="可选：仅将策略 IR（Policy JSON）写入指定路径，可直接传给 validate/render")
    generate.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    validate = sub.add_parser("validate", help="对策略 IR 执行完整性/冲突校验（对应 /api/v1/policies/validate）")
    validate.add_argument("--policy", required=True, help="Policy JSON 文件路径")
    validate.add_argument("--vuln", help="可选：VulnRecord JSON 文件路径（用于覆盖度校验）")
    validate.add_argument("--existing-rules", dest="existing_rules", help="可选：已有策略规则 JSON 数组文件")
    validate.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    render = sub.add_parser("render", help="将策略 IR 渲染为指定产品配置")
    render.add_argument("--policy", required=True, help="Policy JSON 文件路径")
    render.add_argument(
        "--target", required=True, choices=["abstract", "modsecurity", "openrasp", "apisix"], help="渲染目标"
    )
    render.add_argument("--out", help="可选：渲染结果输出路径（文本或 JSON）")
    render.add_argument("--json", action="store_true", help="stdout 输出 {\"target\", \"rendered\"} JSON")

    export_docx = sub.add_parser(
        "export-docx", help="由已确认漏洞生成策略与校验结果并导出 Word (docx) 报告（对应 /api/v1/policies/export）"
    )
    export_docx.add_argument("--vuln", required=True, help="已确认漏洞 VulnRecord JSON 文件路径")
    export_docx.add_argument("--out", help="输出 docx 路径（默认当前目录 exports/ 下 POL-<vuln_id>-防护策略与校验报告.docx）")
    export_docx.add_argument(
        "--targets", default="abstract",
        help="渲染目标：all 或逗号分隔 abstract,modsecurity,openrasp,apisix（默认 abstract）",
    )
    export_docx.add_argument("--existing-rules", dest="existing_rules", help="可选：已有策略规则 JSON 数组文件")
    export_docx.add_argument("--json", action="store_true", help="stdout 输出完整 JSON 元数据")

    evaluate = sub.add_parser("evaluate", help="对内置固化样本集执行策略生成率与校验准确率评估（只读）")
    evaluate.add_argument("--summary-only", action="store_true", help="仅输出汇总指标，不含逐样本 details")
    evaluate.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    docker_verify = sub.add_parser(
        "docker-verify",
        help="Docker 复验（独立阶段）：由交付包与 docker 输入生成验证脚本/验证包，并可选在 Docker 中自动测试防护策略",
    )
    docker_verify.add_argument(
        "--package", required=True,
        help="PolicyGuard 交付包（目录或 ZIP；含 防护策略.json，或 v2 交付包 manifest.json）",
    )
    docker_verify.add_argument("--input", required=True, help="docker 输入 JSON（policyguard-docker-input）")
    docker_verify.add_argument(
        "--out",
        help="验证包输出目录（默认：目录包 <package>/verification/docker；ZIP 包 <同级>/<stem>_verification_docker）",
    )
    docker_verify.add_argument("--run", action="store_true", help="生成后在 Docker 中执行自动复验（需要本机 Docker 与防护镜像）")
    docker_verify.add_argument("--timeout", type=int, default=300, help="自动复验超时秒数（默认 300）")
    docker_verify.add_argument(
        "--write-back", dest="write_back", action="store_true",
        help="把复验结果写回交付包副本（ZIP 生成 <name>.verified.zip 并注入 manifest.verification；目录包写 verification/docker_verify_summary.json）",
    )
    docker_verify.add_argument("--verified-out", dest="verified_out",
                               help="可选：--write-back 的输出路径（ZIP）或摘要文件路径（目录包）")
    docker_verify.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")

    v2 = sub.add_parser("v2", help="v2 批次接口：源码快照/证据包上传、漏洞列表建批、状态/等待、取包、取消")
    v2_sub = v2.add_subparsers(dest="v2_command", required=True)

    p = v2_sub.add_parser("upload", help="上传源码 ZIP → sourceArchiveId")
    p.add_argument("--project", required=True)
    p.add_argument("--source", required=True, help="本地源码 ZIP 路径")
    p.add_argument("--json", action="store_true")
    _common(p)

    p = v2_sub.add_parser("evidence", help="上传动态验证证据交接 ZIP → verificationPackageId")
    p.add_argument("--project", required=True)
    p.add_argument("--archive", required=True, help="sourceArchiveId")
    p.add_argument("--handoff", required=True, help="证据交接 ZIP 路径（cobot-verification-handoff v1.0）")
    p.add_argument("--json", action="store_true")
    _common(p)

    p = v2_sub.add_parser("create", help="创建 v2 批次（漏洞列表 + Idempotency-Key；可等待并下载交付 ZIP）")
    p.add_argument("--project", required=True)
    p.add_argument("--archive", required=True, help="sourceArchiveId")
    p.add_argument("--evidence", required=True, help="verificationPackageId")
    p.add_argument("--job", required=True, help="dynamicVerifyJobId")
    p.add_argument("--defects", required=True, help="漏洞列表 JSON 文件（数组，或含 defects 数组的对象）")
    p.add_argument("--idempotency-key", dest="idempotency_key", required=True)
    p.add_argument("--watch", action="store_true", help="轮询直到批次终态")
    p.add_argument("--interval", type=float, default=0.5, help="轮询间隔秒（默认 0.5）")
    p.add_argument("--wait-timeout", dest="wait_timeout", type=float, default=600.0, help="等待终态超时秒（默认 600）")
    p.add_argument("--out", help="等待到终态且成功时下载交付 ZIP 的保存路径（隐含 --watch）")
    p.add_argument("--json", action="store_true")
    _common(p)

    p = v2_sub.add_parser("status", help="查询 v2 批次状态（可选等待终态）")
    p.add_argument("--task", required=True)
    p.add_argument("--wait", action="store_true", help="轮询直到批次终态")
    p.add_argument("--interval", type=float, default=0.5)
    p.add_argument("--wait-timeout", dest="wait_timeout", type=float, default=600.0)
    p.add_argument("--json", action="store_true")
    _common(p)

    p = v2_sub.add_parser("package", help="下载 v2 批次交付 ZIP")
    p.add_argument("--task", required=True)
    p.add_argument("--out", required=True, help="保存路径")
    p.add_argument("--json", action="store_true")
    _common(p)

    p = v2_sub.add_parser("cancel", help="请求取消 v2 批次")
    p.add_argument("--task", required=True)
    p.add_argument("--json", action="store_true")
    _common(p)

    demo = sub.add_parser("demo", help="离线自检：启动本地 stub 并跑完整流程")
    demo.add_argument("--out", dest="output_dir", default="demo_run")

    return parser


def _target_list(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _read_json(path: str) -> object:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _scan_budget(args: argparse.Namespace) -> JsonDict | None:
    budget: JsonDict = {}
    if getattr(args, "scan_timeout", None) is not None:
        budget["timeout_seconds"] = args.scan_timeout
    if getattr(args, "scan_rule_timeout", None) is not None:
        budget["rule_timeout_seconds"] = args.scan_rule_timeout
    if getattr(args, "scan_max_file_mb", None) is not None:
        budget["max_file_bytes"] = max(1, int(float(args.scan_max_file_mb) * 1024 * 1024))
    if getattr(args, "scan_jobs", None) is not None:
        budget["jobs"] = args.scan_jobs
    if getattr(args, "scan_max_findings", None) is not None:
        budget["max_findings"] = args.scan_max_findings
    if getattr(args, "scan_memory_mb", None) is not None:
        budget["memory_mb"] = args.scan_memory_mb
    if getattr(args, "include_tests", False):
        budget["include_tests"] = True
    return budget or None


def _run_batch(args: argparse.Namespace, resume: bool = False) -> int:
    config = _config(args)
    defects = load_defects(args.defects)
    advisor = _advisor(args)
    orchestrator = Orchestrator(config, advisor=advisor, stream=sys.stderr)
    try:
        summary = orchestrator.run(
            project_id=args.project_id,
            zip_path=args.source,
            defects=defects,
            run_dir=args.run_dir if resume else None,
            resume=resume,
        )
    except KeyboardInterrupt:
        print("已中断；已尝试取消运行中的任务。", file=sys.stderr)
        return 130
    finally:
        orchestrator.close()

    if args.json:
        print(json.dumps(summary.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"运行目录：{summary.run_dir}")
        print("结果：" + "，".join(f"{key}={value}" for key, value in summary.counts.items()))
        print(f"报告：{Path(summary.run_dir) / 'run_summary.md'}")
    bad = {"FAILED", "TIMEOUT", "ERROR", "CANCELED"}
    return 2 if any(item.status in bad for item in summary.outcomes) else 0


def _dispatch(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.command == "health":
        config = _config(args)
        with build_client(config) as client:
            result = client.health()
        print(json.dumps(result, ensure_ascii=False))
        return 0

    if args.command == "doctor":
        from .doctor import render_text, run_checks

        config = _config(args)
        report = run_checks(config, check_service=not args.no_service)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(render_text(report))
        return 0 if report["ok"] else 1

    if args.command == "runs":
        from .monitor import list_runs
        from .ops import render_runs_text

        config = _config(args)
        payload = list_runs(config.output_dir, limit=args.limit, project_id=args.project_id or None)
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(render_runs_text(payload))
        return 0

    if args.command == "report":
        from .monitor import run_report
        from .ops import render_report_text

        config = _config(args)
        report = run_report(
            run_dir=args.run_dir,
            run_id=args.run_id,
            output_dir=config.output_dir,
            include_markdown=not args.no_markdown,
        )
        if args.markdown_out:
            markdown = report.get("markdown")
            if not isinstance(markdown, str):
                path = report.get("markdownPath")
                if not path:
                    raise FileNotFoundError("本次运行没有 run_summary.md")
                markdown = Path(str(path)).read_text(encoding="utf-8")
            target = Path(args.markdown_out).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(markdown, encoding="utf-8")
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(render_report_text(report))
            if args.markdown_out:
                print(f"Markdown 已写入：{args.markdown_out}")
        return 0

    if args.command == "prune":
        from .ops import prune_runs, render_prune_text

        config = _config(args)
        result = prune_runs(config.output_dir, keep=args.keep, older_than_days=args.older_than_days,
                            apply=args.apply)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(render_prune_text(result))
        return 1 if result["errors"] else 0

    if args.command == "run":
        return _run_batch(args)

    if args.command == "resume":
        return _run_batch(args, resume=True)

    if args.command == "inspect":
        from .package import inspect_package, summary_text

        info = inspect_package(args.package_dir)
        print(summary_text(info))
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    if args.command == "mcp":
        from .mcp_server import run_stdio

        config = _config(args)
        run_stdio(config=config, work_dir=args.work_dir)
        return 0

    if args.command == "serve":
        from .local_api import run_server

        if bool(args.tls_cert) != bool(args.tls_key):
            parser.error("--tls-cert 与 --tls-key 需同时提供")
        config = _config(args)
        return run_server(config, host=args.host, port=args.port, work_dir=args.work_dir,
                          verbose=args.verbose, certfile=args.tls_cert, keyfile=args.tls_key)

    if args.command == "dsh":
        from .dsh import DshWorker
        from .dsh_api import run_dsh_server

        raw_urls = list(args.worker_urls or [])
        env_urls = os.environ.get("PG_AGENT_DSH_WORKERS", "")
        raw_urls.extend(part.strip() for part in env_urls.split(",") if part.strip())
        urls = list(dict.fromkeys(url.rstrip("/") for url in raw_urls if url.strip()))
        if not urls:
            print("错误：缺少 Agent worker，请使用 --worker URL 或 PG_AGENT_DSH_WORKERS", file=sys.stderr)
            return 2
        try:
            max_tasks = int(args.dsh_max_tasks if args.dsh_max_tasks is not None else (os.environ.get("PG_AGENT_DSH_MAX_TASKS") or 4))
            task_timeout = float(args.dsh_task_timeout if args.dsh_task_timeout is not None else (os.environ.get("PG_AGENT_DSH_TASK_TIMEOUT") or 600))
            retries = int(args.dsh_retries if args.dsh_retries is not None else (os.environ.get("PG_AGENT_DSH_RETRIES") or 2))
            analysis_timeout = float(args.dsh_analysis_timeout if args.dsh_analysis_timeout is not None else (os.environ.get("PG_AGENT_DSH_ANALYSIS_TIMEOUT") or 600))
        except ValueError:
            print("错误：DSH 数值参数无效", file=sys.stderr)
            return 2
        if max_tasks < 1 or task_timeout <= 0 or retries < 0 or analysis_timeout <= 0:
            print("错误：DSH 参数越界（max-tasks>=1, timeout>0, retries>=0）", file=sys.stderr)
            return 2
        worker_token = args.dsh_worker_token or os.environ.get("PG_AGENT_DSH_WORKER_TOKEN") or None
        api_token = args.dsh_api_token or os.environ.get("PG_AGENT_DSH_API_TOKEN") or None
        db_path = args.dsh_db or os.environ.get("PG_AGENT_DSH_DB") or "pg_agent_dsh.sqlite3"
        workers = [DshWorker(url=url, token=worker_token) for url in urls]
        return run_dsh_server(workers, host=args.host, port=args.port, db_path=db_path, max_tasks=max_tasks,
                              task_timeout_seconds=task_timeout, retries=retries, token=api_token,
                              verbose=args.verbose, analysis_timeout_seconds=analysis_timeout)

    if args.command == "dsh-mcp":
        from .dsh_api import run_dsh_mcp_stdio

        dsh_url = args.dsh_url or os.environ.get("PG_AGENT_DSH_URL") or "http://127.0.0.1:27090"
        token = args.dsh_token or os.environ.get("PG_AGENT_DSH_API_TOKEN") or None
        try:
            timeout = float(args.dsh_client_timeout if args.dsh_client_timeout is not None else (os.environ.get("PG_AGENT_DSH_CLIENT_TIMEOUT") or 900))
        except ValueError:
            print("错误：--timeout 无效", file=sys.stderr)
            return 2
        run_dsh_mcp_stdio(dsh_url, token=token, timeout_seconds=timeout)
        return 0

    if args.command == "scan":
        from .scan import scan_source

        result = scan_source(args.source, description=args.description, output=args.output,
                             defects_out=args.defects_out, budget=_scan_budget(args))
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"引擎：{result['engine']} 状态：{result['status']} 已扫描文件：{result['files_scanned']}")
            for finding in result["findings"]:
                print(f"{finding['file']}:{finding['line']} {finding['vuln_type']} "
                      f"(rule={finding['rule_id']}, language={finding['language']})")
            print(f"发现 {len(result['findings'])} 条候选；未发现问题不代表代码安全")
            if args.defects_out:
                print(f"缺陷清单：{args.defects_out}（可传给 pg-agent run --defects）")
            for warning in result.get("warnings", [])[:5]:
                print("警告：" + str(warning))
            diagnostics = result.get("diagnostics") or {}
            if diagnostics.get("partial"):
                counts = diagnostics.get("issue_counts") or {}
                print("部分完成诊断：" + "，".join(f"{key}={value}" for key, value in sorted(counts.items())))
                for issue in (diagnostics.get("issues") or [])[:3]:
                    location = f" {issue.get('file')}" if issue.get("file") else ""
                    print(f"  - {issue.get('code')}{location}: {issue.get('detail')}")
        return 0

    if args.command == "strategy-types":
        from .evaluation import strategy_types

        print(json.dumps(strategy_types(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "verify-llm":
        from .verify_llm import render_verify_text, verify_llm

        report = verify_llm(rounds=args.rounds, cases=args.case)
        if args.out:
            target_path = Path(args.out).expanduser()
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(render_verify_text(report))
        return 0 if report.get("ok") is True else 1

    if args.command == "analyze":
        from policyguard_engine.core.visual_report import VISUAL_REPORT_FILENAME

        from .analysis import AnalysisFailure, analyze_policy
        from .analysis_report import analysis_pdf, analysis_visual_report, render_analysis_text
        from .report_pdf import VISUAL_REPORT_PDF_FILENAME

        if bool(args.input) == bool(args.vuln):
            raise ValueError("请提供 --input 或 --vuln（二选一）")
        if args.input:
            loaded = _read_json(args.input)
            if not isinstance(loaded, dict):
                raise ValueError("分析请求 JSON 必须是对象")
            request_payload: JsonDict = dict(loaded)
        else:
            request_payload = {"kind": "vulnerability", "vuln": _read_json(args.vuln)}
        if args.source_context:
            raw = Path(args.source_context).expanduser().read_text(encoding="utf-8")
            try:
                parsed: object = json.loads(raw)
            except ValueError:
                parsed = raw
            request_payload["source_context"] = parsed
        if args.rounds is not None:
            request_payload["rounds"] = args.rounds
        if args.ttl_hours is not None:
            request_payload["ttl_hours"] = args.ttl_hours
        if args.llm_profile:
            request_payload["llm_profile"] = args.llm_profile
        try:
            result = analyze_policy(request_payload)
        except AnalysisFailure as exc:
            print(f"分析失败：{exc.code} — {exc.message}", file=sys.stderr)
            return 1
        output: JsonDict = dict(result)
        visual_path: Path | None = None
        if not args.no_visual_report:
            if args.visual_report_out:
                visual_path = Path(args.visual_report_out).expanduser()
            elif args.out:
                visual_path = Path(args.out).expanduser().with_suffix(".html")
            else:
                visual_path = Path("exports") / VISUAL_REPORT_FILENAME
            visual_path.parent.mkdir(parents=True, exist_ok=True)
            visual_path.write_text(analysis_visual_report(request_payload, result), encoding="utf-8", newline="\n")
            output["visualReportPath"] = str(visual_path)
        pdf_path: Path | None = None
        if not args.no_pdf_report:
            if args.pdf_report_out:
                pdf_path = Path(args.pdf_report_out).expanduser()
            elif visual_path is not None:
                pdf_path = visual_path.with_suffix(".pdf")
            else:
                pdf_path = Path("exports") / VISUAL_REPORT_PDF_FILENAME
            pdf_path.parent.mkdir(parents=True, exist_ok=True)
            pdf_path.write_bytes(analysis_pdf(request_payload, result))
            output["visualReportPdfPath"] = str(pdf_path)
        if args.out:
            target_path = Path(args.out).expanduser()
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(output, ensure_ascii=False, indent=2))
        else:
            print(render_analysis_text(result))
            if visual_path is not None:
                print(f"可视化报告：{visual_path}（PPT 风格单页 HTML）")
            if pdf_path is not None:
                print(f"PDF 报告：{pdf_path}（Agent 原生生成，可在 harness 内直接打开/下载）")
            if args.out:
                print(f"结果已写入：{args.out}")
        return 0

    if args.command == "generate":
        from .policies import generate_policy_document

        if args.ttl_hours is not None and args.ttl_hours < 1:
            raise ValueError("ttl_hours 必须 >= 1")
        request: JsonDict = {
            "vuln": _read_json(args.vuln),
            "targets": _target_list(args.targets),
        }
        if args.existing_rules:
            request["existing_rules"] = _read_json(args.existing_rules)
        document = generate_policy_document(request, ttl_hours=args.ttl_hours)
        if args.out:
            target_path = Path(args.out).expanduser()
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.policy_out:
            policy_path = Path(args.policy_out).expanduser()
            policy_path.parent.mkdir(parents=True, exist_ok=True)
            policy_path.write_text(
                json.dumps(document["policy"], ensure_ascii=False, indent=2), encoding="utf-8"
            )
        if args.json:
            print(json.dumps(document, ensure_ascii=False, indent=2))
        else:
            policy = document["policy"]
            validation = document["validation"]
            print(f"策略编号：{policy['policy_id']} 规则数：{len(policy['rules'])}")
            print(f"完整性：{'通过' if validation['integrity_passed'] else '未通过'} "
                  f"冲突：{'无' if validation['conflict_free'] else '存在'}")
            print("已渲染：" + "，".join(document["rendered"].keys()))
            if args.out:
                print(f"结果已写入：{args.out}")
            if args.policy_out:
                print(f"策略已写入：{args.policy_out}")
        return 0

    if args.command == "validate":
        from .policies import validate_policy_document

        request = {"policy": _read_json(args.policy)}
        if args.vuln:
            request["vuln"] = _read_json(args.vuln)
        if args.existing_rules:
            request["existing_rules"] = _read_json(args.existing_rules)
        report = validate_policy_document(request)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(f"策略编号：{report['policy_id']}")
            print(f"完整性：{'通过' if report['integrity_passed'] else '未通过'}"
                  f"（问题 {len(report['integrity_issues'])} 项）")
            print(f"冲突：{'无' if report['conflict_free'] else '存在'}"
                  f"（问题 {len(report['conflict_issues'])} 项）")
            for issue in report["integrity_issues"]:
                print(f"  - [{issue['code']}] {issue['rule_id']}: {issue['message']}")
            for issue in report["conflict_issues"]:
                print(f"  - [{issue['code']}] {issue['rule_a']} vs {issue['rule_b']}: {issue['message']}")
        valid = bool(report["integrity_passed"] and report["conflict_free"])
        return 0 if valid else 1

    if args.command == "render":
        from .policies import render_policy_document

        request = {"policy": _read_json(args.policy), "target": args.target}
        result = render_policy_document(request)
        rendered = result["rendered"]
        if args.out:
            target_path = Path(args.out).expanduser()
            target_path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(rendered, str):
                target_path.write_text(rendered, encoding="utf-8")
            else:
                target_path.write_text(json.dumps(rendered, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif isinstance(rendered, str):
            print(rendered)
        else:
            print(json.dumps(rendered, ensure_ascii=False, indent=2))
        return 0

    if args.command == "export-docx":
        from .policies import export_policy

        request = {
            "vuln": _read_json(args.vuln),
            "targets": _target_list(args.targets),
        }
        if args.existing_rules:
            request["existing_rules"] = _read_json(args.existing_rules)
        result = export_policy(request, out_path=args.out or None)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"Word 报告：{result['outputPath']}")
            print(f"策略编号：{result['policyId']} 规则数：{result['ruleCount']} "
                  f"完整性：{'通过' if result['integrityPassed'] else '未通过'} "
                  f"冲突：{'无' if result['conflictFree'] else '存在'}")
        return 0

    if args.command == "evaluate":
        from .evaluation import evaluate_samples

        result = evaluate_samples(summary_only=args.summary_only)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            generation = result.get("generation") or {}
            checks = result.get("checks") or {}
            print(f"策略生成率：{generation.get('success')}/{generation.get('total')} "
                  f"({float(generation.get('rate', 0)) * 100:.1f}%)")
            print(f"校验准确率：{checks.get('correct')}/{checks.get('total')} "
                  f"({float(checks.get('accuracy', 0)) * 100:.1f}%)")
            print(f"策略类型覆盖：{result.get('strategy_type_coverage')}")
        return 0

    if args.command == "docker-verify":
        from .docker_verify import (DockerVerifyError, annotate_package, prepare_bundle, render_text,
                                    run_verification)

        try:
            bundle_dir, plan = prepare_bundle(args.package, args.input, out_dir=args.out)
            executed = run_verification(bundle_dir, timeout=args.timeout) if args.run else None
            annotated = (annotate_package(args.package, bundle_dir, args.verified_out)
                         if args.write_back else None)
        except DockerVerifyError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 1
        verify_report: JsonDict = {"bundleDir": str(bundle_dir), "plan": plan, "executed": executed}
        if annotated is not None:
            verify_report["annotatedPackage"] = str(annotated)
        if args.json:
            print(json.dumps(verify_report, ensure_ascii=False, indent=2))
        else:
            print(render_text(verify_report))
            if executed is None:
                print(f"验证包已生成：{bundle_dir}")
        if executed is None:
            return 0
        return 0 if executed.get("passed") else 1

    if args.command == "v2":
        return _v2_command(args)

    if args.command == "demo":
        from .demo import run_demo

        run_demo(args.output_dir, stream=sys.stdout)
        return 0

    parser.error("unknown command")
    return 2


def _load_v2_defects(path: str) -> list[JsonDict]:
    raw: object = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if isinstance(raw, dict) and isinstance(raw.get("defects"), list):
        raw = raw["defects"]
    if not isinstance(raw, list) or not raw:
        raise ValueError("--defects 必须是漏洞列表 JSON 数组（1-1000 条）或含 defects 数组的对象")
    defects: list[JsonDict] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("defects 数组条目必须是 JSON 对象")
        defects.append(cast(JsonDict, item))
    return defects


def _v2_progress_line(status: JsonDict) -> str:
    data = status.get("data")
    data_dict: JsonDict = cast(JsonDict, data) if isinstance(data, dict) else {}
    progress = data_dict.get("progress")
    progress_dict: JsonDict = cast(JsonDict, progress) if isinstance(progress, dict) else {}
    return (
        f"批次 {status.get('taskId')} {status.get('status')} · "
        f"{int(progress_dict.get('processed') or 0)}/{int(progress_dict.get('total') or 0)} "
        f"（成功 {progress_dict.get('succeeded', 0)} 失败 {progress_dict.get('failed', 0)} "
        f"跳过 {progress_dict.get('skipped', 0)} 取消 {progress_dict.get('canceled', 0)}）"
    )


def _render_v2_status(status: JsonDict) -> str:
    lines = [_v2_progress_line(status)]
    message = status.get("message")
    if message:
        lines.append(f"说明：{message}")
    data = status.get("data")
    data_dict: JsonDict = cast(JsonDict, data) if isinstance(data, dict) else {}
    if data_dict.get("packageExpiresAt"):
        lines.append(f"交付包保留截止：{data_dict.get('packageExpiresAt')}")
    results = data_dict.get("results")
    if isinstance(results, list):
        for item in results:
            if not isinstance(item, dict):
                continue
            entry = cast(JsonDict, item)
            artifact = entry.get("artifact")
            error = entry.get("error")
            if isinstance(artifact, dict):
                detail = f"产物 {artifact.get('path')} ({artifact.get('sha256')})"
            elif isinstance(error, dict):
                detail = f"{error.get('code')}：{error.get('message')}"
            else:
                detail = ""
            lines.append(f"  - {entry.get('defectId')} {entry.get('status')} {detail}".rstrip())
    return "\n".join(lines)


def _v2_wait(client: Any, task_id: str, interval: float, timeout: float, echo: bool) -> JsonDict:
    deadline = time.monotonic() + max(0.1, timeout)
    last_state = ""
    while True:
        status = cast(JsonDict, client.v2_batch_status(task_id))
        state = str(status.get("status") or "")
        if state not in {"PENDING", "RUNNING"}:
            if echo:
                print(_render_v2_status(status))
            return status
        if echo and state != last_state:
            print(_v2_progress_line(status))
            last_state = state
        if time.monotonic() >= deadline:
            raise ValueError(f"等待 v2 批次超时：{task_id}（当前 {state}）")
        time.sleep(max(0.05, interval))


def _v2_command(args: argparse.Namespace) -> int:
    config = _config(args)
    command = args.v2_command
    if command == "upload":
        with build_client(config) as client:
            uploaded = client.v2_upload_project(args.project, args.source)
        print(json.dumps(uploaded, ensure_ascii=False, indent=2) if args.json else
              f"sourceArchiveId：{uploaded.get('sourceArchiveId')}（sha256 {uploaded.get('sha256')}）")
        return 0
    if command == "evidence":
        with build_client(config) as client:
            package = client.v2_upload_verification_package(
                args.project, args.archive, args.handoff)
        if args.json:
            print(json.dumps(package, ensure_ascii=False, indent=2))
        else:
            print(f"verificationPackageId：{package.get('verificationPackageId')} · "
                  f"dynamicVerifyJobId：{package.get('dynamicVerifyJobId')} · "
                  f"证据 {package.get('evidenceCount')} 条")
        return 0
    if command == "create":
        defects = _load_v2_defects(args.defects)
        payload: JsonDict = {
            "sourceArchiveId": args.archive, "verificationPackageId": args.evidence,
            "dynamicVerifyJobId": args.job, "defects": defects,
        }
        with build_client(config) as client:
            created = client.v2_create_batch(args.project, payload, args.idempotency_key)
            response: JsonDict = {"batch": created}
            if args.watch or args.out:
                final = _v2_wait(client, str(created["taskId"]), args.interval,
                                 args.wait_timeout, echo=not args.json)
                response["status"] = final
                if args.out and final.get("status") in {"SUCCESS", "PARTIAL_SUCCESS"}:
                    path = client.v2_batch_package(str(created["taskId"]), args.out)
                    response["packagePath"] = str(path)
        if args.json:
            print(json.dumps(response, ensure_ascii=False, indent=2))
        else:
            print(f"批次已受理：{created.get('taskId')}（{created.get('status')}）")
            if response.get("packagePath"):
                print(f"交付包已写入：{response['packagePath']}")
        return 0
    if command == "status":
        with build_client(config) as client:
            if args.wait:
                status = _v2_wait(client, args.task, args.interval, args.wait_timeout, echo=not args.json)
            else:
                status = client.v2_batch_status(args.task)
        print(json.dumps(status, ensure_ascii=False, indent=2) if args.json else _render_v2_status(status))
        return 0
    if command == "package":
        with build_client(config) as client:
            dest = client.v2_batch_package(args.task, args.out)
        if args.json:
            print(json.dumps({"taskId": args.task, "path": str(dest)}, ensure_ascii=False))
        else:
            print(f"交付包已写入：{dest}")
        return 0
    if command == "cancel":
        with build_client(config) as client:
            canceled = client.v2_cancel_batch(args.task)
        if args.json:
            print(json.dumps(canceled, ensure_ascii=False, indent=2))
        else:
            print(f"批次 {canceled.get('taskId')}：{canceled.get('status')}"
                  f"（cancellationRequested={canceled.get('cancellationRequested')}）")
        return 0
    raise ValueError(f"未知 v2 子命令：{command}")


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    from .env_file import load_env_file

    try:
        load_env_file()
    except ValueError as exc:
        print(f"环境配置文件错误：{exc}", file=sys.stderr)
        return 2
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        configure_logging()
    except ValueError as exc:
        print(f"日志配置错误：{exc}", file=sys.stderr)
        return 2
    try:
        return _dispatch(parser, args)
    except KeyboardInterrupt:
        print("已中断。", file=sys.stderr)
        return 130
    except PolicyGuardError as exc:
        detail = f"（HTTP {exc.status}）" if exc.status else ""
        print(f"错误：请求 PolicyGuard 失败{detail}：{exc.message}", file=sys.stderr)
        return 1
    except ScannerError as exc:
        print(f"错误：扫描失败：{exc.message}（{exc.code}）", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"错误：文件不存在：{exc}", file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # unexpected bug: concise by default, full traceback at DEBUG
        command = getattr(args, "command", "?")
        logger.error("command %s failed unexpectedly: %s: %s", command, type(exc).__name__, exc)
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug("command %s traceback:\n%s", command, traceback.format_exc())
        print(f"错误：未预期异常 {type(exc).__name__}: {exc}", file=sys.stderr)
        if os.environ.get("PG_AGENT_DEBUG", "").strip().lower() in ("1", "true", "yes", "on"):
            raise
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
