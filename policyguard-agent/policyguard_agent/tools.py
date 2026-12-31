"""Tool registry shared by the MCP server and the built-in agent runtime."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlparse

from .brain import LLMAdvisor
from .client import build_client
from .config import AgentConfig
from .errors import PolicyGuardError
from .models import Defect
from .package import augment_package_zip, inspect_package, safe_extract, summary_text, write_package_pdf
from .path_guard import PathGuard
from .tool_policy import ToolPolicy
from .type_aliases import JsonDict

logger = logging.getLogger(__name__)


DEFECT_SCHEMA = {
    "type": "object",
    "description": "单条上游已确认缺陷；filePath 为相对 ZIP 根目录的 / 分隔路径，lineNum 从 1 开始。",
    "properties": {
        "defectId": {"type": "string", "description": "上游缺陷唯一 ID"},
        "filePath": {"type": "string", "description": "相对源码 ZIP 根目录的路径，使用 /"},
        "lineNum": {"type": "integer", "minimum": 1, "description": "缺陷行号"},
        "ruleName": {"type": "string", "description": "缺陷规则名或漏洞类型"},
        "cweId": {"type": "string", "description": "可选，CWE-xx；存在时优先用于类型映射"},
        "severity": {"type": "string", "description": "可选，上游等级名称"},
    },
    "required": ["defectId", "filePath", "lineNum", "ruleName"],
}


def _schema(properties: dict[str, Any], required: list[str] | None = None) -> JsonDict:
    schema: JsonDict = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


TOOL_SPECS: list[JsonDict] = [
    {
        "name": "pg_health",
        "description": "探活 PolicyGuard 服务（只读，不创建任务）。",
        "inputSchema": _schema({}),
    },
    {
        "name": "pg_upload_project",
        "description": "上传项目源码 ZIP，返回项目 ID。重复上传同一 project_id 会原子切换源码。",
        "inputSchema": _schema(
            {
                "project_id": {"type": "string", "minLength": 1},
                "zip_path": {"type": "string", "description": "本地源码 ZIP 绝对路径"},
            },
            ["project_id", "zip_path"],
        ),
    },
    {
        "name": "pg_create_task",
        "description": "为单条缺陷创建异步任务，返回 taskId（状态 PENDING）。",
        "inputSchema": _schema(
            {
                "project_id": {"type": "string", "minLength": 1},
                "defect": DEFECT_SCHEMA,
            },
            ["project_id", "defect"],
        ),
    },
    {
        "name": "pg_task_status",
        "description": "查询任务状态：PENDING/RUNNING/SUCCESS/FAILED/CANCELED，SUCCESS 时附带生成结果。",
        "inputSchema": _schema({"task_id": {"type": "string", "minLength": 1}}, ["task_id"]),
    },
    {
        "name": "pg_download_package",
        "description": "在任务 SUCCESS 后下载并安全解压交付包，返回文件清单、报告摘要、产品与模板信息。",
        "inputSchema": _schema(
            {
                "task_id": {"type": "string", "minLength": 1},
                "dest_dir": {"type": "string", "description": "可选，解压目录；默认工作目录下 packages/<taskId>"},
            },
            ["task_id"],
        ),
    },
    {
        "name": "pg_cancel_task",
        "description": "取消未完成任务；重复取消幂等，已结束任务返回 409。",
        "inputSchema": _schema({"task_id": {"type": "string", "minLength": 1}}, ["task_id"]),
    },
    {
        "name": "pg_v2_batch",
        "description": (
            "v2 批次：上传源码 ZIP 与动态验证证据交接 ZIP，按漏洞列表创建批次（Idempotency-Key 幂等），"
            "默认等待终态，可选下载交付 ZIP。"
        ),
        "inputSchema": _schema(
            {
                "project_id": {"type": "string", "minLength": 1},
                "source_zip": {"type": "string", "description": "本地源码 ZIP 绝对路径"},
                "handoff_zip": {"type": "string", "description": "本地动态验证证据交接 ZIP 绝对路径"},
                "defects": {"type": "array", "items": {"type": "object"},
                            "description": "漏洞列表（1-1000 条）"},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
                "wait": {"type": "boolean", "description": "可选，默认 true：等待批次终态"},
                "timeout_seconds": {"type": "number", "description": "可选，等待超时秒数（默认 300）"},
                "package_out": {"type": "string", "description": "可选，成功时下载交付 ZIP 的保存路径"},
            },
            ["project_id", "source_zip", "handoff_zip", "defects", "idempotency_key"],
        ),
    },
    {
        "name": "pg_v2_batch_status",
        "description": "查询 v2 批次状态与进度（终态返回 results）。",
        "inputSchema": _schema({"task_id": {"type": "string", "minLength": 1}}, ["task_id"]),
    },
    {
        "name": "pg_v2_cancel_batch",
        "description": "请求取消 v2 批次（已终止任务返回 409）。",
        "inputSchema": _schema({"task_id": {"type": "string", "minLength": 1}}, ["task_id"]),
    },
    {
        "name": "pg_inspect_package",
        "description": "只读检查本地已解压的交付包（清单、报告、模板、产品）。",
        "inputSchema": _schema({"package_dir": {"type": "string", "minLength": 1}}, ["package_dir"]),
    },
    {
        "name": "pg_plan_binding",
        "description": "生成 bindings.json 片段供运维人工合并到服务端 integration/bindings.json；本工具不会修改服务端。",
        "inputSchema": _schema(
            {
                "project_id": {"type": "string", "minLength": 1},
                "target_base_url": {"type": "string", "description": "业务真实地址，http(s):// 开头"},
                "routes": {
                    "type": "object",
                    "description": "可选，filePath:lineNum -> {path, method}",
                    "additionalProperties": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}, "method": {"type": "string"}},
                        "required": ["path"],
                    },
                },
                "out_path": {"type": "string", "description": "可选输出文件路径"},
            },
            ["project_id", "target_base_url"],
        ),
    },
    {
        "name": "pg_run",
        "description": (
            "批量编排一步完成：上传源码 ZIP → 逐缺陷建任务 → 轮询 → 取包 → 校验 → 报告；"
            "支持 remote 与 local 引擎，返回 counts/outcomes 与 run_summary.json 路径；不自动部署。"
        ),
        "inputSchema": _schema(
            {
                "project_id": {"type": "string", "minLength": 1},
                "source_path": {"type": "string", "description": "本地源码 ZIP 绝对路径"},
                "defects": {"type": "array", "items": DEFECT_SCHEMA, "description": "缺陷数组（与 defects_path 二选一）"},
                "defects_path": {"type": "string", "description": "缺陷 JSON/JSONL 文件路径（与 defects 二选一）"},
                "workers": {"type": "integer", "minimum": 1, "maximum": 16},
                "approval": {"type": "string", "enum": ["strict", "report"]},
                "output_dir": {"type": "string", "description": "运行输出根目录"},
                "run_dir": {"type": "string", "description": "可选，指定已有运行目录"},
            },
            ["project_id", "source_path"],
        ),
    },
    {
        "name": "pg_generate_policy",
        "description": (
            "策略生成：由已确认漏洞（VulnRecord JSON 或文件）生成厂商无关策略 IR，执行完整性与冲突校验，"
            "并渲染产品配置（默认全部四类）；与 /api/v1/policies/generate 同一实现，本地完成，不修改服务端、不自动部署。"
        ),
        "inputSchema": _schema(
            {
                "vuln": {"type": "object", "description": "VulnRecord JSON 对象（与 vuln_path 二选一）"},
                "vuln_path": {"type": "string", "description": "VulnRecord JSON 文件路径（与 vuln 二选一）"},
                "targets": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["all", "abstract", "modsecurity", "openrasp", "apisix"]},
                    "minItems": 1,
                    "description": "可选，渲染目标，默认 [\"all\"] 渲染全部四类；[\"abstract\"] 仅通用抽象格式",
                },
                "existing_rules": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "可选，已有策略规则数组（参与冲突/冗余校验）",
                },
                "ttl_hours": {"type": "integer", "minimum": 1, "description": "可选，策略有效期（小时），默认 72"},
            }
        ),
    },
    {
        "name": "pg_validate_policy",
        "description": (
            "策略校验：对策略 IR 执行完整性/冲突校验（可选传入漏洞做覆盖度校验、已有规则做冲突校验），"
            "返回 ValidationReport；与 /api/v1/policies/validate 同一实现。"
        ),
        "inputSchema": _schema(
            {
                "policy": {"type": "object", "description": "Policy JSON 对象"},
                "vuln": {"type": "object", "description": "可选，VulnRecord JSON 对象"},
                "vuln_path": {"type": "string", "description": "可选，VulnRecord JSON 文件路径（与 vuln 二选一）"},
                "existing_rules": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "可选，已有策略规则数组",
                },
            },
            ["policy"],
        ),
    },
    {
        "name": "pg_render_policy",
        "description": "策略渲染：将策略 IR 渲染为指定产品配置（abstract / modsecurity / openrasp / apisix）。",
        "inputSchema": _schema(
            {
                "policy": {"type": "object", "description": "Policy JSON 对象"},
                "target": {"type": "string", "enum": ["abstract", "modsecurity", "openrasp", "apisix"]},
            },
            ["policy", "target"],
        ),
    },
    {
        "name": "pg_export_policy",
        "description": (
            "策略文档导出：由已确认漏洞（VulnRecord JSON 或文件）生成策略与校验结果并导出 Word (docx) 报告"
            "（对应 0.5.7 /api/v1/policies/export）；本地生成，不修改服务端、不自动部署。"
        ),
        "inputSchema": _schema(
            {
                "vuln": {"type": "object", "description": "VulnRecord JSON 对象（与 vuln_path 二选一）"},
                "vuln_path": {"type": "string", "description": "VulnRecord JSON 文件路径（与 vuln 二选一）"},
                "targets": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["all", "abstract", "modsecurity", "openrasp", "apisix"]},
                    "minItems": 1,
                    "description": "可选，渲染目标，默认 [\"abstract\"]；[\"all\"] 渲染全部四类",
                },
                "existing_rules": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "可选，已有策略规则数组",
                },
                "out_path": {"type": "string", "description": "可选，docx 输出路径；默认工作目录 exports/<文件名>"},
                "include_base64": {
                    "type": "boolean",
                    "description": "可选，返回 docxBase64（默认 false，不把二进制放进上下文）",
                },
            }
        ),
    },
    {
        "name": "pg_strategy_types",
        "description": "查询内置策略类型与漏洞类型到策略类型的映射（只读，不创建任务）。",
        "inputSchema": _schema({}),
    },
    {
        "name": "pg_analyze_policy",
        "description": (
            "策略分析核心（对应 /api/v1/analyze/policy）：对 finding 或已确认漏洞生成 0.5.7 规则引擎基线策略，"
            "返回 analysis.thinking（Harness 编排 + 智能体推理过程）；可选 OpenAI 兼容 LLM 提案/解释/多轮多数"
            "（PG_AGENT_LLM_PROFILES 白名单 llm_profile）；无策略映射的候选 finding 在 LLM 激活时使用通用 draft 基线；"
            "提供 visual_report_out / pdf_report_out 时分别写出 PPT 风格可视化分析报告 HTML 与 Agent 原生 PDF"
            "（直接在 harness 内打开/下载，无需浏览器打印）；不修改服务端、不自动部署。"
        ),
        "inputSchema": _schema(
            {
                "kind": {"type": "string", "enum": ["finding", "vulnerability"], "description": "可选；未提供时按 finding/vuln 推断"},
                "scan": {"type": "object", "description": "finding 模式必填：project_id/target_base_url/target_status/input_type 等"},
                "finding": {"type": "object", "description": "finding 模式必填：finding_id/vuln_type/file/line/route/method 等（可含 source_context）"},
                "vuln": {"type": "object", "description": "vulnerability 模式必填：VulnRecord JSON"},
                "override": {"type": "object", "description": "可选：finding 的 path/method 覆盖"},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 168, "description": "可选，默认 72"},
                "source_context": {"type": ["string", "object"], "description": "可选：有界源码片段（字符串或含 code/file/line/start_line/end_line 的对象）"},
                "rounds": {"type": "integer", "minimum": 1, "maximum": 5, "description": "可选：LLM 轮数 1-5（默认 PG_AGENT_ANALYSIS_ROUNDS）"},
                "llm_profile": {"type": "string", "minLength": 1, "description": "可选：PG_AGENT_LLM_PROFILES 白名单中的模型配置名"},
                "visual_report_out": {"type": "string", "minLength": 1, "description": "可选：PPT 风格可视化分析报告（HTML）输出路径"},
                "pdf_report_out": {"type": "string", "minLength": 1, "description": "可选：Agent 原生 PDF 报告输出路径（可直接在 harness 内打开/下载）"},
            }
        ),
    },
    {
        "name": "pg_evaluate",
        "description": (
            "对内置固化样本集执行策略生成率与校验准确率评估（只读本地计算，不修改数据、不调用服务）；"
            "返回 generation/checks 汇总与 details。"
        ),
        "inputSchema": _schema(
            {
                "summary_only": {"type": "boolean", "description": "可选，仅返回汇总指标不含 details，默认 false"},
            }
        ),
    },
    {
        "name": "pg_monitor",
        "description": (
            "监控快照（只读）：引擎模式/版本、semgrep-core 与规则可用性、服务探活、引擎数据目录"
            "（项目/修订/任务状态/bindings）以及输出目录运行计数与最近一次运行摘要。"
        ),
        "inputSchema": _schema(
            {
                "output_dir": {"type": "string", "description": "可选，覆盖运行输出目录（默认配置的 output_dir）"},
                "include_service": {"type": "boolean", "description": "可选，是否执行服务探活，默认 true"},
            }
        ),
    },
    {
        "name": "pg_runs",
        "description": "列出历史运行（只读，按时间倒序）：runId、项目、计数、起止时间、runDir/summaryPath；可按 project_id 过滤。",
        "inputSchema": _schema(
            {
                "output_dir": {"type": "string", "description": "可选，覆盖运行输出目录"},
                "project_id": {"type": "string", "description": "可选，按项目 ID 过滤"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "最多返回条数，默认 20"},
            }
        ),
    },
    {
        "name": "pg_run_report",
        "description": (
            "读取一次运行的完整报告（只读）：计数、逐条结果，以及失败/模板/待审批/需人工处理分组；"
            "返回 run_summary.md 路径，可选包含 Markdown 全文。"
        ),
        "inputSchema": _schema(
            {
                "run_dir": {"type": "string", "description": "运行目录（与 run_id 二选一）"},
                "run_id": {"type": "string", "description": "运行 ID（在 output_dir 下查找；与 run_dir 二选一）"},
                "output_dir": {"type": "string", "description": "可选，run_id 查找时的输出根目录"},
                "include_markdown": {"type": "boolean", "description": "可选，是否包含 run_summary.md 全文，默认 true"},
            }
        ),
    },
    {
        "name": "pg_scan_source",
        "description": (
            "本地静态扫描源码 ZIP 或目录（内置引擎 + semgrep-core，结果为候选发现）；"
            "可导出 defects JSON 供 pg-agent run --defects 使用。不依赖 PolicyGuard 服务。"
        ),
        "inputSchema": _schema(
            {
                "source_path": {"type": "string", "description": "本地源码 ZIP 或目录路径"},
                "description_path": {"type": "string", "description": "可选，代码说明文件（TXT/MD/DOCX）"},
                "defects_out": {"type": "string", "description": "可选，将候选发现导出为缺陷清单 JSON 的路径"},
                "timeout_seconds": {"type": "number", "minimum": 0.1, "description": "可选，扫描总预算秒数（默认 60 或环境变量）"},
                "rule_timeout_seconds": {"type": "number", "minimum": 0.1, "description": "可选，单规则单文件 Semgrep 超时秒数（默认 3）"},
                "max_file_bytes": {"type": "integer", "minimum": 1, "description": "可选，单文件大小上限字节（默认 2097152）"},
                "jobs": {"type": "integer", "minimum": 1, "maximum": 16, "description": "可选，Semgrep 并发核数（默认 min(4, CPU)）"},
                "max_findings": {"type": "integer", "minimum": 0, "description": "可选，最大发现数（0 不限，默认 0）"},
                "memory_mb": {"type": "integer", "minimum": 16, "description": "可选，Semgrep 内存上限 MiB（默认 512）"},
                "include_tests": {
                    "type": "boolean",
                    "description": "可选，是否扫描测试目录/测试文件（默认 false；默认排除 tests/、*.test.js、*_test.go 等）",
                },
            },
            ["source_path"],
        ),
    },
    {
        "name": "pg_advise",
        "description": (
            "调用可选 OpenAI 兼容 LLM 审核运行摘要或交付包检查结果（需 PG_AGENT_LLM_BASE_URL、"
            "PG_AGENT_LLM_MODEL，可选 PG_AGENT_LLM_API_KEY）；仅返回提示，不改变任务状态、审批或部署。"
        ),
        "inputSchema": _schema(
            {
                "summary": {"type": "object", "description": "可选，run_summary.json 结构化的运行摘要"},
                "run_dir": {"type": "string", "description": "可选，运行目录或 run_summary.json 路径"},
                "package_dir": {"type": "string", "description": "可选，已解压的交付包目录"},
                "model": {"type": "string", "description": "可选，覆盖模型名（默认 PG_AGENT_LLM_MODEL）"},
            }
        ),
    },
]


PATH_ARG_KEYS: frozenset[str] = frozenset({
    "zip_path", "dest_dir", "package_dir", "out_path", "source_path", "defects_path",
    "output_dir", "run_dir", "vuln_path", "description_path", "defects_out",
    "visual_report_out",
    "pdf_report_out",
    "source_zip", "handoff_zip", "package_out",
})


class ToolRegistry:
    def __init__(self, config: AgentConfig, work_dir: str | Path | None = None,
                 policy: ToolPolicy | None = None):
        self.config = config
        self.work_dir = Path(work_dir or "pg_agent_mcp")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.client = build_client(config)
        self.policy = policy or ToolPolicy.from_config(config)
        self.path_guard = PathGuard.from_config(config.allowed_roots)

    def close(self) -> None:
        self.client.close()

    def specs(self) -> list[JsonDict]:
        return TOOL_SPECS

    def policy_summary(self) -> JsonDict:
        return self.policy.summary()

    def call(self, name: str, arguments: JsonDict | None) -> JsonDict:
        arguments = arguments or {}
        handler = getattr(self, f"_tool_{name}", None)
        if handler is None:
            return {"ok": False, "error": {"type": "UnknownTool", "message": f"unknown tool: {name}"}}
        denied = self.policy.authorize(name)
        if denied is not None:
            return {"ok": False, "tool": name, "error": denied}
        limited = self.policy.check_rate_limit(name)
        if limited is not None:
            return {
                "ok": False,
                "tool": name,
                "error": {
                    "type": "RateLimited",
                    "message": (
                        f"工具 {name} 触发速率限制（{limited['limit']} 次 / {limited['windowSeconds']}s），"
                        f"请 {limited['retryAfterSeconds']}s 后重试"
                    ),
                    **limited,
                },
            }
        try:
            self._check_paths(name, arguments)
            data = handler(arguments)
            return {"ok": True, "tool": name, "data": data}
        except PolicyGuardError as exc:
            return {
                "ok": False,
                "tool": name,
                "error": {
                    "type": "PolicyGuardError",
                    "status": exc.status,
                    "message": exc.message,
                    "retryable": exc.retryable,
                },
            }
        except ValueError as exc:
            error: JsonDict = {"type": type(exc).__name__, "message": str(exc)}
            code = getattr(exc, "code", None)
            if isinstance(code, str) and code:
                error["code"] = code
            return {"ok": False, "tool": name, "error": error}
        except (FileNotFoundError, OSError) as exc:
            return {"ok": False, "tool": name, "error": {"type": type(exc).__name__, "message": str(exc)}}

    def _check_paths(self, name: str, args: JsonDict) -> None:
        guard = self.path_guard
        if not guard.enabled:
            return
        for key in PATH_ARG_KEYS:
            value = args.get(key)
            if value in (None, ""):
                continue
            if isinstance(value, (str, Path)):
                guard.check(value, label=f"{name}.{key}")
        if name == "pg_download_package":
            guard.check(self.work_dir / "packages", label=f"{name}.packages")
        elif name == "pg_plan_binding" and not args.get("out_path"):
            guard.check(self.work_dir / "bindings_fragment.json", label=f"{name}.out_path")
        elif name == "pg_export_policy" and not args.get("out_path"):
            guard.check(self.work_dir / "exports", label=f"{name}.out_path")
        elif name in {"pg_run", "pg_monitor", "pg_runs", "pg_run_report"} and not args.get("output_dir"):
            guard.check(self.config.output_dir, label=f"{name}.output_dir")

    # --------------------------------------------------------------- handlers
    def _tool_pg_health(self, args: JsonDict) -> JsonDict:
        return self.client.health()

    def _tool_pg_upload_project(self, args: JsonDict) -> JsonDict:
        return self.client.upload_project(args["project_id"], args["zip_path"])

    def _tool_pg_create_task(self, args: JsonDict) -> JsonDict:
        defect = Defect.from_mapping(args["defect"])
        payload = defect.to_payload()
        response = self.client.create_task(args["project_id"], payload)
        response["defect"] = payload
        return response

    def _tool_pg_task_status(self, args: JsonDict) -> JsonDict:
        return self.client.task_status(args["task_id"])

    def _tool_pg_download_package(self, args: JsonDict) -> JsonDict:
        task_id = args["task_id"]
        status = self.client.task_status(task_id)
        if status.get("status") != "SUCCESS":
            raise PolicyGuardError(
                409,
                f"任务尚未成功（{status.get('status')}），不能取包",
                {"status": status.get("status"), "message": status.get("message", "")},
            )
        dest = Path(args.get("dest_dir") or self.work_dir / "packages" / task_id)
        zip_path = self.work_dir / "packages" / f"{task_id}.zip"
        self.client.download_package(task_id, zip_path)
        augment_package_zip(zip_path)
        safe_extract(zip_path, dest)
        try:
            if not (dest / "防护报告.pdf").is_file():
                write_package_pdf(dest)
        except Exception as exc:
            logger.warning("package PDF generation failed for %s: %s", task_id, exc)
        info = inspect_package(dest)
        return {
            "task": status,
            "zipPath": str(zip_path),
            "package": info,
            "summary": summary_text(info),
        }

    def _tool_pg_cancel_task(self, args: JsonDict) -> JsonDict:
        return self.client.cancel_task(args["task_id"])

    def _wait_v2_batch(self, task_id: str, timeout: float) -> JsonDict:
        deadline = time.monotonic() + max(0.1, timeout)
        while True:
            status = self.client.v2_batch_status(task_id)
            if str(status.get("status")) not in {"PENDING", "RUNNING"}:
                return status
            if time.monotonic() >= deadline:
                raise PolicyGuardError(None, f"等待 v2 批次超时：{task_id}", {"taskId": task_id})
            time.sleep(0.2)

    def _tool_pg_v2_batch(self, args: JsonDict) -> JsonDict:
        project_id = str(args["project_id"])
        defects = args.get("defects")
        if not isinstance(defects, list) or not defects:
            raise ValueError("defects 必须是非空数组（1-1000 条）")
        archive = self.client.v2_upload_project(project_id, str(args["source_zip"]))
        package = self.client.v2_upload_verification_package(
            project_id, str(archive["sourceArchiveId"]), str(args["handoff_zip"]))
        payload: JsonDict = {
            "sourceArchiveId": archive["sourceArchiveId"],
            "verificationPackageId": package["verificationPackageId"],
            "dynamicVerifyJobId": package["dynamicVerifyJobId"],
            "defects": defects,
        }
        created = self.client.v2_create_batch(project_id, payload, str(args["idempotency_key"]))
        task_id = str(created["taskId"])
        result: JsonDict = {"project": archive, "evidence": package, "batch": created}
        if bool(args.get("wait", True)):
            final = self._wait_v2_batch(task_id, float(args.get("timeout_seconds", 300)))
            result["status"] = final
            package_out = args.get("package_out")
            if (isinstance(package_out, str) and package_out
                    and final.get("status") in {"SUCCESS", "PARTIAL_SUCCESS"}):
                dest = self.client.v2_batch_package(task_id, package_out)
                result["packagePath"] = str(dest)
        return result

    def _tool_pg_v2_batch_status(self, args: JsonDict) -> JsonDict:
        return self.client.v2_batch_status(str(args["task_id"]))

    def _tool_pg_v2_cancel_batch(self, args: JsonDict) -> JsonDict:
        return self.client.v2_cancel_batch(str(args["task_id"]))

    def _tool_pg_inspect_package(self, args: JsonDict) -> JsonDict:
        info = inspect_package(args["package_dir"])
        return {"package": info, "summary": summary_text(info)}

    def _tool_pg_plan_binding(self, args: JsonDict) -> JsonDict:
        project_id = args["project_id"]
        target = args["target_base_url"].strip()
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("target_base_url 必须是 http(s):// 开头的真实地址")
        routes: dict[str, Any] = {}
        for key, value in (args.get("routes") or {}).items():
            if not isinstance(value, dict) or not _valid_route_path(value.get("path")):
                raise ValueError(f"routes[{key!r}] 缺少合法 path")
            routes[key] = {
                "path": value["path"],
                "method": str(value.get("method") or "*").upper(),
            }
        fragment = {project_id: {"targetBaseUrl": target, "routes": routes}}
        out = Path(args.get("out_path") or self.work_dir / "bindings_fragment.json")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(fragment, ensure_ascii=False, indent=2), encoding="utf-8")
        if getattr(self.config, "engine", "local") == "local":
            note = (
                "本地引擎：请将该片段合并到 "
                f"{Path(self.config.engine_data_dir).expanduser().resolve() / 'bindings.json'}；"
                "本工具不会自动写入。"
            )
        else:
            note = "请由运维人员将该片段合并到服务端数据目录 integration/bindings.json；本工具不会修改服务端。"
        return {
            "outPath": str(out),
            "fragment": fragment,
            "note": note,
        }

    def _tool_pg_run(self, args: JsonDict) -> JsonDict:
        from dataclasses import replace

        from .models import Defect, load_defects
        from .orchestrator import Orchestrator

        defects_path = args.get("defects_path")
        raw_defects = args.get("defects")
        if defects_path:
            defects = load_defects(defects_path)
        elif isinstance(raw_defects, list) and raw_defects:
            defects = []
            seen: set[str] = set()
            for item in raw_defects:
                defect = Defect.from_mapping(item)
                if defect.defect_id in seen:
                    continue
                seen.add(defect.defect_id)
                defects.append(defect)
        else:
            raise ValueError("必须提供非空的 defects 数组或 defects_path")
        overrides: dict[str, Any] = {}
        if args.get("workers") is not None:
            overrides["workers"] = int(args["workers"])
        if args.get("approval") is not None:
            overrides["approval"] = args["approval"]
        if args.get("output_dir") is not None:
            overrides["output_dir"] = args["output_dir"]
        config = replace(self.config, **overrides) if overrides else self.config
        orchestrator = Orchestrator(config)
        try:
            summary = orchestrator.run(
                project_id=args["project_id"],
                zip_path=args["source_path"],
                defects=defects,
                run_dir=args.get("run_dir"),
            )
        finally:
            orchestrator.close()
        payload = summary.to_dict()
        payload["ok"] = True
        payload["summaryPath"] = str(Path(summary.run_dir) / "run_summary.json")
        return payload

    def _load_vuln(self, args: JsonDict) -> Any:
        from policyguard_engine.models.vuln import VulnRecord

        raw = args.get("vuln")
        if raw is None and args.get("vuln_path"):
            raw = json.loads(Path(args["vuln_path"]).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("必须提供 vuln 对象或 vuln_path（VulnRecord JSON）")
        return VulnRecord.model_validate(raw)

    def _tool_pg_generate_policy(self, args: JsonDict) -> JsonDict:
        from .policies import generate_policy_document

        vuln = self._load_vuln(args)
        ttl_hours: int | None = None
        if args.get("ttl_hours") is not None:
            raw_ttl = args["ttl_hours"]
            if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
                raise ValueError("ttl_hours 必须为 >= 1 的整数")
            ttl_hours = raw_ttl
        payload: JsonDict = {
            "vuln": vuln.model_dump(mode="json"),
            "targets": args["targets"] if args.get("targets") is not None else ["all"],
            "existing_rules": args.get("existing_rules") or [],
        }
        document = generate_policy_document(payload, ttl_hours=ttl_hours)
        validation = document["validation"]
        return {
            "policy": document["policy"],
            "validation": validation,
            "integrityPassed": validation["integrity_passed"],
            "conflictFree": validation["conflict_free"],
            "rendered": document["rendered"],
        }

    def _tool_pg_validate_policy(self, args: JsonDict) -> JsonDict:
        from .policies import validate_policy_document

        raw_policy = args.get("policy")
        if not isinstance(raw_policy, dict):
            raise ValueError("policy 必须是 JSON 对象")
        payload: JsonDict = {"policy": raw_policy}
        if args.get("vuln") is not None or args.get("vuln_path"):
            payload["vuln"] = self._load_vuln(args).model_dump(mode="json")
        if args.get("existing_rules") is not None:
            payload["existing_rules"] = args["existing_rules"]
        return validate_policy_document(payload)

    def _tool_pg_render_policy(self, args: JsonDict) -> JsonDict:
        from .policies import render_policy_document

        return render_policy_document({"policy": args.get("policy"), "target": args.get("target")})

    def _tool_pg_export_policy(self, args: JsonDict) -> JsonDict:
        from .policies import export_policy

        vuln = self._load_vuln(args)
        payload: JsonDict = {
            "vuln": vuln.model_dump(mode="json"),
            "targets": args["targets"] if args.get("targets") is not None else ["abstract"],
            "existing_rules": args.get("existing_rules") or [],
        }
        return export_policy(
            payload,
            out_path=args.get("out_path") or None,
            base_dir=self.work_dir,
            include_base64=bool(args.get("include_base64", False)),
        )

    def _tool_pg_monitor(self, args: JsonDict) -> JsonDict:
        from .monitor import monitor_snapshot

        return monitor_snapshot(
            self.config,
            self.client,
            output_dir=args.get("output_dir") or None,
            include_service=bool(args.get("include_service", True)),
        )

    def _tool_pg_runs(self, args: JsonDict) -> JsonDict:
        from .monitor import list_runs

        output_dir = args.get("output_dir") or self.config.output_dir
        return list_runs(
            output_dir,
            limit=int(args.get("limit") or 20),
            project_id=args.get("project_id") or None,
        )

    def _tool_pg_run_report(self, args: JsonDict) -> JsonDict:
        from .monitor import run_report

        return run_report(
            run_dir=args.get("run_dir") or None,
            run_id=args.get("run_id") or None,
            output_dir=args.get("output_dir") or self.config.output_dir,
            include_markdown=bool(args.get("include_markdown", True)),
        )

    def _tool_pg_scan_source(self, args: JsonDict) -> JsonDict:
        from policyguard_engine.scanning import ScannerError

        from .scan import findings_to_defects, scan_source

        budget: JsonDict = {}
        for key in ("timeout_seconds", "rule_timeout_seconds", "max_file_bytes", "jobs",
                    "max_findings", "memory_mb", "include_tests"):
            if args.get(key) is not None:
                budget[key] = args[key]
        try:
            result = scan_source(
                args["source_path"],
                description=args.get("description_path") or None,
                defects_out=args.get("defects_out") or None,
                budget=budget or None,
            )
        except ScannerError as exc:
            raise ValueError(f"{exc.code}: {exc.message}") from exc
        return {
            "source": result["source"],
            "engine": result["engine"],
            "status": result["status"],
            "filesScanned": result["files_scanned"],
            "findings": result["findings"],
            "warnings": result.get("warnings", []),
            "diagnostics": result.get("diagnostics", {}),
            "defects": findings_to_defects(result),
            "defectsOut": args.get("defects_out"),
        }

    def _tool_pg_strategy_types(self, args: JsonDict) -> JsonDict:
        from .evaluation import strategy_types

        return strategy_types()

    def _tool_pg_analyze_policy(self, args: JsonDict) -> JsonDict:
        from policyguard_engine.core.visual_report import VISUAL_REPORT_FILENAME

        from .analysis import analyze_policy
        from .analysis_report import analysis_pdf, analysis_visual_report
        from .report_pdf import PDF_MEDIA_TYPE, VISUAL_REPORT_PDF_FILENAME

        payload: JsonDict = {}
        for key in ("kind", "scan", "finding", "vuln", "override", "ttl_hours", "source_context", "rounds", "llm_profile"):
            if key in args and args[key] is not None:
                payload[key] = args[key]
        result = analyze_policy(payload)
        visual_out = args.get("visual_report_out")
        if isinstance(visual_out, str) and visual_out.strip():
            target = Path(visual_out).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True)
            html = analysis_visual_report(payload, result)
            target.write_text(html, encoding="utf-8", newline="\n")
            result["visualReport"] = {
                "path": str(target),
                "bytes": len(html.encode("utf-8")),
                "filename": VISUAL_REPORT_FILENAME,
            }
        pdf_out = args.get("pdf_report_out")
        if isinstance(pdf_out, str) and pdf_out.strip():
            target = Path(pdf_out).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True)
            content = analysis_pdf(payload, result)
            target.write_bytes(content)
            result["visualReportPdf"] = {
                "path": str(target),
                "bytes": len(content),
                "filename": VISUAL_REPORT_PDF_FILENAME,
                "mediaType": PDF_MEDIA_TYPE,
            }
        return result

    def _tool_pg_evaluate(self, args: JsonDict) -> JsonDict:
        from .evaluation import evaluate_samples

        return evaluate_samples(summary_only=bool(args.get("summary_only", False)))

    def _tool_pg_advise(self, args: JsonDict) -> JsonDict:
        advisor = LLMAdvisor.from_env(args.get("model") or None)
        if not advisor.enabled:
            raise ValueError(
                "LLM advisor 未启用：请设置 PG_AGENT_LLM_BASE_URL 与 PG_AGENT_LLM_MODEL"
                "（可选 PG_AGENT_LLM_API_KEY）"
            )
        provided = [key for key in ("summary", "run_dir", "package_dir") if key in args and args[key] not in (None, "")]
        if len(provided) != 1:
            raise ValueError("必须且只能提供 summary、run_dir、package_dir 之一")

        if provided[0] == "summary":
            payload = args["summary"]
            if not isinstance(payload, dict):
                raise ValueError("summary 必须是 JSON 对象")
            source = "summary"
        elif provided[0] == "run_dir":
            path = Path(args["run_dir"])
            summary_path = path if path.is_file() else path / "run_summary.json"
            if not summary_path.is_file():
                raise FileNotFoundError(f"未找到运行摘要: {summary_path}")
            try:
                payload = json.loads(summary_path.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise ValueError(f"运行摘要不是合法 JSON: {exc}") from exc
            if not isinstance(payload, dict):
                raise ValueError("run_summary.json 必须是 JSON 对象")
            source = str(summary_path)
        else:
            package_dir = Path(args["package_dir"])
            info = inspect_package(package_dir)
            payload = {"package": info, "summary": summary_text(info)}
            source = str(package_dir)

        note = advisor.review(payload)
        if not note:
            raise ValueError("LLM 审核失败或返回为空（检查端点、模型、密钥与网络）")
        return {
            "enabled": True,
            "model": advisor.model,
            "source": source,
            "note": note,
            "advisoryOnly": True,
        }


def _valid_route_path(value: object) -> bool:
    return isinstance(value, str) and value.startswith("/") and " " not in value
