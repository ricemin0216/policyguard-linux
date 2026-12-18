"""Tool registry shared by the MCP server and the built-in agent runtime."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from .brain import LLMAdvisor
from .client import build_client
from .config import AgentConfig
from .errors import PolicyGuardError
from .models import Defect
from .package import inspect_package, safe_extract, summary_text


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


def _schema(properties: dict, required: list[str] | None = None) -> dict:
    schema = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


TOOL_SPECS = [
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


class ToolRegistry:
    def __init__(self, config: AgentConfig, work_dir: str | Path | None = None):
        self.config = config
        self.work_dir = Path(work_dir or "pg_agent_mcp")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.client = build_client(config)

    def close(self) -> None:
        self.client.close()

    def specs(self) -> list[dict]:
        return TOOL_SPECS

    def call(self, name: str, arguments: dict | None) -> dict:
        arguments = arguments or {}
        handler = getattr(self, f"_tool_{name}", None)
        if handler is None:
            return {"ok": False, "error": {"type": "UnknownTool", "message": f"unknown tool: {name}"}}
        try:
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
        except (ValueError, FileNotFoundError, OSError) as exc:
            return {"ok": False, "tool": name, "error": {"type": type(exc).__name__, "message": str(exc)}}

    # --------------------------------------------------------------- handlers
    def _tool_pg_health(self, args: dict) -> dict:
        return self.client.health()

    def _tool_pg_upload_project(self, args: dict) -> dict:
        return self.client.upload_project(args["project_id"], args["zip_path"])

    def _tool_pg_create_task(self, args: dict) -> dict:
        defect = Defect.from_mapping(args["defect"])
        response = self.client.create_task(args["project_id"], defect.to_payload())
        response["defect"] = defect.to_payload()
        return response

    def _tool_pg_task_status(self, args: dict) -> dict:
        return self.client.task_status(args["task_id"])

    def _tool_pg_download_package(self, args: dict) -> dict:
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
        safe_extract(zip_path, dest)
        info = inspect_package(dest)
        return {
            "task": status,
            "zipPath": str(zip_path),
            "package": info,
            "summary": summary_text(info),
        }

    def _tool_pg_cancel_task(self, args: dict) -> dict:
        return self.client.cancel_task(args["task_id"])

    def _tool_pg_inspect_package(self, args: dict) -> dict:
        info = inspect_package(args["package_dir"])
        return {"package": info, "summary": summary_text(info)}

    def _tool_pg_plan_binding(self, args: dict) -> dict:
        project_id = args["project_id"]
        target = args["target_base_url"].strip()
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("target_base_url 必须是 http(s):// 开头的真实地址")
        routes = {}
        for key, value in (args.get("routes") or {}).items():
            if not isinstance(value, dict) or not validator_path(value.get("path")):
                raise ValueError(f"routes[{key!r}] 缺少合法 path")
            routes[key] = {
                "path": value["path"],
                "method": str(value.get("method") or "*").upper(),
            }
        fragment = {project_id: {"targetBaseUrl": target, "routes": routes}}
        out = Path(args.get("out_path") or self.work_dir / "bindings_fragment.json")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(fragment, ensure_ascii=False, indent=2), encoding="utf-8")
        if getattr(self.config, "engine", "remote") == "local":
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

    def _tool_pg_scan_source(self, args: dict) -> dict:
        from policyguard_engine.scanning import ScannerError

        from .scan import findings_to_defects, scan_source

        try:
            result = scan_source(
                args["source_path"],
                description=args.get("description_path") or None,
                defects_out=args.get("defects_out") or None,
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
            "defects": findings_to_defects(result),
            "defectsOut": args.get("defects_out"),
        }

    def _tool_pg_advise(self, args: dict) -> dict:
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


def validator_path(value: object) -> bool:
    return isinstance(value, str) and value.startswith("/") and " " not in value
