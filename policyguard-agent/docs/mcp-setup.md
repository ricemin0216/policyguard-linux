> 完整使用说明：[PolicyGuard_Agent_使用说明_2026-12-15.md](PolicyGuard_Agent_使用说明_2026-12-15.md)（历史版）；当前接口与部署以本页、[本地引擎与离线部署.md](本地引擎与离线部署.md) 与 [系统智能体核心算法对接.md](系统智能体核心算法对接.md) 为准。

# MCP 接入指南（policyguard-agent 0.50.0）

当前版本提供 **21 个 MCP 工具**，默认引擎为 `local`（v0.50.0 起，无需显式 `--engine local`，不会调用原 PolicyGuard 服务），支持三种传输：

| 传输 | 启动方式 | 适用场景 |
| --- | --- | --- |
| stdio（推荐） | `pg-agent mcp`（默认 local；`--engine local` 可显式指定） | Qoder Desktop / Codex CLI 等本地 harness，离线本地引擎，不需要 PolicyGuard 服务或 Token |
| 无状态 HTTP | `pg-agent serve` 后 `POST /mcp`（别名 `/api/v1/mcp`） | 远程/容器/多客户端 harness；JSON-RPC 2.0 单条或批量，支持 JSON 与 SSE 响应 |
| DSH 调度 | `pg-agent dsh --worker URL ...` + `pg-agent dsh-mcp` | 多 worker 任务队列、负载路由、重试/幂等/取消 |

stdio 与 HTTP 返回契约一致（`initialize`、`ping`、`tools/list`、`tools/call`、`resources/list`、`prompts/list`）。远程系统模式仍可用 `--engine remote --base-url http://<host>:27080`（可选 `PG_AGENT_TOKEN` / `PG_AGENT_VERIFY_TLS=false` 仅自签测试）。

## 1. 本地引擎 MCP（stdio，离线可用）

```sh
cd policyguard-agent
.venv/bin/pg-agent mcp --engine local
```

常用环境变量（也可写入 `~/.config/policyguard/agent.env`，权限 `0600`；`pg-agent` 启动自动加载，不覆盖已有进程环境变量）：

| 变量 | 作用 |
| --- | --- |
| `PG_AGENT_MCP_DIR` | MCP 工作目录（默认 `pg_agent_mcp`） |
| `PG_AGENT_ENGINE_DATA` | 本地引擎数据目录（扫描记录/修订/绑定，默认 `pg_agent_engine`） |
| `PG_AGENT_OUTPUT_DIR` | 批量运行输出目录（默认 `pg_agent_runs`） |
| `PG_AGENT_ALLOWED_ROOTS` | 可选路径沙箱：工具文件系统参数必须位于允许根目录（`os.pathsep` 分隔，Linux/macOS `:`，Windows `;`） |
| `PG_AGENT_TOOL_SCOPES` / `PG_AGENT_ALLOWED_TOOLS` / `PG_AGENT_DENIED_TOOLS` | 工具权限（scope：`read,scan,task,llm` 或 `readonly|standard|full`） |
| `PG_AGENT_TOOL_RATE_LIMIT` / `PG_AGENT_TOOL_RATE_WINDOW` | 工具调用限速（默认 120 次 / 60s） |

### Qoder Desktop

在 MCP 连接器中新增用户级 stdio 服务（命令/路径按本机实际位置替换）：

```json
{
  "command": "/abs/path/policyguard-agent/.venv/bin/pg-agent",
  "args": ["mcp", "--engine", "local"],
  "env": {
    "PG_AGENT_MCP_DIR": "/abs/workspace/pg_agent_mcp",
    "PG_AGENT_ENGINE_DATA": "/abs/workspace/pg_agent_engine",
    "PG_AGENT_ALLOWED_ROOTS": "/abs/workspace"
  }
}
```

Windows 示例：`command = "C:\\abs\\policyguard-agent\\.venv\\Scripts\\pg-agent.exe"`，`args = ["mcp", "--engine", "local"]`，目录用 `C:\\abs\\workspace\\...`。

说明：新开会话（或重启 App）后工具以 `mcp__policyguard__pg_*` 出现；当前会话不会热加载新服务/新版本。未设置 `PG_AGENT_ALLOWED_ROOTS` 时默认不限制本地路径（兼容旧行为）；启用后若默认输出目录不在允许根内，请把 `PG_AGENT_MCP_DIR`、`PG_AGENT_OUTPUT_DIR`、`PG_AGENT_ENGINE_DATA` 一并放在允许根目录下。

### Codex CLI

在 `~/.codex/config.toml` 增加（Windows 下替换为 `pg-agent.exe` 与反斜杠路径）：

```toml
[mcp_servers.policyguard]
command = "/abs/path/policyguard-agent/.venv/bin/pg-agent"
args = ["mcp", "--engine", "local"]
env_vars = ["PG_AGENT_TOKEN"]
startup_timeout_sec = 30
tool_timeout_sec = 180

[mcp_servers.policyguard.env]
PG_AGENT_MCP_DIR = "/abs/workspace/pg_agent_mcp"
PG_AGENT_ENGINE_DATA = "/abs/workspace/pg_agent_engine"
PG_AGENT_ALLOWED_ROOTS = "/abs/workspace"
```

`tool_timeout_sec = 180` 覆盖大包下载与扫描；修改后新开 Codex 会话，可用 `codex mcp list` 检查条目。

角色指令模板：[qoder_policyguard_agent.md](qoder_policyguard_agent.md)、[codex_policyguard_agent.md](codex_policyguard_agent.md)；通用片段：[examples/mcp.json](../examples/mcp.json)、[examples/mcp.linux.json](../examples/mcp.linux.json)。

## 2. 远程系统模式（stdio）

连接现有 PolicyGuard 0.5.7 服务（不修改其源码）：

```sh
.venv/bin/pg-agent mcp --engine remote --base-url https://policyguard.internal:8443
# 反向代理要求 Bearer 时通过环境变量 PG_AGENT_TOKEN 注入，不要写进配置文件
```

自签测试才设置 `PG_AGENT_VERIFY_TLS=false`。本地启动系统可用 `scripts/start-local-policyguard.sh`（Linux/macOS）或 `deploy/windows` 脚本。

## 3. LLM 配置与自检（agent.env）

LLM 配置写入 `~/.config/policyguard/agent.env`（Windows `%APPDATA%\PolicyGuard\agent.env`）或 `PG_AGENT_ENV_FILE` 指定文件，模板见 [examples/agent.env.example](../examples/agent.env.example)：

```ini
PG_AGENT_LLM_BASE_URL=https://api.deepseek.com/v1
PG_AGENT_LLM_MODEL=deepseek-flash
PG_AGENT_LLM_API_KEY=<你的Key>
PG_AGENT_ANALYSIS_MODE=auto
PG_AGENT_ANALYSIS_ROUNDS=3
PG_AGENT_LLM_TIMEOUT_SECONDS=240
NO_PROXY=127.0.0.1,localhost
# HTTPS_PROXY=http://127.0.0.1:7897
# PG_AGENT_ALLOWED_ROOTS=/abs/workspace
```

配置后运行自检（成功退出码 0）：

```sh
.venv/bin/pg-agent verify-llm --rounds 1
.venv/bin/pg-agent verify-llm --rounds 1 --json --out verify-llm.json
```

`verify-llm` 用内置 `supported_xss` 与 `unmapped_integer_overflow` 两个 finding 调 `analyze_policy`，断言 LLM 实际参与（`engine-fallback` 判失败）、返回策略 `rule.type` 均在 8 类 `STRATEGY_TYPES` 白名单、无映射用例保留 `generic_baseline=true`；报告不含 API Key。

## 4. HTTP MCP 端点（v0.40.0+）

```sh
.venv/bin/pg-agent serve --engine local --host 127.0.0.1 --port 27100
```

```sh
# JSON 响应
curl -s -X POST http://127.0.0.1:27100/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pg_strategy_types","arguments":{}}}'

# SSE 响应（仅当 Accept 为 text/event-stream 且不含 application/json）
curl -s -N -X POST http://127.0.0.1:27100/mcp \
  -H 'Content-Type: application/json' -H 'Accept: text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"ping"}'
# event: message
# data: {"jsonrpc":"2.0","id":2,"result":{}}
```

- 别名 `/api/v1/mcp`；支持单条或批量 JSON-RPC 数组；通知消息返回 HTTP 202 空响应。
- `GET /mcp` 返回 405（`Allow: POST`），本服务无服务端主动推送/长连接 SSE 流；每次 POST 的 SSE 响应写完即关闭。
- 计入 `tools` 路由限速桶；启用 `--api-token`/`PG_AGENT_SERVE_TOKEN` 时需 `Authorization: Bearer`；继承工具权限、工具限速与路径沙箱（越界返回 `PATH_NOT_ALLOWED`）。
- `initialize` 返回 `protocolVersion=2024-11-05`、`serverInfo=policyguard-agent 0.42.0` 与 21 个工具。

## 5. 工具清单（21 个）

| 分组 | 工具 |
| --- | --- |
| 服务/监控 | `pg_health`、`pg_monitor`、`pg_runs`、`pg_run_report` |
| 批量编排/扫描 | `pg_run`（批量上传-创建-轮询-取包-报告）、`pg_scan_source`（本地静态扫描，候选发现） |
| 单缺陷流程 | `pg_upload_project`、`pg_create_task`、`pg_task_status`、`pg_cancel_task`、`pg_download_package`（自动补齐 `防护报告.pdf`）、`pg_inspect_package`（返回 `visualReportPath`/`visualReportPdfPath`）、`pg_plan_binding` |
| 策略能力 | `pg_generate_policy`、`pg_validate_policy`、`pg_render_policy`、`pg_export_policy`、`pg_strategy_types`、`pg_evaluate` |
| 策略分析/LLM | `pg_analyze_policy`（0.5.7 基线 + 可选 LLM 提案/解释/多轮/回退；`visual_report_out`/`pdf_report_out` 写出 PPT 风格 HTML 与 Agent 原生 PDF，harness 内直接打开/下载，无需浏览器打印）、`pg_advise`（可选 LLM 审核摘要/交付包，`advisoryOnly`） |

只生成临时防护配置与报告，不自动部署；`TEMPLATE` 表示缺少 target 地址/路由，`AWAITING_APPROVAL` 需人工审批；静态扫描结果为 `candidate`，不代表漏洞已确认或代码安全。

## 6. DSH 调度层（多 worker）

```sh
# 启动多个 Agent worker（每个 pg-agent serve 监听独立端口）后：
.venv/bin/pg-agent dsh --worker http://127.0.0.1:27101 --worker http://127.0.0.1:27102 --port 27090
# harness 通过 stdio MCP 代理接入 DSH：
.venv/bin/pg-agent dsh-mcp --dsh-url http://127.0.0.1:27090
```

DSH 提供 SQLite 任务队列、按 `/healthz` 的 `scanScheduler.active+waiting` 最少负载路由、瞬时失败重试、`idempotency_key` 幂等、任务取消/超时、Bearer Token 与 `/api/v1/analyze/policy` 透传，详见 [DSH调度层.md](DSH调度层.md)。

## 7. 验证命令

```sh
# stdio 协议层（无需服务在跑）：应返回 serverInfo version 0.42.0 与 21 个工具
printf '%s\n%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
 | .venv/bin/pg-agent mcp --engine local

# 本地引擎/系统模式健康检查
.venv/bin/pg-agent health --engine local
# 环境自检（含路径沙箱 pathSandbox 与 toolPolicy/servePolicy 摘要）
.venv/bin/pg-agent doctor --engine local --no-service --json

# LLM 配置与策略类型白名单自检
.venv/bin/pg-agent verify-llm --rounds 1

# 维护者：系统 app/ 与 vendored 引擎漂移检查
.venv/bin/python scripts/check_engine_drift.py
```

## 8. 常见问题

| 现象 | 处理 |
| --- | --- |
| 新会话看不到工具/工具数不对 | 重启会话/App 或升级 Agent；确认 `tools/list` 返回 21 个工具、服务状态 `ready` |
| `pg_health` 失败（remote 模式） | 未启动 27080/网关服务，或 `PG_AGENT_BASE_URL`/`PG_AGENT_TOKEN`/TLS 配置错误 |
| 工具报 `PathNotAllowed` / `PATH_NOT_ALLOWED` | 启用了 `PG_AGENT_ALLOWED_ROOTS`/`--allowed-roots`：把工作目录、输出目录、引擎数据目录或目标文件移入允许根目录，或调整白名单 |
| 工具超时 | Codex 设置 `tool_timeout_sec=180`；大项目扫描可调 `PG_AGENT_SCAN_QUEUE_TIMEOUT`、缩小源码包或分批 |
| `pg_analyze_policy`/`verify-llm` 报未配置 LLM | 配置 `PG_AGENT_LLM_BASE_URL`/`PG_AGENT_LLM_MODEL`（及可选 `PG_AGENT_LLM_API_KEY`）后重开进程；可用 `verify-llm` 确认 |
| `verify-llm` 失败 | 检查 `base_url`/`model`/代理/超时；`llm-fallback` 表示模型端点不可达或返回不可用响应 |
| 端口冲突 | Qoder/Codex 使用 stdio 时不占端口；HTTP 模式改 `--port` 并同步客户端 URL |
