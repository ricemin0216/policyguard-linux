# DSH 调度层（`pg-agent dsh` / `pg-agent dsh-mcp`，v0.34.0）

本地 harness 与多个 `pg-agent` worker 之间的独立调度控制面：任务队列（SQLite）、最少负载路由、瞬时失败重试、幂等、超时与取消、审计请求 ID，并提供一个 stdio MCP 代理保持 21 个工具名（v0.35.0 起含 `pg_analyze_policy`）。

```
本地 harness（MCP 客户端）
   │  MCP stdio（pg-agent dsh-mcp，工具名/参数不变）
   ▼
DSH 调度层（pg-agent dsh，HTTP 127.0.0.1:27090）
   ├─ 任务队列 SQLite（PENDING → RUNNING → SUCCESS/FAILED/CANCELED）
   ├─ 路由：按 worker /healthz 的 scanScheduler.active+waiting 选最少负载（健康优先）
   ├─ 重试：429/5xx/传输错误/RateLimited/scan_timeout/scan_queue_timeout；终态错误不重试
   ├─ 幂等：idempotency_key 唯一；重启恢复：RUNNING→FAILED(DSH_RESTARTED)，PENDING 重新入队
   └─ 队列/运行取消（运行中尽力而为，迟到结果被丢弃）
   │  HTTP（httpx，Bearer 可选）
   ▼
N × pg-agent serve --engine local（各自保留 v0.33 ScanScheduler）
```

## 启动

```sh
# 1) Agent workers（不同实例 ID，便于 DSH 路由与审计）
PG_AGENT_INSTANCE_ID=agent-a pg-agent serve --engine local --host 127.0.0.1 --port 27100
PG_AGENT_INSTANCE_ID=agent-b pg-agent serve --engine local --host 127.0.0.1 --port 27101

# 2) DSH 调度层（HTTP 控制面 + 队列/调度线程池）
pg-agent dsh --host 127.0.0.1 --port 27090 \
  --worker http://127.0.0.1:27100 --worker http://127.0.0.1:27101 \
  --db pg_agent_dsh.sqlite3 --max-tasks 4 --task-timeout 600 --retries 2 \
  --api-token "$DSH_TOKEN" --worker-token "$AGENT_TOKEN"

# 3) harness MCP 配置（把原 pg-agent mcp 替换为 dsh-mcp）
# {"command": "pg-agent", "args": ["dsh-mcp", "--dsh-url", "http://127.0.0.1:27090", "--dsh-token", "<DSH_TOKEN>"]}
```

LLM 配置（`PG_AGENT_LLM_*`/`PG_AGENT_LLM_PROFILES`）同样在 worker 启动时从 `PG_AGENT_ENV_FILE` 或默认 `~/.config/policyguard/agent.env` 自动加载（v0.36.0），只需配置一次。也可用环境变量：`PG_AGENT_DSH_WORKERS`（逗号分隔 worker URL，与 `--worker` 合并）、`PG_AGENT_DSH_DB`、`PG_AGENT_DSH_MAX_TASKS`（默认 4）、`PG_AGENT_DSH_TASK_TIMEOUT`（默认 600s）、`PG_AGENT_DSH_RETRIES`（默认 2）、`PG_AGENT_DSH_WORKER_TOKEN`、`PG_AGENT_DSH_API_TOKEN`、`PG_AGENT_DSH_ANALYSIS_TIMEOUT`（`/api/v1/analyze/policy` 代理超时，默认 600s）；MCP 代理侧 `PG_AGENT_DSH_URL`（默认 `http://127.0.0.1:27090`）、`PG_AGENT_DSH_CLIENT_TIMEOUT`（默认 900s）。

## HTTP API

| 方法/路径 | 说明 |
| --- | --- |
| `GET /healthz` | 服务/版本/worker URL/任务状态计数（免鉴权） |
| `GET /api/v1/dsh/tools` | 21 个工具 spec（来自 Agent `TOOL_SPECS`） |
| `GET /api/v1/dsh/workers` | 各 worker 实时健康快照（`healthy`、`instanceId`、`scanScheduler` 等） |
| `POST /api/v1/dsh/tasks` | 提交任务：`{"tool","arguments","idempotency_key"?,"priority"?,"timeout_seconds"?,"wait"?,"wait_seconds"?}`；默认 202 返回任务；`wait=true` 时终态 200 / 未完成 202 |
| `GET /api/v1/dsh/tasks/{taskId}` | 查询任务（状态、`attempts`、`worker`、`result`、`error`、`requestId`、时间戳） |
| `GET /api/v1/dsh/tasks?limit=50&status=FAILED` | 最近任务列表 |
| `POST /api/v1/dsh/tasks/{taskId}/cancel` | 取消 PENDING/RUNNING 任务（200）；已结束任务 409 `DSH_TASK_FINISHED`；不存在 404 |
| `POST /api/v1/analyze/policy` | 原样透传代理到最少负载 worker（系统 `POLICY_GUARD_CORE_BACKEND=agent` 时可将 `POLICY_GUARD_AGENT_URL` 指向 DSH） |

错误：`422 {"message","code":"DSH_INVALID_REQUEST"}`（参数/未知工具）、`401 DSH_UNAUTHORIZED`、`404 DSH_TASK_NOT_FOUND`、`503 DSH_NO_WORKER`。

`pg-agent dsh-mcp` 把 MCP `tools/call` 转为 DSH 任务并轮询到终态，按 Agent MCP 同格式返回 `content`/`structuredContent`/`isError`（`pg_analyze_policy` 查询/模板参数见 Agent README；`tool=pg_analyze_policy` 任务由 worker 的 `/api/v1/tools/pg_analyze_policy` 执行）；每个 `tools/call` 在独立线程等待，允许同一 stdio 会话并发发起多个工具调用。

## Agent 侧增强（v0.34.0）

- `PG_AGENT_INSTANCE_ID` / `pg-agent serve --instance-id`：写入 `/healthz.instanceId`，供 DSH 路由/审计。
- `X-Request-Id` / `X-DSH-Task-Id`：Agent 响应回显 `X-Request-Id`；DSH 向 worker 透传（`request_id` 也记录在任务中）。
- `PG_AGENT_LLM_PROFILES`：JSON 对象，白名单模型配置，例如
  `{"local-3b":{"base_url":"http://127.0.0.1:11435/v1","model":"mlx-community/Qwen2.5-3B-Instruct-4bit"},"intranet":{"base_url":"http://llm.intra/v1","model":"qwen2.5-7b","api_key_env":"INTRANET_LLM_KEY"}}`。
  请求体可带 `llm_profile:"local-3b"`（`/api/v1/analyze/policy` 或 Agent 工具参数），未指定时沿用 `PG_AGENT_LLM_BASE_URL`/`MODEL`/`API_KEY`；未知 profile 返回 422/ValueError。DSH 只透传 profile 名，URL/Key 始终留在 worker 环境变量内。

## 边界与注意事项

- **文件路径语义**：`pg_scan_source` 等工具参数（如 `source_path`）由 worker 本地解析；DSH 不传输文件，需使用共享目录或把文件放到对应 worker 可见路径。
- **取消是尽力而为**：同步 HTTP 调用无法中断 worker 内正在进行的扫描/LLM；DSH 将任务标为 CANCELED 并丢弃迟到结果。
- **超时层级**：DSH `task_timeout` 是 DSH→worker 的 HTTP 超时；worker 内部还有 `scan_timeout`（默认 60s）/`scan_queue_timeout`（默认 300s）与 LLM `PG_AGENT_LLM_TIMEOUT_SECONDS × rounds`，应保证 DSH 超时更大；`/api/v1/analyze/policy` 代理超时由 `--analysis-timeout` 控制。
- **队列语义**：`priority` 字段已存储，目前执行按线程池提交顺序；单 DSH 进程 + SQLite 适合单控制面，HA/多实例请换外部队列与共享存储。
- **安全边界**：DSH 不放宽 Agent 的 `validate_policy`、扫描预算或审批边界；不自动部署；建议为 DSH API 与 worker 配置 Bearer Token 并仅监听回环/内网；不要把模型 API Key 写入任务载荷。
- **worker 负载**：worker 仍保留 v0.33 `ScanScheduler`（默认 `max(1,min(4,CPU//4))` 并行 + 300s 排队）；DSH `max_tasks` 与 worker `--scan-max-concurrency` 应配合设置，避免总并发超卖。

## 已验证（v0.34.0）

- `tests/test_dsh.py` 7 项：最少负载路由与健康快照；瞬时 503 重试 + `idempotency_key` 去重；终态工具错误不重试；超时 + 取消保持终态；`max_tasks` 并发上限；SQLite `recover()`（RUNNING→FAILED `DSH_RESTARTED`）；HTTP API（鉴权/tools/workers/tasks/cancel 409/未知工具 422/analyze 代理）+ 子进程 MCP 代理（initialize/tools/list/tools/call，v0.35.0 更新：tools/list 返回 21 个工具，含 `pg_analyze_policy`）。
- Agent 增强测试：`tests/test_analysis.py` +2（profile 路由模型与 API Key、profile 校验）；`tests/test_local_api.py` +2（`X-Request-Id` 回显、`PG_AGENT_INSTANCE_ID`）。
- 全量：Agent pytest **467 passed, 3 skipped**（v0.46.0）；mypy strict **84 源文件 0 错误**（Agent 41 + vendored engine 43）；系统 0.5.7 **254 passed/1 warning**。
- 真实联调：2 个 Agent worker（agent-a/agent-b）+ DSH 27090 —— `/healthz`、workers 健康快照、20 工具、`pg_strategy_types` 任务 SUCCESS（attempts 1，路由到 agent-b）、`pg_scan_source` Arrow 任务 SUCCESS（21 findings / 2497 filesScanned）、同 `idempotency_key` 返回同一 taskId、已完成任务 cancel=409、`/api/v1/analyze/policy` 代理 200（mode=engine、2 rules）、`dsh-mcp` initialize/tools/list/tools/call 正常。
