# PolicyGuard Agent

把现有 **PolicyGuard 0.5.7**（临时防护策略生成工具）包装成一个可被本地 harness 调用的 Agent：
一条命令完成「上传源码 → 逐缺陷建任务 → 轮询 → 取包 → 校验 → 汇总报告」，并同时提供 **stdio MCP 工具服务**。

> 本项目**不修改** `D:\monitor\monitor` 下的 PolicyGuard 本体，只通过其既有的五个对接接口
> （契约 2.1.2）工作：`/project/upload`、`/task/{id}/create`、`/task/{id}/status`、
> `/task/{id}/package`、`/task/{id}/cancel`。

## 为什么是“一致或更好”

| 能力 | 现有系统 | 本 Agent |
| --- | --- | --- |
| 上传 / 建单 / 查状态 / 取包 / 取消 | 手工逐个调用五接口 | 一条命令自动串联 |
| 批量缺陷 | 单缺陷接口，调用方自己循环 | 并发 fan-out（1–16，默认 4） |
| 失败处理 | 调用方自己判断 | 按服务端错误码分类：可恢复才重试 |
| 重复运行 | 无幂等 | SQLite 账本，按「项目 + 缺陷 + 源码哈希」复用成功结果 |
| 结果交付 | 分散的任务 ZIP | 统一 `run_summary.json` + `run_summary.md` + 逐条包目录 |
| 上线安全 | 人工判断 | `strict` 模式：可部署包进入 `AWAITING_APPROVAL`，agent 永不自动下发 |
| harness 接入 | 无 | 21 个 MCP 工具（stdio，含批量编排 `pg_run`、本地静态扫描 `pg_scan_source`、策略分析核心 `pg_analyze_policy`、策略生成/校验/渲染 `pg_generate_policy`/`pg_validate_policy`/`pg_render_policy`、策略 Word 导出 `pg_export_policy`、固化样本评估与策略类型 `pg_evaluate`/`pg_strategy_types`、监控与报告 `pg_monitor`/`pg_runs`/`pg_run_report` 与可选 `pg_advise` LLM 审核），也可被任意支持 JSON-RPC 的运行时调用 |
| 可追溯 | taskId 分散 | 每条结果保留 taskId、失败原因、建议、包路径 |

说明：检测与生成质量仍由 PolicyGuard 本体决定，Agent 不修改扫描/生成逻辑；这里的“更好”指批量编排、恢复能力、幂等与交付安全。

## 架构

```
本地 harness / 命令行
    │  MCP stdio（21 个工具，含 pg_run/pg_scan_source/pg_analyze_policy/策略生成校验渲染/策略导出/评估与策略类型/监控报告/可选 pg_advise）或 pg-agent run
    ▼
policyguard-agent（本项目，独立进程）
    │  httpx，Bearer Token 可选
    ▼
PolicyGuard 0.5.7（内网 Linux/ARM，反向代理加 TLS/Token/IP 白名单）
    五个对接接口 + worker 队列
```

产物全部落在 Agent 侧运行目录：任务 ZIP、解压后的包、`ledger.sqlite`、汇总报告。服务端源码目录不被修改。

## 快速开始

```bash
cd D:\monitor\policyguard-linux\policyguard-agent
python -m pip install -e .

# 1) 离线自检：本地 stub + 完整流程，不需要真实 PolicyGuard
pg-agent demo

# 2) 对真实 PolicyGuard 跑一批缺陷（显式 remote；默认已改为本地引擎）
pg-agent run ^
  --engine remote --base-url http://<policyguard-host>:27080 ^
  --project-id my-project ^
  --source examples\demo_project\source.zip ^
  --defects examples\demo_project\defects_real.json ^
  --out runs --workers 4
```

`run` 的退出码：全部成功/待审批/模板为 0；存在 `FAILED/TIMEOUT/ERROR/CANCELED` 为 2，便于流水线判断。

### Linux 快速开始

```sh
cd policyguard-agent
python3 -m venv .venv && .venv/bin/python -m pip install -e .
.venv/bin/pg-agent demo                                  # 离线自检（本地 stub）
.venv/bin/pg-agent doctor --engine local --no-service     # 环境自检（Python/规则/semgrep-core/目录可写性）
.venv/bin/pg-agent runs --out runs                        # 运行历史（--project-id 过滤；--json）
.venv/bin/pg-agent report --run-id <runId> --out runs     # 单次运行报告（--markdown-out 导出；--json）
.venv/bin/pg-agent prune --out runs --keep 10             # 清理预演（默认不删除；加 --apply 真正删除）
.venv/bin/pg-agent run \
  --base-url http://127.0.0.1:27080 \
  --project-id my-project \
  --source examples/demo_project/source.zip \
  --defects examples/demo_project/defects_real.json \
  --out runs --workers 4
```

Linux 无 Docker 的完整部署（PolicyGuard + 参考网关 + systemd）见
[deploy/linux/README.md](deploy/linux/README.md)：
`bash deploy/linux/init.sh && bash deploy/linux/start.sh && bash deploy/linux/status.sh`；
systemd 方式 `sudo bash deploy/linux/install-service.sh`。MCP 配置片段见
[examples/mcp.linux.json](examples/mcp.linux.json)。本地起系统可用
`sh scripts/start-local-policyguard.sh`（对应 Windows 的 `start-local-policyguard.cmd`）。

### 本地引擎模式（脱离 PolicyGuard 服务，`--engine local`）

Agent 已内置 PolicyGuard 0.5.7 引擎（`policyguard_engine/`，从系统 `app/` vendor），不部署服务 / 网关 / Token 也能完成「源码 ZIP + 缺陷清单 → 配置包」：

```sh
.venv/bin/pg-agent health --engine local
.venv/bin/pg-agent run --engine local --project-id my-project \
  --source examples/demo_project/source.zip --defects examples/demo_project/defects_real.json \
  --out runs --workers 2
.venv/bin/pg-agent scan --source examples/demo_project/source.zip --defects-out defects.json   # 扫描→缺陷清单（需 semgrep-core）
.venv/bin/pg-agent run --engine local --project-id scanned --source examples/demo_project/source.zip --defects defects.json --out runs
.venv/bin/pg-agent generate --vuln policyguard_engine/assets/samples/vulns/sql_injection_query.json --policy-out policy.json   # 策略生成+校验+渲染（默认全部四类；--out 写完整结果）
.venv/bin/pg-agent validate --policy policy.json --json          # 策略完整性/冲突校验（未通过退出码 1）
.venv/bin/pg-agent render --policy policy.json --target modsecurity   # 渲染单一产品配置
.venv/bin/pg-agent export-docx --vuln policyguard_engine/assets/samples/vulns/sql_injection_query.json --out report.docx --targets all   # 策略与校验 Word 报告
.venv/bin/pg-agent serve --port 27100          # 本地 HTTP API（127.0.0.1，默认 local）
.venv/bin/pg-agent mcp                         # MCP stdio，默认本地引擎（v0.50.0 起无需 PG_AGENT_ENGINE=local）
```

引擎数据（源码快照、任务、`bindings.json`）默认在当前目录 `pg_agent_engine/`，`--engine-data` / `PG_AGENT_ENGINE_DATA` 可改。
**默认引擎为 `local`（v0.50.0 起）**：`pg-agent` 所有命令不传 `--engine` 时均使用进程内本地引擎，不会调用原 PolicyGuard 服务；
仅在显式 `--engine remote`（或 `PG_AGENT_ENGINE=remote`）时才通过五个对接接口调用 PolicyGuard 服务。接口、环境变量、离线包与验证记录见
[docs/本地引擎与离线部署.md](docs/本地引擎与离线部署.md)。

### 系统核心算法对接（系统保留前后端，策略生成委托 Agent）

PolicyGuard 系统（`policy-guard-0.5.7/`）保留原后端与前端页面不变，设置 `POLICY_GUARD_CORE_BACKEND=agent` + `POLICY_GUARD_AGENT_URL=http://127.0.0.1:27100`（可选 `POLICY_GUARD_AGENT_TOKEN`、`POLICY_GUARD_AGENT_FALLBACK=builtin|none`、`POLICY_GUARD_AGENT_TIMEOUT_SECONDS`），即可把策略生成核心交给本 Agent 的 `POST /api/v1/analyze/policy`；系统仍负责身份/作用域/TTL 对齐、完整性/冲突校验、渲染、打包、报告、审批门与全部页面路由。Agent 每轮先从 0.5.7 引擎基线出发，可选调用本地/内网 OpenAI 兼容 LLM（`PG_AGENT_LLM_*`）给出策略提案与中文解释，按 `PG_AGENT_ANALYSIS_ROUNDS`（1–5）多轮多数表决，未通过校验或任何失败回退基线。系统前端在发现列表、结果页汇总、交付行与策略详情展示“智能体/内置/回退”徽标和 `strategy_analysis`（模式、来源、模型、轮次一致、解释、回退原因）；`防护报告.md` 与历史记录（`protection_history` 的 `strategy_analysis` 字段、历史表“分析来源”列）同样写入并展示分析记录；v0.29.0 起 agent 模式（或 `POLICY_GUARD_SOURCE_CONTEXT=on`）自动附加有界 `source_context`（±3 行/≤1200 字）与 `related_locations`/`summary_trace` 供提示词解释代码块与效果。详见 [docs/系统智能体核心算法对接.md](docs/系统智能体核心算法对接.md)。

### 离线独立部署（其他离线计算机）

在**同 OS/架构的在线构建机**运行：

```sh
sh scripts/build_offline_bundle.sh        # → dist/policyguard-agent-offline-<ver>-<os>-<arch>/
```

把生成的目录拷贝到离线目标机（或用 `tar` 打包传输）：

```sh
cd policyguard-agent-offline-*
sh install.sh                             # 仅用 wheels/ 本地 wheel 安装到 .venv（--no-index）
./run.sh health --engine local
./run.sh run --engine local --project-id demo \
  --source examples/demo_project/source.zip --defects examples/demo_project/defects_real.json --out runs
./run.sh serve --port 27100
```

离线包含 `wheels/`、`semgrep-core`(+`libs/`)、`install.sh`/`run.sh`、示例与 `README_离线使用.md`；
目标机无 Python 3.11+ 时用 `--python-runtime DIR` 打入便携运行时。详见 [docs/本地引擎与离线部署.md](docs/本地引擎与离线部署.md)。

### 服务端准备

- 生产侧使用 Linux 容器（PolicyGuard 自带 Docker 部署），不要用 Windows 本机 `127.0.0.1` 方案做远程接入。
- 五个接口按契约是“受信内网免登录”，必须在反向代理层加 TLS、Bearer Token、IP 白名单与限速。
- Agent 通过 `--token` 或 `PG_AGENT_TOKEN` 携带 `Authorization: Bearer ...`。
- 并发上限受服务端 `POLICY_GUARD_TASK_WORKERS`（默认 1）约束，v0.51.0 起上限提升到 32，并可用 `runtime.json` 的 `task_workers`（1-32，文件优先于环境变量）配置；Agent 侧 `--workers`/`PG_AGENT_WORKERS`/`agent_workers` 同样支持 1-32（16/32 并发请先压测再调大）。

## 命令行

| 命令 | 作用 |
| --- | --- |
| `pg-agent health` | 探活（探测既有状态路由，404 也视为存活） |
| `pg-agent run ...` | 完整批量流程 |
| `pg-agent resume --run-dir ... --project-id ... --source ... --defects ...` | 复用账本继续未完成/失败条目 |
| `pg-agent inspect <package_dir>` | 只读检查已解压交付包 |
| `pg-agent mcp` | 启动 stdio MCP 服务 |
| `pg-agent serve` | 启动本地 HTTP API（默认 `127.0.0.1:27100`，默认本地引擎；`--engine remote` 可转发远程服务；另提供 MCP HTTP 端点 `POST /mcp`） |
| `pg-agent dsh --worker URL [--worker URL ...] [--port 27090] [--db FILE] [--max-tasks N] [--task-timeout S] [--retries N] [--api-token TOKEN] [--worker-token TOKEN]` | 启动 DSH 调度层（SQLite 任务队列 + 多 Agent worker 最少负载路由 + 重试/幂等/取消 + HTTP 控制面；`POST /api/v1/dsh/tasks`、`/api/v1/analyze/policy` 代理） |
| `pg-agent dsh-mcp [--dsh-url http://127.0.0.1:27090] [--dsh-token TOKEN] [--timeout S]` | 启动 DSH stdio MCP 代理（对 harness 暴露同样的 21 个工具，`tools/call` 转 DSH 任务并并发等待） |
| `pg-agent scan --source <zip\|dir> [--description FILE] [--out scan.json] [--defects-out defects.json] [--include-tests] [--scan-timeout S] [--scan-rule-timeout S] [--scan-max-file-mb M] [--scan-jobs N] [--scan-max-findings N] [--scan-memory-mb M]` | 本地静态扫描（内置引擎 + semgrep-core；支持 py/java/js/ts/php/c/go/cpp/rust/csharp，默认排除测试目录/测试文件），输出候选发现与 `diagnostics`（partial 原因/预算）；`--defects-out` 导出缺陷清单可直接用于 `run --defects` |
| `pg-agent evaluate [--summary-only] [--json]` | 对随包内置的固化样本集（131 条确认记录 + 113 个策略案例）计算策略生成率与校验准确率；`--summary-only` 去掉逐样本 `details`，`--json` 输出完整 JSON |
| `pg-agent strategy-types` | 输出 8 类策略类型（`types`）与漏洞类型→策略类型映射（`vuln_strategy_map`），JSON 格式 |
| `pg-agent verify-llm [--rounds 1-5] [--case all\|supported_xss\|unmapped_buffer_overflow] [--out FILE] [--json]` | 真实/本地 LLM 配置自检：用内置有映射 XSS 与无映射 `buffer_overflow` finding 调 `analyze_policy`，断言 LLM 已响应（非 `engine-fallback`）、返回策略的 `rule.type` 均在 `STRATEGY_TYPES` 白名单、无映射用例保留 `generic_baseline=true`；不输出 API Key；全部通过退出码 0，否则 1 |
| `pg-agent analyze --input <json> \| --vuln <json> [--source-context FILE] [--rounds 1-5] [--ttl-hours N] [--llm-profile NAME] [--out FILE] [--visual-report-out FILE] [--no-visual-report] [--pdf-report-out FILE] [--no-pdf-report] [--json]` | 策略分析并展示思考过程（与 `/api/v1/analyze/policy`、MCP `pg_analyze_policy` 共用 `analyze_policy`）：终端打印策略摘要与 `思考过程（Harness 编排 N 步 · 智能体推理 M 步）` 逐步轨迹（含输出/推理节选、多轮结果、策略解释），并默认写出 PPT 风格可视化报告 HTML 与 **Agent 原生 PDF**（`--out` 同名 `.html`/`.pdf`，否则 `exports/防护报告.html`、`exports/防护报告.pdf`；`--visual-report-out`/`--pdf-report-out` 指定路径；`--no-visual-report`/`--no-pdf-report` 分别关闭；`--json` 结果含 `visualReportPath`、`visualReportPdfPath`）；PDF 由 Agent 直接生成，可在 harness 内打开/下载，无需浏览器打印；不修改服务端、不自动部署 |
| `pg-agent generate --vuln <json> [--targets all\|abstract,modsecurity,openrasp,apisix] [--existing-rules FILE] [--ttl-hours N] [--out FILE] [--policy-out FILE] [--json]` | 由已确认漏洞生成策略 IR、执行校验并渲染配置（与 `/api/v1/policies/generate`、MCP `pg_generate_policy` 共用实现）；`--targets` 默认 `all`；`--out` 写完整结果 `{policy, validation, rendered}`，`--policy-out` 仅写 Policy JSON 可直接传给 `validate`/`render` |
| `pg-agent validate --policy <policy.json> [--vuln <vuln.json>] [--existing-rules FILE] [--json]` | 对策略 IR 执行完整性/冲突校验（与 `/api/v1/policies/validate`、MCP `pg_validate_policy` 共用实现）；通过退出码 0，存在完整性或冲突问题退出码 1，输入/格式错误也退出码 1 |
| `pg-agent render --policy <policy.json> --target abstract\|modsecurity\|openrasp\|apisix [--out FILE] [--json]` | 将策略 IR 渲染为指定产品配置（与 MCP `pg_render_policy` 共用实现）；文本/JSON 输出或写入 `--out` |
| `pg-agent export-docx --vuln <json> [--out FILE] [--targets all\|abstract,modsecurity,openrasp,apisix] [--existing-rules FILE] [--json]` | 由已确认漏洞生成策略与校验结果并导出 Word（docx）报告（对应 `/api/v1/policies/export`）；`--targets` 默认 `abstract`，`all` 展开四类；默认写到当前目录 `exports/` 下 |
| `pg-agent demo` | 离线自检 |

常用参数：`--engine local|remote`（默认 `local`）、`--engine-data DIR`、`--workers`、`--task-timeout`、`--poll-initial/--poll-max`、`--retries`、
`--approval strict|report`、`--no-reuse`、`--json`。全部可用 `PG_AGENT_*` 环境变量配置，见 `policyguard_agent/config.py`（`--workers` 支持 1-32，默认 4）。

**固定配置（v0.36.0）**：可把 LLM/代理等配置写入 `~/.config/policyguard/agent.env`（Linux/macOS；或 `$XDG_CONFIG_HOME/policyguard/agent.env`；Windows `%APPDATA%\PolicyGuard\agent.env`），或用 `PG_AGENT_ENV_FILE` 指定路径；`pg-agent` 所有命令启动时自动加载（不覆盖已有进程环境变量；含 Key 时请 `chmod 600`）。模板见 `examples/agent.env.example`，包含 `PG_AGENT_LLM_BASE_URL`/`PG_AGENT_LLM_MODEL`/`PG_AGENT_LLM_API_KEY`/`PG_AGENT_ANALYSIS_MODE/ROUNDS`/`NO_PROXY`/可选 `HTTPS_PROXY`。

**运行配置 runtime.json（v0.51.0）**：可选 JSON 配置文件控制并发，路径取 `PG_AGENT_CONFIG_FILE`/`POLICY_GUARD_CONFIG_FILE`（设为空字符串禁用），否则默认 `%APPDATA%\PolicyGuard\runtime.json`（Linux/macOS 为 `~/.config/policyguard/runtime.json`）。键 `agent_workers`（1-32，Agent 编排并发；优先级 `--workers` > `agent_workers` > `PG_AGENT_WORKERS` > 默认 4）；同一文件可同时放系统 0.5.7 键 `task_workers`（1-32，集成任务并发）与 `task_timeout_seconds`（1-3600，单任务超时），Agent 忽略这两个键；值越界或类型错误启动即报 `ValueError`；示例见 `examples/runtime.json.example`。

**策略类型白名单（v0.37.0）**：LLM 提示词要求 1 显式限定 `rule.type` 仅限内置 8 类策略类型（`block_ip`/`block_uri`/`param_validate`/`header_validate`/`rate_limit`/`rasp_hook`/`response_filter`/`allowlist`，取自 `STRATEGY_TYPES`，不得自造）；校验门 `validate_policy` 对未知 `rule.type` 报 `SYNTAX_ERROR`（`未知策略类型: <type>`），该轮提案记为 `invalid-policy` 并回退基线/仅解释，`pg_validate_policy` 与系统委托校验同样拦截。

**LLM 配置验证（v0.38.0）**：配置好 `PG_AGENT_LLM_*` 或 `agent.env` 后运行 `pg-agent verify-llm --rounds 1`（加 `--json`/`--out report.json` 保存机器可读报告）。命令内置 `supported_xss` 与 `unmapped_buffer_overflow` 两个 finding，逐个调用 `analyze_policy` 并判定：LLM 是否实际参与（`mode` 为 `llm`/`llm-explanation`，`engine-fallback` 判失败）、策略中所有 `rule.type` 是否属于 8 类白名单、无映射用例是否带 `generic_baseline=true`；未配置 LLM 或 `PG_AGENT_ANALYSIS_MODE=engine` 会直接报错。默认轮数沿用 `PG_AGENT_ANALYSIS_ROUNDS`，`--case` 可只跑单个用例；报告不含 API Key。

**路径沙箱（v0.39.0）**：设置 `PG_AGENT_ALLOWED_ROOTS` 或 `pg-agent mcp/serve --allowed-roots`（多个根目录用 `os.pathsep` 分隔：Linux/macOS `:`、Windows `;`）后，工具的文件系统参数（`zip_path`/`source_path`/`vuln_path`/`defects_path`/`description_path`/`package_dir`/`run_dir`/`output_dir`/`dest_dir`/`out_path`/`defects_out`）以及默认输出/读取目录（`work_dir/packages`、`bindings_fragment.json`、`exports`、`config.output_dir`）必须解析在允许根目录内；`~`、相对路径、`..` 与符号链接都会先 `resolve` 再校验，越界返回 `PathNotAllowed`（`code=PATH_NOT_ALLOWED`）。未配置时保持原有不受限行为；`pg_monitor`/`pg-agent doctor`/`/healthz` 返回 `pathSandbox: {enabled, allowedRoots}` 便于核对。启用沙箱时请把 `PG_AGENT_MCP_DIR`、`PG_AGENT_OUTPUT_DIR`、`PG_AGENT_ENGINE_DATA` 也设在允许根目录内（否则默认输出/监控目录会被拒绝）。

**MCP HTTP 接入（v0.40.0+，SSE 响应 v0.42.0）**：`pg-agent serve` 新增无状态 HTTP MCP 端点 `POST /mcp`（别名 `POST /api/v1/mcp`），请求体为 JSON-RPC 2.0 单条或批量数组；支持 `initialize`、`ping`、`tools/list`、`tools/call`（21 个工具，返回 `content`/`structuredContent`/`isError` 与 stdio 同契约）、`resources/list`、`prompts/list`；通知消息返回 HTTP 202 空响应。默认返回 `application/json`；当 `Accept` 包含 `text/event-stream` 且不含 `application/json` 时返回 `text/event-stream`（`event: message\ndata: <json>\n\n`，`Cache-Control: no-cache`，每条响应一个事件，写完即关闭）。走 serve 的 Bearer 鉴权（除 `/healthz` 外需 `Authorization: Bearer`）与 HTTP 限速（计入 `tools` 桶），并继承工具权限/限速与路径沙箱（越界同样返回 `PATH_NOT_ALLOWED`）。`GET /mcp` 返回 405（`Allow: POST`），无服务端主动推送长连接；示例：

```sh
curl -s -X POST http://127.0.0.1:27100/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pg_strategy_types","arguments":{}}}'
curl -s -N -X POST http://127.0.0.1:27100/mcp -H 'Content-Type: application/json' \
  -H 'Accept: text/event-stream' -d '{"jsonrpc":"2.0","id":2,"method":"ping"}'
```

**引擎/系统漂移检查（v0.41.0）**：`policyguard_agent/engine_drift.py` 与 `scripts/check_engine_drift.py` 对比系统 `policy-guard-0.5.7/app/` 与 vendored `policyguard_engine/`：`core/registry.py`、`rules/scanning.yml` 与 244 个固化样本做字节/哈希比对；共享模块经 AST 归一化（忽略导入、类型注解、文档字符串、无值注解）后按顶层组件对比，`INTENTIONAL_DRIFT` 登记 37 项有意差异及原因（本地 API 数据目录覆盖、内置样本/规则路径、系统 Agent 委托、引擎热路径优化等），任何未登记漂移使检查失败（退出码 1）。运行：`.venv/bin/python scripts/check_engine_drift.py [--json] [--engine-root DIR] [--app-root DIR]`；CI Linux job 在 mypy 后执行该步骤。同步修正系统端 validator 漂移：`_condition_holds` 空值保护、`_condition_relation` 缺失 CIDR 值/IPv4-IPv6 分支（与引擎一致，避免校验崩溃）。

**Agent 侧思考过程与可视化结果（v0.45.0，v0.46.0 增加 Agent 原生 PDF 与 harness 打开/下载）**：Agent 自身的每条使用路径都能看到 Harness 编排与智能体推理轨迹，并在结束时给出 PPT 风格可视化报告——自包含 HTML + **Agent 原生生成的 PDF**（`policyguard_agent/report_pdf.py`，reportlab 本地排版，与 HTML 同内容：封面总览、逐条源码/分析/思考过程/传播路径/三产品/Policy IR/基线对比，A4 横向；使用宿主 CJK 字体或 `STSong-Light` 回退，可用 `PG_AGENT_PDF_FONT`/`PG_AGENT_PDF_FONT_BOLD` 覆盖）。PDF 在 harness 内直接提供打开（`inline`）与下载（`?download=1` → `attachment`），无需在浏览器中打印导出：
- `pg-agent analyze --vuln/--input`：终端打印 `思考过程（Harness 编排 N 步 · 智能体推理 M 步）` 逐步摘要与策略解释，默认写出可视化 HTML **与原生 PDF**（`--out` 同名 `.html`/`.pdf`；否则 `exports/防护报告.html` 与 `exports/防护报告.pdf`；`--visual-report-out`/`--pdf-report-out` 指定路径；`--no-visual-report`/`--no-pdf-report` 分别关闭；`--json` 含 `visualReportPath`、`visualReportPdfPath`；非 JSON 输出打印 `可视化报告：<path>` 与 `PDF 报告：<path>（Agent 原生生成，可在 harness 内直接打开/下载）`）。
- 本地 HTTP：`POST /api/v1/analyze/policy/visual-report`（HTML）与 **`POST /api/v1/analyze/policy/visual-report.pdf`**（原生 PDF，请求体相同，返回 `application/pdf`，`Content-Disposition: inline|attachment; filename="visual-report.pdf"; filename*=UTF-8''%E9%98%B2%E6%8A%A4%E6%8A%A5%E5%91%8A.pdf`，`?download=1` 为附件，计入 `generate` 限速桶）；代码工作流修订 `GET /api/v1/code/projects/{project_id}/revisions/{revision}/visual-report.pdf` 与 `.../findings/{finding_id}/visual-report.pdf`（默认 inline，`?download=1` 附件；落盘 `{revision}.pdf`/`{revision}/{finding_id}.pdf`，旧修订按 `{revision}.json` 即时渲染；修订/单条响应带 `visual_report_pdf_url`；参数/引擎错误 422 `{message, code}`）。
- MCP `pg_analyze_policy`：可选 `visual_report_out` 与 **`pdf_report_out`**（均受路径沙箱约束），分别写 HTML/PDF 并在结果附 `visualReport {path, bytes, filename}`、**`visualReportPdf {path, bytes, filename, mediaType}`**。
- MCP `pg_download_package` / 本地 API `GET /api/v1/task/{taskId}/package` / 本地引擎 `download_package`：自动为 ZIP 追加 `防护报告.pdf`（`augment_package_zip`，幂等）；解压目录缺 PDF 时补写（`write_package_pdf`）；`pg_inspect_package` 返回 `visualReportPdfPath`，`summary_text` 增“PDF 报告”行。
- 本地代码工作流（`pg-agent scan` / `serve` 的 `/api/v1/code/*`）：修订每条策略带 `strategy_analysis.thinking`，修订/单条可视化 HTML 与原生 PDF、ZIP 内 `防护报告.html`/`防护报告.pdf`/`防护报告.md` 均含思考过程；`PG_AGENT_ANALYSIS_MODE=auto|llm` 且配置 LLM 时展示真实智能体轮次（输出/推理节选、多轮结果、通用 draft 基线）。
- 本地引擎/离线运行交付包与 `pg-agent demo` 离线包：`防护报告.html`/`.pdf`/`.md` 含思考过程与可视化报告（stub 演示包直接写入 `防护报告.pdf`），`inspect_package` 返回 `visualReportPath` 与 `visualReportPdfPath`，`TaskOutcome`/`run_summary.json` 增 `visualReportPdfPath`，`run_summary.md` 产物列注明“可视化报告”与“原生 PDF 报告”。

## MCP 接入

本机已接入 Qoder Desktop 与 Codex CLI，具体条目、serverId、启动脚本与排错见
[docs/mcp-setup.md](docs/mcp-setup.md)。Qoder 自定义 Agent 角色指令文件：[docs/qoder_policyguard_agent.md](docs/qoder_policyguard_agent.md)；Codex 版本：[docs/codex_policyguard_agent.md](docs/codex_policyguard_agent.md)。`examples/mcp.json` 是通用片段；若 harness 不在 PATH 中，可用绝对路径：

```json
{
  "mcpServers": {
    "policyguard": {
      "command": "C:\\Python312\\python.exe",
      "args": ["-m", "policyguard_agent.cli", "mcp"],
      "env": {
        "PG_AGENT_BASE_URL": "http://policyguard.internal:27080",
        "PG_AGENT_TOKEN": "proxy-token",
        "PG_AGENT_MCP_DIR": "C:\\pg_agent_mcp"
      }
    }
  }
}
```

工具清单：

| 工具 | 说明 |
| --- | --- |
| `pg_health` | 探活 |
| `pg_upload_project` | 上传源码 ZIP（重复上传原子切换） |
| `pg_create_task` | 单缺陷建任务，返回 taskId |
| `pg_task_status` | 查询 PENDING/RUNNING/SUCCESS/FAILED/CANCELED |
| `pg_download_package` | 成功后下载、安全解压、返回清单/报告摘要/产品/模板；ZIP 与解压目录自动补齐 `防护报告.pdf`（Agent 原生 PDF），`inspectPackage` 含 `visualReportPdfPath` |
| `pg_cancel_task` | 取消 |
| `pg_inspect_package` | 本地包只读检查 |
| `pg_plan_binding` | 生成 `bindings.json` 片段，交运维人工合并；不修改服务端 |
| `pg_scan_source` | 本地静态扫描源码 ZIP/目录（内置引擎 + semgrep-core，候选发现；支持 10 类语言，默认排除测试文件、`include_tests` 可包含），可导出 defects JSON；不依赖 PolicyGuard 服务 |
| `pg_run` | 批量编排一步完成：上传源码 → 逐缺陷建单 → 轮询 → 取包 → 校验 → 报告（remote/local 引擎均可） |
| `pg_generate_policy` | 由已确认漏洞（VulnRecord JSON/文件）生成策略 IR + 完整性/冲突校验 + 渲染；支持 `targets`（默认 `["all"]` 四类，与 HTTP 端点默认 `abstract` 不同）、`existing_rules`（参与冲突校验）、`ttl_hours`；与 `/api/v1/policies/generate` 共用 `generate_policy_document` |
| `pg_validate_policy` | 对策略 IR 执行完整性/冲突校验，返回 ValidationReport；支持可选 `vuln`/`vuln_path` 与 `existing_rules`；与 `/api/v1/policies/validate` 共用 `validate_policy_document` |
| `pg_render_policy` | 将策略 IR 渲染为 abstract / modsecurity / openrasp / apisix（与 CLI `render` 共用 `render_policy_document`） |
| `pg_export_policy` | 由已确认漏洞生成策略与校验结果并导出 Word（docx）报告：支持 `targets`（默认 `abstract`，`all` 四类）、`existing_rules`、`out_path`（默认工作目录 `exports/`）、可选 `include_base64` |
| `pg_strategy_types` | 列出内置策略类型（8 类）与漏洞类型→策略类型映射 |
| `pg_analyze_policy` | 策略分析核心（scope `llm`，对应 `/api/v1/analyze/policy`）：finding/vulnerability → 0.5.7 规则引擎基线 + 可选 LLM 提案/解释/多轮多数/回退；参数 `kind/scan/finding/vuln/override/ttl_hours/source_context/rounds/llm_profile/visual_report_out/pdf_report_out`；无映射 finding 在 LLM 激活时使用通用 draft 基线；提供 `visual_report_out`/`pdf_report_out` 时分别写出 PPT 风格可视化分析报告 HTML（`text/html` 自包含）与 Agent 原生 PDF（`application/pdf`，harness 内直接打开/下载，无需浏览器打印），并在结果附 `visualReport {path, bytes, filename}`、`visualReportPdf {path, bytes, filename, mediaType}` |
| `pg_evaluate` | 对随包内置固化样本集执行策略生成率与校验准确率评估（`summary_only` 可去掉逐样本 details，只读） |
| `pg_monitor` | 监控快照（只读）：引擎模式/版本、semgrep-core 与规则、服务探活、引擎数据（项目/修订/任务状态/bindings）、运行计数与最近一次运行 |
| `pg_runs` | 列出历史运行（runId/项目/计数/起止时间/runDir），支持 `project_id` 过滤与 `limit` |
| `pg_run_report` | 单次运行报告：计数、逐条结果、失败/模板/待审批/需人工处理分组 + `run_summary.md`（可选全文） |
| `pg_advise` | 可选调用 OpenAI 兼容 LLM 审核 `summary`/`run_dir`/`package_dir`（需 `PG_AGENT_LLM_*`；仅返回提示，不改变任务/审批/部署） |

工具返回统一结构：`{"ok": true, "data": ...}` 或 `{"ok": false, "error": {"status","message","retryable"}}`。
大文件不进入模型上下文，只返回路径、文件清单和报告摘要。

## MCP 工具权限与限速

工具层（`ToolRegistry`，同时覆盖 stdio MCP 与本地 API `/api/v1/tools/{name}`）支持 scope 权限、工具白/黑名单与滑动窗口限速，可用环境变量或 `pg-agent mcp` / `pg-agent serve` 参数配置：

| 配置 | 环境变量 | CLI | 默认 |
| --- | --- | --- | --- |
| 允许的 scope（`read,scan,task,llm` 或 profile `readonly`/`standard`/`full`） | `PG_AGENT_TOOL_SCOPES` | `--scopes` | 全部（`full`） |
| 工具白名单（逗号分隔） | `PG_AGENT_TOOL_ALLOW` | `--allow-tools` | 不限 |
| 工具黑名单（逗号分隔，优先于白名单/scope） | `PG_AGENT_TOOL_DENY` | `--deny-tools` | 无 |
| 全局限速：每窗口最大调用次数（0 关闭） | `PG_AGENT_TOOL_RATE_LIMIT` | `--rate-limit` | 120 |
| 限速窗口秒数 | `PG_AGENT_TOOL_RATE_WINDOW` | `--rate-window` | 60 |
| 按工具限速（`tool=n,...`） | `PG_AGENT_TOOL_RATE_LIMITS` | `--tool-rate-limits` | 无 |

工具 scope 分类：`read`（只读/纯计算：health/status/download/inspect/monitor/runs/report/generate/validate/render/export/evaluate/strategy_types）、`scan`（`pg_scan_source`，启动 semgrep-core）、`task`（`pg_upload_project`/`pg_create_task`/`pg_cancel_task`/`pg_run`/`pg_plan_binding`）、`llm`（`pg_advise` 外呼 LLM）。

拒绝与限速返回统一错误结构（MCP 侧 `isError=true`，被拒绝的调用不占用限速额度）：

- `{"type":"PermissionDenied", "reason":"denied|not_allowlisted|scope", "requiredScope":..., "allowedScopes":[...], "message":...}`
- `{"type":"RateLimited", "scope":"global|tool", "limit":N, "windowSeconds":W, "retryAfterSeconds":R, "message":...}`

```sh
pg-agent mcp --scopes readonly                                        # 只读 MCP
pg-agent mcp --deny-tools pg_advise,pg_scan_source --rate-limit 60 --tool-rate-limits pg_run=4
pg-agent serve --scopes standard --tool-rate-limits pg_scan_source=6
```

`pg_monitor` 的 `toolPolicy` 字段返回当前生效的 scopes / 白黑名单 / 限速配置。


### 本地 API（pg-agent serve）鉴权、限速与 TLS

`pg-agent serve` 除工具层权限/限速外，还在 HTTP 层提供：

- **Bearer 鉴权**：`--api-token` / `PG_AGENT_SERVE_TOKEN`（除 `GET /healthz` 外需 `Authorization: Bearer <token>`，否则 401 + `WWW-Authenticate`）
- **HTTP 限速**：全局 `--http-rate-limit`（默认 600 次/窗口，0 关闭）/ `--http-rate-window`（默认 60s）+ 按路由桶 `--http-route-limits`（`scan=20,run=10,generate=40`；桶：`run,scan,generate,task,tools,read`）；超限 429 + `Retry-After`
- **扫描并发调度**：`--scan-max-concurrency` / `PG_AGENT_SCAN_MAX_CONCURRENCY`（默认 0=自动 `max(1, min(4, CPU//4))`，10 核为 2）、`--scan-queue-timeout` / `PG_AGENT_SCAN_QUEUE_TIMEOUT`（默认 300s）；超过并行上限的扫描请求排队，排队超时返回 503 `scan_queue_timeout`；未显式配置 `jobs` 时按 `CPU // 最大并发` 自动设置每扫描 jobs（≤4）；`GET /healthz` 含 `scanScheduler` 快照（active/waiting/completed 等）
- **TLS**：`--tls-cert` + `--tls-key` 同时提供即启用 HTTPS
- `pg_monitor` 的 `servePolicy` 返回生效的鉴权与 HTTP 限速配置
- 示例：`pg-agent serve --api-token "$TOKEN" --tls-cert certs/tls.crt --tls-key certs/tls.key --http-rate-limit 300 --http-route-limits scan=10,run=10`

### DSH 调度层（pg-agent dsh / dsh-mcp）

多 Agent worker 的独立调度控制面（v0.34.0）：SQLite 任务队列（PENDING/RUNNING/SUCCESS/FAILED/CANCELED）、按 worker `/healthz` 的 `scanScheduler.active+waiting` 最少负载路由（健康优先）、瞬时错误重试并换 worker、`idempotency_key` 幂等去重、任务超时与取消（运行中尽力而为）、启动恢复（RUNNING→FAILED `DSH_RESTARTED`、PENDING 重新入队）、可选 API/worker Bearer Token；`pg-agent dsh-mcp` 以 stdio MCP 代理同样的 21 个工具（每个 `tools/call` 独立线程等待），HTTP `/api/v1/analyze/policy` 原样透传到最少负载 worker（可把系统 `POLICY_GUARD_AGENT_URL` 指向 DSH）。

```sh
PG_AGENT_INSTANCE_ID=agent-a pg-agent serve --engine local --port 27100
PG_AGENT_INSTANCE_ID=agent-b pg-agent serve --engine local --port 27101
PG_AGENT_DSH_WORKER_TOKEN="$AGENT_TOKEN" pg-agent dsh --port 27090 \
  --worker http://127.0.0.1:27100 --worker http://127.0.0.1:27101 \
  --db pg_agent_dsh.sqlite3 --max-tasks 4 --task-timeout 600 --retries 2 --api-token "$DSH_TOKEN"
# harness MCP: {"command": "pg-agent", "args": ["dsh-mcp", "--dsh-url", "http://127.0.0.1:27090", "--dsh-token", "<DSH_TOKEN>"]}
```

Agent 侧新增 `--instance-id`/`PG_AGENT_INSTANCE_ID`（`/healthz.instanceId`）、`X-Request-Id` 回显/透传、`PG_AGENT_LLM_PROFILES` + 请求 `llm_profile` 白名单按任务选模型。完整接口、环境变量与边界见 [docs/DSH调度层.md](docs/DSH调度层.md)。

## 日志与错误处理

- **日志配置**（环境变量）：`PG_AGENT_LOG_LEVEL`（`DEBUG/INFO/WARNING/ERROR/CRITICAL`，默认 `WARNING`）、`PG_AGENT_LOG_FILE`（追加 UTF-8 文件日志，父目录自动创建）、`PG_AGENT_LOG_FORMAT`（`text` 默认 / `json` 单行 JSON：`ts/level/logger/message` 及 `exc_info`）
- **日志命名空间**：`policyguard_agent.*`（orchestrator 记录 run start/finished、重试与取包失败；local_engine 记录任务异常；local_api 记录 401/429/未预期异常与 verbose 访问日志；gateway 记录上游错误；mcp_server 记录内部错误；brain 记录 LLM 审核失败）
- **脱敏**：所有日志经过过滤器，屏蔽 `PG_AGENT_TOKEN`/`PG_PROXY_TOKEN`/`PG_AGENT_LLM_API_KEY`/`PG_AGENT_SERVE_TOKEN` 的值及 `Bearer <token>` 片段（替换为 `***`），非字符串参数保持原类型
- **CLI 错误与退出码**：统一捕获并以 `错误：...` 输出到 stderr（无 Python traceback）：
  - `0` 成功（`run`：全部成功/待审批/模板）；`2` `run/resume` 存在 `FAILED/TIMEOUT/ERROR/CANCELED`（以及参数/日志配置错误）
  - `1` 传输错误（`PolicyGuardError`/`TransportError`）、文件不存在、输入/校验错误（`ValueError`/`PackageError`/`ScannerError`/`OSError`）
  - `130` 中断；未预期异常记录 `ERROR` 日志并输出简洁消息，`PG_AGENT_DEBUG=1` 时重新抛出，`PG_AGENT_LOG_LEVEL=DEBUG` 时日志包含完整 traceback
- **API/MCP 错误结构**：本地 API 统一 `{"message": "..."}`（400/401/404/409/413/422/429/500/503，扫描引擎错误附 `code`）；MCP 统一 `{"ok": false, "error": {"type", "message", ...}}`；HTTP 500 与 MCP 内部错误会写 `ERROR` 日志（logger.exception）

## 失败处理矩阵

| 服务端信号 | Agent 动作 |
| --- | --- |
| `EXECUTION_TIMEOUT` / `EXECUTION_INTERRUPTED` | 退避后重建任务，最多 `--retries` 次（默认 2） |
| `UNSUPPORTED_LANGUAGE` / `UNSUPPORTED_DEFECT_TYPE` | 永久失败，跳过并记录，不重试 |
| `INVALID_SOURCE_PATH` / 行号越界 / 文件缺失 | 输入类失败，记录后交人工；路径在入参阶段已自动规范化 |
| 400 / 413 / 404 / 409 | 不盲目重试；保留服务端 `message` 与状态 |
| `SUCCESS` + `generationStatus=TEMPLATE` | 记为 `TEMPLATE`，列出缺失绑定字段，不猜地址 |
| `SUCCESS` + `deployable=true`（strict） | 记为 `AWAITING_APPROVAL`，包已就绪但不下发 |
| 客户端轮询超时 | 尝试取消任务，记为 `TIMEOUT`，可 `resume` |

## 修复执行与生产加固

- 495 条静态审查的修复计划、工单分组、逐 CWE 配方：[remediation/README.md](remediation/README.md)
- 已填 owner 路由/SLA 的修复计划：[remediation_plan_495_owners.xlsx](remediation/remediation_plan_495_owners.xlsx)
- 第一批 20 条严重样本工作包：[wave1_plan.xlsx](remediation/wave1/wave1_plan.xlsx) · [修复说明](remediation/wave1/wave1_fix_notes.md)
- 上游合入跟踪（453 组）：[upstream_merge_tracker.xlsx](remediation/upstream_merge_tracker.xlsx) · [合入手册](remediation/upstream_merge_playbook.md)
- 90 组 SBOM 采集模板与 CI 门禁：[sbom_collection/README.md](remediation/asset_inventory/sbom_collection/README.md) · [dry-run 结果](remediation/asset_inventory/sbom_collection/dry_run/SUMMARY.md)
- 28 个内部补丁 fork 发布包：[fork_release/README.md](remediation/internal_patches/fork_release/README.md)
- 消费方依赖清单采集与校验（132 包模板/自动采集器/SOP/本机自扫）：[consumer_collection/README.md](remediation/upgrade_packages/consumer_collection/README.md) · [采集 SOP](remediation/upgrade_packages/consumer_collection/消费方依赖清单采集SOP_2026-12-14.md)
- 132 升级分批计划（5 批 + 应用自身，执行门禁/跟踪）：[UPGRADE_PLAN_2026-12-14.md](remediation/upgrade_packages/UPGRADE_PLAN_2026-12-14.md) · [upgrade_plan_waves.xlsx](remediation/upgrade_packages/upgrade_plan_waves.xlsx)
- Wave 1 制品级试点（12/12 通过，含 SBOM 校验与 markdown-pdf npm 冒烟）：[WAVE1_PILOT_REPORT.md](remediation/upgrade_packages/wave1/pilot/WAVE1_PILOT_REPORT.md)
- Wave 2 npm 制品级试点（43/43 通过，1 条映射警告）：[WAVE2_NPM_PILOT_REPORT.md](remediation/upgrade_packages/wave2/pilot/WAVE2_NPM_PILOT_REPORT.md)
- 生产加固（nginx TLS + Token + IP 白名单 + 限流 + 体积上限、Compose、systemd、Caddy 备用）：[deploy/prod/README.md](deploy/prod/README.md)
- Windows 生产化部署（TLS 网关、Token、任务计划、防火墙）：[deploy/windows/README.md](deploy/windows/README.md)
- Linux 参考网关部署（无 Docker；PID 脚本 + systemd 单元，对应 deploy/windows 的 Linux 版）：[deploy/linux/README.md](deploy/linux/README.md)
- 执行总状态：[remediation/EXECUTION_STATUS.md](remediation/EXECUTION_STATUS.md)
- 全量交付物状态与时间线：[docs/PolicyGuard_全量交付物状态与时间线_2026-12-14.md](docs/PolicyGuard_全量交付物状态与时间线_2026-12-14.md)
- PolicyGuard Agent 使用说明（Qoder/Codex/CLI/Ollama）：[Markdown](docs/PolicyGuard_Agent_使用说明_2026-12-15.md) · [Word](docs/PolicyGuard_Agent_使用说明_2026-12-15.docx)
- Agent 验收记录：[docs/agent_acceptance_2026-12-13.md](docs/agent_acceptance_2026-12-13.md) · 完整 E2E（2026-12-15）：[docs/agent_full_e2e_2026-12-15.md](docs/agent_full_e2e_2026-12-15.md) · pg_advise 真实本地 Ollama 验证：[docs/agent_pg_advise_ollama_2026-12-15.md](docs/agent_pg_advise_ollama_2026-12-15.md)
- Agent 并发压测：[docs/agent_loadtest_2026-12-13.md](docs/agent_loadtest_2026-12-13.md) · 高并发多客户端压测（128 总并发，0 异常）：[docs/agent_loadtest_highconcurrency_2026-12-15.md](docs/agent_loadtest_highconcurrency_2026-12-15.md) · 扩大样本集测试（50 样本：8 AWAITING_APPROVAL + 42 TEMPLATE，0 异常）：[docs/agent_expanded_sample_test_2026-12-15.md](docs/agent_expanded_sample_test_2026-12-15.md) · 10 分钟 soak：[docs/agent_soak_2026-12-13.md](docs/agent_soak_2026-12-13.md) · 30 分钟失败注入 soak：[docs/agent_soak_2026-12-14.md](docs/agent_soak_2026-12-14.md)
- Windows 8 条测试路由端到端：[deploy/windows/gateway_e2e_8.md](deploy/windows/gateway_e2e_8.md)
- 加固静态检查：`PG_PROXY_TOKEN=... python deploy/prod/harden_check.py`
- TLS 网关验证记录：[tls_gateway_evidence.md](deploy/prod/tls_gateway_evidence.md)

## 安全边界

- **不自动部署**：只生成配置包和报告；`AWAITING_APPROVAL` 明确等待人工。
- **不伪造数据**：`TEMPLATE` 不补目标地址，失败原因原样保留；不宣称漏洞可利用性。
- **源码按不可信输入处理**：路径归一化、拒绝绝对路径与 `..`；解压防 Zip Slip 与体积炸弹。
- **最小权限**：不需要 PolicyGuard 账号；只依赖五个对接接口，可选 Token 由反代校验。
- **路径沙箱（可选，v0.39.0）**：配置 `PG_AGENT_ALLOWED_ROOTS`/`--allowed-roots` 后，MCP/serve 工具只能读写允许根目录内的本地路径（含默认输出目录），越界拒绝 `PATH_NOT_ALLOWED`；未配置时保持向后兼容。
- **审计**：每条结果保留 taskId、尝试次数、错误码、包路径；运行报告落盘。

## 已验证

- 2026-12-31 APISIX / OpenRASP 渲染验证与 APISIX 渲染修复（v0.59.0）：新增 `labs/docker_matrix/run_products.py`（复用 `run_matrix.py` 的应用镜像/网络/策略/探针）与 `rasp_harness.js`：APISIX 3.9.1（`docker.m.daocloud.io/apache/apisix:3.9.1-debian`）以 `APISIX_STAND_ALONE=true` + data_plane yaml 配置加载由 `renderers.apisix.render` 生成的 route/plugins（生成 route + 上游 `matrix-app:8000` + 低优先级兜底 `/*`），3 输入 × {control, active, host_mismatch} 9/9 通过；OpenRASP 由 Node `vm` 桩 `RASP` 运行时加载生成的 `plugin_source`，3 输入 × {attack, benign, wrong_host, wrong_path, expired} 15/15 通过（检查点 sql / readFile+directory / command）；修复 `policyguard_engine/renderers/apisix.py`（与系统同步）`block_uri` 分支：`uri-blocker` 按含 query 的 request URI 匹配，原 `^/x$` 不拦 `/x?...`，现对 `$` 结尾正则追加 `(?:\?.*)?$`；回归测试 `tests/engine/test_acceptance.py::test_apisix_uri_blocker_pattern_blocks_query_string_requests`；结果 `labs/docker_matrix/results/products_20261231-152728.{json,md}`、报告 `docs/products_validation_2026-12-31.md`；Agent 全量 pytest 536 项、mypy strict 88 文件 0 错误、漂移检查通过（41 文件/53 已登记/0 未登记）；系统 0.5.7 全量 pytest 290 passed。
- 2026-12-31 报告 HTML 参照动态验证样式改版（v0.58.0）：`policyguard_engine/core/visual_report.py`（与系统字节一致）新增 CSP meta（`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:`）、内嵌 `report-data` JSON（`policyguard-report-v1`：项目/修订/判定/发现摘要/证据清单/warnings，`<>&` 转义）、吸顶 `<nav class="report-nav no-print">` 目录与 IntersectionObserver 激活、判定概览（徽标+结论+发现数/漏洞类型/组合校验/证据条目/验证层级/目标入口）与编号章节（01 概要/02.. 发现/NN 证据与清单）、正文 `证据` 引用锚点（`#ev-N-source/waf/apisix/rasp/policy`）与 SHA-256 证据清单（冻结/截断/打包状态 + 完整哈希 title）、配置块 `data-lang` 客户端语法高亮（tok-k/s/c/n/v）、复制按钮（clipboard + execCommand 回退）、放大 `<dialog>`（showModal）、既有 `<details>` 推理节选与 `@page A4 landscape`/page-break/`window.print()` 打印保留；测试 `tests/engine/test_strategy_analysis_report.py::test_visual_report_reference_chrome_and_evidence_manifest`；内置浏览器实测 report-data 可解析、引用锚点全部命中、dialog 打开关闭、控制台 0 错误；Agent 全量 pytest 535 项、mypy strict 88 文件 0 错误、漂移检查通过（41 文件/53 已登记/0 未登记）；系统 0.5.7 全量 pytest 289 passed。
- 2026-12-31 Docker 作为输入的自动复验（v0.57.0）：新增独立阶段 `pg-agent docker-verify`（`policyguard_agent/docker_verify.py` + `cli.py`）：输入交付包（单包目录/ZIP 或 v2 交付 ZIP，读取 `rendered.modsecurity`/`waf/modsecurity.conf`）与 `policyguard-docker-input` JSON（`app` image/build+port+host+healthPath、`protection` modsecurity 镜像、`hostHeader`、`probes[expect=blocked|allowed]`），生成验证包 `plan.json` + `modsecurity_override.conf`（sha256 登记）+ 自包含 `verify_docker.py`（仅标准库+docker CLI：起应用容器与 ModSecurity 容器、排除 CRS 仅加载生成规则、探针判定 403/2xx、清理）+ `README.md`，`--run` 自动执行并写 `docker_verify_result.json`；实测 sql_injection 备选 `param_validate` 包 3 探针 PASS（attack 403/benign 200/health 200）、活跃 `block_uri` 包 2 探针 PASS，含 `header_validate` 备选组合时 benign 非预期 403 如实 FAIL；示例 `examples/docker_verify/`、报告 `docs/docker_verify_2026-12-31.md`；测试 `tests/test_docker_verify.py` 4 项；Agent 全量 pytest 534 项、mypy strict 88 文件 0 错误、漂移检查通过（41 文件/53 已登记/0 未登记）；系统 0.5.7 全量 pytest 288 passed。
- 2026-12-31 Docker 靶场矩阵与 ModSecurity 渲染转义修复（v0.56.0）：新增 `labs/docker_matrix/`（零依赖漏洞应用 `apps/app.py`：SQL 注入 `/search`、路径遍历 `/file`、命令注入 `/ping` + Dockerfile；`run_matrix.py` 复用引擎确定性流程 `generate_policy`→`route_pattern`/`scoped_conditions`→`separate_covered_alternatives` 生成活跃/备选规则，在真实 ModSecurity 容器逐组合加载生成的 SecRule 并探针判定；3 个输入 × {control、active 实际下发、备选 param_validate/header_validate 子集、host_mismatch} 共 19 组合 19/19 通过，结果 `labs/docker_matrix/results/matrix_20261231-135354.{json,md}`，报告 `docs/docker_matrix_2026-12-31.md`）；修复 `policyguard_engine/renderers/modsecurity.py`（与系统同步）`_quoted()`：先将正则内 `\"` 归一为 `"` 再转义引号，避免 `\\"` 使 ModSecurity 规则字符串提前结束导致整份配置加载失败；引擎 `tests/engine/test_acceptance.py::test_modsecurity_rule_strings_stay_loadable_for_quote_escaping_regexes`；Agent 全量 pytest 530 项、mypy strict 87 文件 0 错误、漂移检查通过（41 文件/53 已登记/0 未登记）；系统 0.5.7 全量 pytest 288 passed。
- 2026-12-31 v2 批次输入（v0.55.0）：新增共享 `policyguard_engine/core/integration_batch.py`（与系统 `app/core/integration_batch.py` AST 同构，漂移检查 41 文件通过）：`cobot-verification-handoff` 证据交接包解析校验（`parse_handoff_zip`：manifest 绑定/子包 sha256/路径安全/解压预算）、`sast-evidence-bundle-v2` 子包解析（`parse_evidence_bundle`：`entries.result`、`result.json` 的 `task_id`/`verdict`、`files` 校验）、内容寻址 `sourceArchiveId`（`commit_archive`）、证据包登记（`register_verification_package`）、批次创建与幂等（`create_batch`：Idempotency-Key 同键同参 200/异参 409、绑定冲突 409、1-1000 条）、条目执行（`execute_batch_item`：TP/证据门禁 → `SKIPPED/NOT_ELIGIBLE`、`EVIDENCE_MISSING`、`FAILED/EVIDENCE_MISMATCH`、`EVIDENCE_UNSUPPORTED`；复用 `adapt_defect`/`generate_finding`/`write_archive`）、交付包（`manifest.json` + `policies/item-000N.zip`）、状态/取消/重启恢复（`finalize_batch`/`cancel_batch`/`recover_batches`）；`defect_type` 支持漏洞说明回退（`ruleName` → `descript` → `description`），`adapt_defect` 的 message 优先 `descript`；Agent `PolicyGuardClient`/`LocalEngineClient` 新增 `v2_upload_project`/`v2_upload_verification_package`/`v2_create_batch`/`v2_batch_status`/`v2_batch_package`/`v2_cancel_batch`，本地 `_drain` 同时处理 v1 任务与 v2 批次条目；测试：Agent `tests/test_local_engine.py::test_local_engine_v2_batch_flow`（本地端到端 TP/FP 批次+交付包）、`PUBLIC_METHODS` 加 6 个 v2 方法；系统 `tests/test_integration_v2.py` 7 项；Agent 全量 pytest 529 项、mypy strict 87 文件 0 错误、漂移检查通过（41 文件/53 已登记/0 未登记）；系统 0.5.7 全量 pytest 287 项。
- 2026-12-31 项目级配置建议进度（v0.54.0）：`integration_store.project_progress(project_id)` 按项目聚合任务返回“已完成多少个漏洞代码配置建议”（`total/completed/percent/succeeded/template/configuration/failed/canceled/pending/running/updatedAt`，`completed=succeeded+failed+canceled`，`template` 为 SUCCESS 中 `generationStatus=TEMPLATE` 数量）；系统新增只读 `GET /api/v1/project/{projectId}/progress`（`ProjectProgressResponse` 模型；未知项目 404；原契约不变）；Agent 新增 `PolicyGuardClient.project_progress`/`LocalEngineClient.project_progress` 与 `stub` 的 `/project/{id}/progress`，`Orchestrator` 每完成一条输出 `已完成 生成数/总数 个漏洞代码配置建议（状态分项）`（SUCCESS/AWAITING_APPROVAL/TEMPLATE 计入已生成）；测试：系统 `tests/test_integration_progress.py` +2 项与 `test_contract_alignment.py` 追加路径集合更新；Agent `tests/test_client.py::test_task_and_project_progress_from_stub`、`tests/engine/test_integration_results.py::test_project_progress_counts_completed_suggestions`、`test_local_engine.py` PUBLIC_METHODS 加 `project_progress`；Agent 全量 pytest 528 项、mypy strict 86 文件 0 错误、漂移检查通过（40 文件/53 已登记/0 未登记）；系统 0.5.7 全量 pytest 280 项。
- 2026-12-31 集成任务进度（v0.53.0）：引擎/系统 `integration_store.py` 任务表新增 `progress` 列（旧库自动 `ALTER TABLE` 迁移）与 `build_progress`/`report_progress`/`task_progress`：PENDING 为 `queued`（带 `queuePosition`），RUNNING 依次 `prepare`(25%)→`analyze`(50%)→`package`(75%)→`done`(100%)，失败 `failed`/取消 `canceled` 保留步骤与 `finishedAt`，`elapsedSeconds` 按查询时计算；`integration_results.execute_task` 在分析/打包边界上报进度；系统新增 `GET /api/v1/task/{taskId}/progress`（原 `/status` 三字段契约不变）与 `TaskProgress`/`TaskProgressResponse` 模型；Agent 新增 `PolicyGuardClient.task_progress`/`LocalEngineClient.task_progress`，`Orchestrator` 轮询发现阶段变化时输出 `缺陷ID STATE · 阶段 百分比% 说明`（旧服务端 404 自动忽略）；`stub` 支持 `/progress`；测试：系统 `tests/test_integration_progress.py` 3 项 + `test_contract_alignment.py` 路径集合更新；Agent `tests/test_orchestrator.py` 1 项、`tests/engine/test_integration_results.py` 1 项、`test_local_engine.py` PUBLIC_METHODS 加 `task_progress`；Agent 全量 pytest 526 项、mypy strict 86 文件 0 错误、漂移检查通过（40 文件/53 已登记/0 未登记）；系统 0.5.7 全量 pytest 278 项。
- 2026-12-31 LLM 多轮并发询问（v0.52.0）：`analysis._run_rounds` 将 `rounds`（1-5）轮由串行循环改为 `ThreadPoolExecutor` 并发发起（每轮同一 prompt、互不依赖），全部返回后按轮次顺序汇总，校验门/多数表决/稳定性判定与思考轨迹阶段顺序保持不变（并发下响应与轮次号的对应不固定，`round_errors` 与失败轮次轨迹按结果归类）；单条分析耗时由约 N×单轮降为约 1×单轮，峰值 LLM 并发 ≈ 分析并发数 × rounds（16 并发 × 3 轮 ≈ 48 在飞请求，按模型限速/配额调整 rounds）；`tests/test_analysis.py` 新增 `test_llm_rounds_are_requested_concurrently`（barrier 断言 3 轮同时在飞）并适配并发下响应乱序的两处断言；Agent 全量 pytest 524 项 519 passed/3 skipped/2 failed（均为 Windows 环境限制，同 v0.51.0）、mypy strict 86 文件 0 错误、漂移检查通过（40 文件/53 已登记/0 未登记）。
- 2026-12-31 上传分析范围限定与 16/32 并发运行配置（v0.51.0）：上传流程（引擎/系统 `code_workflow.save_scan` 同步，`description_scope_locations`）只保留代码说明列表内的发现（`description_hint=true` 或已确认 `vuln`/`status=confirmed`），其它扫描发现忽略（不分析、不生成策略、不上报）并记录 `analysis_scope`（`description-list`：`listed/kept/excluded`；无说明的漏洞 JSON 输入 `input-list`）与限定范围 warning，自动生成/修订仅针对保留发现；LLM 提示词追加“只分析本条输入的这一个漏洞：禁止分析、评论、扩展或生成针对其它漏洞（其它文件、行号、类型或接口）的说明或规则”。新增 `policyguard_agent/runtime_config.py`：`PG_AGENT_CONFIG_FILE`/`POLICY_GUARD_CONFIG_FILE` 或默认 `%APPDATA%\PolicyGuard\runtime.json`（Linux/macOS `~/.config/policyguard/runtime.json`；空字符串禁用）读取 `agent_workers`（1-32），`AgentConfig.workers` 上限 16→32，优先级 `--workers` > `agent_workers` > `PG_AGENT_WORKERS` > 默认 4，非法值/坏 JSON 抛 `ValueError`；`examples/runtime.json.example`、`examples/agent.env.example`、`deploy/windows/start.ps1`（透传 `POLICY_GUARD_CONFIG_FILE`）。测试：`tests/test_analysis_scope.py` 3 项（说明列表过滤/无说明保留全部/混合输入保留已确认 JSON）、`tests/test_config.py` +3 项（16/32 与优先级、非法值、禁用与共享 env 变量）、`tests/test_analysis.py` 提示词断言、`tests/test_local_code_workflow.py` 断言 `analysis_scope`；Agent 全量 pytest 523 项 518 passed/3 skipped/2 failed（均为 Windows 环境限制：无符号链接特权；`test_dsh_http_api_and_mcp_proxy` 子进程 UTF-8 输出被本地 GBK 解码，已在改动前 HEAD 复现）、mypy strict 86 文件 0 错误、漂移检查通过（40 文件/53 已登记/0 未登记）；系统 0.5.7 全量 pytest 275 passed（含 `tests/test_runtime_config.py` 12 项与 `tests/test_code_workflow.py` +2 项）。
- 2026-12-30 默认引擎改为本地引擎（v0.50.0）：`AgentConfig.engine` 与 `AgentConfig.from_env()`（`PG_AGENT_ENGINE` 未设置时）默认值 `remote`→`local`，`health/doctor/run/resume/mcp/serve/dsh/serve` 等全部 CLI 命令与 MCP 工具默认使用进程内 0.5.7 引擎，不再调用原 PolicyGuard 服务；显式 `--engine remote` 或 `PG_AGENT_ENGINE=remote` 仍可切回远程。`serve` 原先的“默认 local”特判已由配置默认值统一。`pg-agent demo` 仍指向本地 stub（显式 `engine="remote"`，不涉及原系统）。测试：新增 `tests/test_config.py` 默认/覆盖 2 项、`tests/test_local_engine.py` 默认 CLI `health/run` 1 项，契约测试补默认 `LocalEngineClient` 断言；12 个依赖旧默认的 remote 用例显式标注 `engine="remote"`/`--engine remote`；Agent pytest 511 passed/3 skipped（`test_walk_prunes_excluded_dirs_and_skips_symlinks` 仍仅 Windows 无符号链接特权失败，属环境限制）、mypy strict 0 错误、漂移检查通过（40 文件/53 已登记/0 未登记/244 样本一致）；`verify-llm --rounds 1` 使用 `deepseek-flash`（`%APPDATA%\PolicyGuard\agent.env`）通过
- 2026-12-30 弱认证/弱密码学/资源耗尽映射与六语言类别语义扩大（v0.49.0）：`registry.py` 的 `VULN_STRATEGY_MAP` 29→32 类，新增 `weak_authentication`（`block_ip`/`block_uri`/`param_validate`/`rasp_hook`/`rate_limit`）、`weak_crypto`（`block_ip`/`block_uri`/`rasp_hook`/`rate_limit`）、`resource_exhaustion`（`block_ip`/`block_uri`/`param_validate`/`rasp_hook`/`rate_limit`），`RASP_HOOK_MAP` +3 同名钩子；`extractor.py` 新增 3 条 `ATTACK_PATTERNS`（`weak_authentication` `password=admin`/`username=admin`/`default credentials`、`weak_crypto` `md5`/`sha1`/`des`/`rc4`/`ecb`、`resource_exhaustion` `sleep(≥3 位正整数)`/`while(true)`/`repeat(≥5 位数)`/`zip bomb`，`password=Str0ng!Pass`/`sha256(...)`/`sleep(10)` 不命中）；`defect_adapter.py` 的 `CWE_TYPES` 35→143（+108：weak_authentication 18 项、weak_crypto 13 项、resource_exhaustion 17 项、weak_randomness +2、sensitive_data_exposure +23、unauthorized_access +15、path_traversal +5、integer_overflow +5、rce/xss/business_logic/race_condition 若干；CWE-125/787/457/119/444/843/369 等仍保持无映射）；`upload_contract.py` 新增 16 条中英文 `DESCRIPTION_ALIASES`，`finding_labels.py`/`visual_report.py` 新增中文名（弱认证与会话校验/弱密码学算法/资源耗尽与异常恢复，系统 `policy-guard-0.5.7/app/` 副本同步，漂移 0）；`category_analysis.py` 的 `CWES`/`MESSAGES` 新增 3 类（CWE-287/CWE-327/CWE-400），六语言类别语义新增：Python `password == "字面量"`、`hashlib.md5/sha1`/`hashlib.new("md5"/"sha1")`、无 `break/return/raise` 的 `while True`、`range(request…/request 派生变量)` 循环；JavaScript `password === "字面量"`、`createHash("md5"/"sha1")`/`createCipher(iv)("des"/"des3"/"rc4"/"bf")`、`while(true)`/`for(;;)` 无跳出、`for(… < req.query/body/params…)`；Java `password.equals("字面量")`、`MessageDigest.getInstance("MD5"/"SHA-1")`/`Cipher.getInstance("DES"/…/"Blowfish")`、`while(true)`/`for(;;)` 无跳出；Go `password == "字面量"`、`md5.New/Sum`/`sha1.New/Sum`、`for {` 无 `break/return`；PHP `$password === "字面量"`、`md5(`/`sha1(`、`while(true)` 无 `break/return/exit/die`；C `strcmp(*pass*/*pwd*, "字面量")`、`MD5/SHA1_Init/Update/Final`/`EVP_md5/EVP_sha1`、`while(1)`/`for(;;)` 无 `break/return/goto`（安全对照 `hmac.compare_digest`/`bcrypt.compareSync`/`constantTimeEquals`/`subtle.ConstantTimeCompare`/`password_verify`/`constant_time_compare`、`sha256`/`SHA-256` 哈希、含 `break` 的无限循环、常量边界循环 0 误报）；漏洞数据集 2250 条 CWE 映射覆盖率 991→1971（44.0%→87.6%）；新增 `tests/engine/test_auth_crypto_resource.py` 7 项 + `tests/test_unmapped_expansion.py` 4 项（10+3 类 engine 模式可分析、3 类特性驱动 5/4/5 条规则与 `param:q`/钩子、`buffer_overflow` 仍 `UNSUPPORTED_VULNERABILITY`），Agent pytest 508 passed/3 skipped（`test_walk_prunes_excluded_dirs_and_skips_symlinks` 仍仅 Windows 无符号链接特权失败，属环境限制）、mypy strict 85 文件 0 错误、漂移检查通过（40 文件/53 已登记/0 未登记/244 样本一致）、系统 0.5.7 208 passed/46 skipped/1 warning；版本 0.49.0
- 2026-12-30 无映射漏洞类型补全映射与可检测范围扩大（v0.48.0）：此前 10 类无映射漏洞（`integer_overflow`/`use_after_free`/`session_fixation`/`sensitive_data_exposure`/`weak_randomness`/`postmessage_origin`/`insecure_tls`/`business_logic`/`race_condition`/`redos`）全部补全策略映射——`registry.py` 的 `VULN_STRATEGY_MAP` 19→29 类（`integer_overflow`/`business_logic`/`redos` 生成 `param_validate`，全部含 `block_ip`/`block_uri`/`rasp_hook`/`rate_limit`），`RASP_HOOK_MAP` +10（`sensitive_data_exposure→sensitive_data_leak`、`insecure_tls→tls_verification`、`redos→regex_dos` 等）；`extractor.py` 新增 5 条 `ATTACK_PATTERNS`（`integer_overflow` 2147483647/0x7fffffff、`session_fixation` `JSESSIONID=`、`sensitive_data_exposure` `password=`、`insecure_tls` `verify=false`、`redos` 嵌套量词 `(a+)+`，简单量词 `a+1` 不命中）；`defect_adapter.py` 的 `CWE_TYPES` +15（CWE-190/191→integer_overflow、416→use_after_free、384→session_fixation、532→sensitive_data_exposure、338/330→weak_randomness、346→postmessage_origin、295/297→insecure_tls、840/841→business_logic、367/362→race_condition、1333→redos；`buffer_overflow`（CWE-125/787/457/119）仍保持无映射）；`upload_contract.py` 新增 10 类中英文 `DESCRIPTION_ALIASES`，`finding_labels.py`/`visual_report.py` 新增对应中文名称（系统 `policy-guard-0.5.7/app/` 副本同步，漂移 0）；类别语义 `category_analysis.py` 扩语言检测——Python 敏感命名函数内 `random.*` 弱随机数与 `os.path.exists`→`open(w/a/x/+)`/`os.remove/rename` TOCTOU 竞态，JavaScript/Java `console`/`log` 敏感字段日志泄露与 `RegExp(req…)`/`Pattern.compile(request.getParameter…)` ReDoS，Java 敏感命名方法 `new Random()`/`Math.random()` 弱随机数，Go `log.Printf`/PHP `error_log` 拼接口令/令牌日志泄露（安全对照 `secrets.token_hex`/`ThreadLocalRandom`/静态正则/`log("token ok")` 不误报）；`assets/rules/extension.yml` 追加 6 条配置/搜索规则（Python/Java 关闭 CSRF 防护、Python/Java/JavaScript/PHP 关闭点击劫持防护，`severity: ERROR`、CWE-352/CWE-1021），扩展规则共 34 条=28 污点+6 配置，29 类映射漏洞全部具备检测覆盖（`PG_AGENT_EXTENSION_RULES=0` 仍可关闭扩展）；`pg-agent verify-llm` 无映射演示用例随映射调整切换为 `unmapped_buffer_overflow`（`buffer_overflow`）；漏洞数据集 2250 条样本 CWE 映射覆盖率 628→991（44.0%）；新增 `tests/engine/test_category_expansion.py` 7 项（策略/钩子、CWE 映射与 `buffer_overflow` 拒绝、别名/中文名/`validate_description`、攻击特征与特性驱动策略、ReDoS 负例、5 语言类别语义命中与安全对照 0 误报）+ `tests/test_unmapped_expansion.py` 3 项（10 类 engine 模式可分析、`integer_overflow`/`redos` 5 条规则与 `regex_dos` 钩子、`buffer_overflow` draft finding 仍 `UNSUPPORTED_VULNERABILITY`），`test_scan_rules.py` 扩展为 34 条规则与 8 处 CSRF/点击劫持命中（关闭扩展后 0 命中），acceptance/analysis/compare/tools/verify-llm 等测试同步；Agent pytest 500 passed/3 skipped（另有 1 项 `test_walk_prunes_excluded_dirs_and_skips_symlinks` 仅在 Windows 无符号链接特权环境失败，属环境限制）、mypy strict 85 文件 0 错误、漂移检查通过（40 文件/52 已登记/0 未登记/244 样本一致）、系统 0.5.7 208 passed/46 skipped/1 warning；版本 0.48.0
- 2026-12-29 扩展规则与扫描准确度/效率优化（v0.47.0）：新增 `policyguard_agent/assets/rules/extension.yml` 28 条 taint 规则（Python/Java/JavaScript·TypeScript/PHP/Go，新增 10 类可检测漏洞 ssti/xxe/deserialization/open_redirect/xpath_injection/ldap_injection/file_upload/nosql_injection/prototype_pollution/crlf_injection，19 类策略映射可检测覆盖 8/19→17/19），`scan_rules.py` 合并基础 40 条与扩展规则，`PG_AGENT_EXTENSION_RULES=0` 可关闭；规则文件 JSON 优先加载；10 条扩展规则与 11 条基础规则在内存中叠加已审核净化函数（`HTMLFilter.filter`/`DOMPurify.sanitize`/`os.path.basename` 等，不改动基础规则资产），`java.file_upload` 仅匹配 `javax.servlet.http.Part.write` 类型化 sink；类别分析单遍掩码花括号配对（忽略字符串/注释中的花括号）、Java 整数溢出忽略字面量操作数；扫描器 Python AST 共享缓存、摘要/类别分析与 semgrep-core 并发、`os.walk` 剪枝排除目录并跳过软链、源码行缓存；310 例固化扫描评估 TP 188/FP 0/FN 0/TN 150（FP 1→0），Tomcat/Arrow 真实源码复测无新增误报（Tomcat 20→12、Arrow 21→9）；新增 `tests/test_scan_rules.py` 12 项 + `tests/engine/test_scanner_optimizations.py` 11 项；Agent pytest 490 passed/3 skipped、mypy strict 85 文件 0 错误、漂移检查通过（40 文件/49 已登记/0 未登记/244 样本一致）；版本 0.47.0
- 2026-12-28 Agent 原生 PDF 报告与 harness 内打开/下载（v0.46.0）：新增 `policyguard_agent/report_pdf.py`（reportlab A4 横向：封面 + 每条发现一页，内容与 PPT 风格 HTML 对齐——源码节选、综合分析结果与思考过程、传播路径与 PoC、三产品卡片、Policy IR 规则表、基线对比；自动发现平台 CJK 字体 STHeiti SC/微软雅黑/DroidSansFallback/WenQuanYi + `fc-match`，`PG_AGENT_PDF_FONT`/`PG_AGENT_PDF_FONT_BOLD` 可覆盖，兜底 `STSong-Light` CID，reportlab 懒加载）；`analysis_report.analysis_pdf` 与 CLI `pg-agent analyze --pdf-report-out FILE`/`--no-pdf-report`（默认 `--out` 同名 `.pdf` 或 `exports/防护报告.pdf`，JSON `visualReportPdfPath`，非 JSON 打印 `PDF 报告：<path>（Agent 原生生成，可在 harness 内直接打开/下载）`，不再要求浏览器打印导出）；本地 HTTP 新增 `POST /api/v1/analyze/policy/visual-report.pdf`（默认 `inline`，`?download=1` 为 `attachment`，`filename="visual-report.pdf"`+`filename*=UTF-8''防护报告.pdf`）、修订 `GET /api/v1/code/projects/{projectId}/revisions/{revision}/visual-report.pdf` 与单条 `.../findings/{findingId}/visual-report.pdf`（按需生成落 `generation` 桶、`visual_report_pdf_url`、旧版按需/404/422 兼容）；MCP `pg_analyze_policy` 新增 `pdf_report_out`（返回 `visualReportPdf {path, bytes, filename, mediaType}`），`pg_download_package`/`GET /api/v1/task/{taskId}/package`/`download_package` 自动为引擎交付包补齐 `防护报告.pdf`（`package.augment_package_zip`/`write_package_pdf`，`inspect_package` 返回 `visualReportPdfPath`，`summary_text`/`run_summary.md` 显示 `PDF 报告`/`原生 PDF 报告`，幂等跳过已有 PDF 与 stub/不兼容包）；本地代码工作流修订/单条产物与 `TaskOutcome` 带 `visualReportPdfPath`/`visual_report_pdf_url`；`pg-agent demo` stub 包同步写入 `防护报告.pdf`；离线包脚本将 `reportlab>=4.2` 纳入 wheel 下载并补充 `analyze` 用法，`ci.yml`/`release.yml` 三平台新增 `analyze --pdf-report-out` 与交付包 `防护报告.pdf` 冒烟；新增 `tests/test_report_pdf.py` 4 项（辅助函数、空结果封面、丰富成功条目含 7 条规则与完整思考步骤、失败+模板+回退+通用基线+最小条目），`test_analysis_report.py` +2、`test_package.py` +2、`test_analysis_api.py` +1、`test_local_code_workflow.py` +1、`test_tools.py` +1、`test_cli.py`/`test_local_engine.py`/`test_path_guard.py` 扩展；Agent 467 passed/3 skipped、mypy 84 文件 0 错误、系统 254 passed（并行偶发第 2 条线程告警）、漂移检查通过（40 文件/37 已登记/0 未登记/244 样本一致）；真实 HTTP 打开/下载 200 `application/pdf`（207,999/208,000 B）、离线包死代理实测 `analyze` PDF 与 `run` 包 `防护报告.pdf`、PyMuPDF 渲染目检中文无乱码
- 2026-12-28 Agent 侧思考过程与可视化结果（v0.45.0）：新增 `policyguard_agent/analysis_report.py`——把任意 `analyze_policy` 结果（finding/vulnerability，engine/LLM 提案/解释/通用 draft 基线/模板降级）转换为 PPT 风格单页可视化分析报告 HTML（复用 `policyguard_engine/core/visual_report.py`，含漏洞信息、综合分析结果、思考过程、三产品渲染与告警）及终端文本摘要（策略编号/规则数/有效期/目标/分析模式/策略来源/`思考过程（Harness 编排 N 步 · 智能体推理 M 步）` 逐步骤输出与推理节选/多轮结果/策略解释）。Agent 各使用路径接入：① CLI 新增 `pg-agent analyze --input <json> | --vuln <json> [--source-context FILE] [--rounds 1-5] [--ttl-hours N] [--llm-profile NAME] [--out FILE] [--visual-report-out FILE] [--no-visual-report] [--json]`，终端打印思考过程并默认写出可视化 HTML（与 `--out` 同名 `.html`，否则 `exports/防护报告.html`；`--json` 含 `visualReportPath`），失败输出 `分析失败：{code} — {message}` 退出码 1；② 本地 HTTP 新增 `POST /api/v1/analyze/policy/visual-report`（请求体同 `/api/v1/analyze/policy`，返回 `text/html; charset=utf-8`、`Content-Disposition: inline` 与 RFC 5987 中文名 `防护报告.html`，计入 `generate` 限速桶，错误 422 `{message, code}`）；③ MCP `pg_analyze_policy` 新增可选 `visual_report_out`（加入 `PATH_ARG_KEYS` 路径沙箱，越界 `PATH_NOT_ALLOWED`），写出 HTML 并在结果附 `visualReport {path, bytes, filename}`；④ 本地代码工作流 `scan`/`patches`/`run` 每条 finding 策略带 `strategy_analysis.thinking`（LLM 解释/提案、通用 draft 基线与失败降级同步透传/记录），修订可视化 HTML `{revision}.html`/`{revision}/{finding_id}.html` 与 ZIP `防护报告.html`/`防护报告.md` 含思考过程；⑤ 本地引擎/离线运行交付包 `防护报告.html`/`防护报告.md` 含思考过程与可视化报告，`inspect_package` 增加 `visualReportPath`、`summary_text` 增“可视化报告”行、`TaskOutcome.to_dict()` 增 `visualReportPath`、`run_summary.md` 产物列注明；⑥ `pg-agent demo` 离线 stub 包写入示例 `防护报告.html`（标注 stub-demo / 离线 stub 演示包）。引擎同步：`policyguard_engine/core/code_workflow.py::create_revision` 新增 `finalize` 钩子、`core/integration_results.py::execute_task` 新增 `prepare` 钩子（系统 `policy-guard-0.5.7/app/` 副本同步，漂移 0）；`local_workflow._enrich_policies` 与 `local_engine._prepare` 注入策略思考过程；`models.py` 新增 `TaskOutcome.visual_report_path`/`visualReportPath`。测试：新增 `tests/test_analysis_report.py` 9 项（engine/LLM 提案/LLM 解释/通用 draft/模板降级/CLI 成功与错误）、`tests/test_analysis_api.py` +2（visual-report 端点 HTML 与错误）、`tests/test_tools.py` +1（`pg_analyze_policy` 写可视化报告）、`tests/test_path_guard.py` 扩展（`visual_report_out` 越界拒绝）、`tests/test_local_code_workflow.py` +2（修订/单条/ZIP 思考过程与可视化报告、LLM 解释真实智能体轨迹）、`tests/test_local_engine.py` +1（交付包与 `inspect_package`/`run_summary`）、`tests/test_package.py` +1、`tests/test_cli.py` +1（demo 包可视化报告）；`tests/conftest.py` 新增 autouse `_isolate_agent_env` 清空 `PG_AGENT_LLM_*`/`PG_AGENT_ANALYSIS_*` 并设 `PG_AGENT_ENV_FILE=""`，保证测试不继承本机 `~/.config/policyguard/agent.env` 且离线可复现。Agent pytest **456 passed, 3 skipped**，mypy strict **83 源文件 0 错误**（Agent 40 + engine 43），引擎漂移检查 0 未登记漂移（40 文件/37 有意差异/244 样本一致），系统 0.5.7 **254 passed, 1 warning** 不变；版本 0.45.0。
- 2026-12-28 智能体思考过程与 PPT 风格可视化报告 + 打印/PDF（v0.44.0）：`analysis.py` 新增 `analysis["thinking"]` 思考过程（≤24 步：`actor`=harness/agent、`stage`=input/facts/baseline/prompt/round/validate/decide、`title`/`detail`/`status`=ok/warn/error/info、可选 `round`/`model`/`duration_ms`/`error`、`output`≤400 字符、`reasoning`≤1200 字符；`_llm_chat` 返回 `(content, reasoning)` 读取 `reasoning_content`/`reasoning`；`ROUND_ERROR_DETAILS` 映射 `llm-error`/`invalid-json`/`empty-response`/`invalid-policy`；`strategy_analysis` 随结果透传 `thinking`）；系统/引擎 `patch_reports.py` Markdown 报告新增 `#### 思考过程（Harness 编排 + 智能体推理）`（节选裁剪 320 字符），`write_archive` 增加 `防护报告.html`；新增 `policyguard_engine/core/visual_report.py`（与系统 `app/core/visual_report.py` 字节一致，纯标准库）生成 PPT 风格自包含 HTML 幻灯片（源码节选命中行/汇聚点标注、综合分析结果与思考过程、问题传播路径与 PoC、WAF·ModSecurity / API 网关·APISIX / RASP·OpenRASP 三产品卡、`防护策略（Policy IR）` 表含不换行优先级列、规则引擎基线 vs 智能体分析对比卡；`@page{size:A4 landscape;margin:9mm}` + `page-break-after:always`；`打印 / 导出 PDF` 按钮调用 `window.print()` 由浏览器另存为 PDF；全量 `html.escape`）；`write_revision_files` 落盘 `{revision}.html` 与 `{revision}/{finding_id}.html` 并写入 `visual_report_url`，`protection_history` 记录 `visual_report_url`；新增 `GET /api/v1/code/projects/{project_id}/revisions/{revision}/visual-report` 与 `.../findings/{finding_id}/visual-report`（系统 `routes_code.py` 与 Agent `local_workflow.py`/`local_api.py` 同步；`text/html; charset=utf-8` + `Content-Disposition: inline` RFC 5987 中文文件名；旧修订缺 `.html` 时按 `{revision}.json` 即时渲染；未知产物/记录 404、非法 revision/finding id 422）；系统网页端（`app/static/{index.html,app.js,app.css}`）新增思考过程轨迹（Harness/智能体分组计数、步骤状态、输出节选、`模型推理节选` 折叠、历史表 `思考过程：Harness N 步 · 智能体 M 步`、客户端 Markdown 预览同步渲染）与 `可视化防护报告（PPT 风格 · 可打印为 PDF）` 区块（iframe `srcdoc` 预览、下载 HTML、打印/导出 PDF 按钮、竞态保护）。测试：`tests/test_analysis.py` +6（6 种思考轨迹场景）、`tests/test_analysis_api.py` 断言 `thinking` 阶段、`tests/engine/test_strategy_analysis_report.py` +7（Markdown 思考段/裁剪、HTML 幻灯与转义/失败与内置变体、ZIP 与落盘产物）、`tests/test_local_code_workflow.py` +1（visual-report 端点、旧修订即时渲染、404/422 边界）；系统 `tests/test_code_workflow.py` +1、`tests/test_frontend_analysis.py` +4、`tests/test_strategy_analysis_report.py` +7。假 OpenAI 兼容 LLM 2 轮（含 `reasoning_content`）`PG_AGENT_ANALYSIS_MODE=llm` 联调 + 前端浏览器实测通过（思考过程 9 步 = 7 Harness + 2 智能体、推理节选 2 条、历史单元格 `思考过程：Harness 7 步 · 智能体 2 步`、可视化 iframe 26,193 字符、ZIP 含 `防护报告.html`）。Agent pytest **439 passed, 3 skipped**，mypy strict **82 源文件 0 错误**（Agent 39 + engine 43），引擎漂移检查 0 未登记漂移（40 文件/37 有意差异/244 样本一致），系统 0.5.7 **254 passed, 1 warning**；版本 0.44.0。
- 2026-12-22 真实 LLM 对比演示固化与多轮解释配对修复（v0.43.0）：`scripts/compare_static_vs_agent.py` 启动调用 `load_env_file()`（与 `pg-agent` CLI 一致，自动读取 `PG_AGENT_ENV_FILE`/默认 `~/.config/policyguard/agent.env`，不覆盖已有进程环境变量）；修复 `analysis._llm_result` 多轮解释选择：当存在有效提案时，解释优先取与最终多数/唯一提案同一轮次的解释（按规则指纹配对，`_analyze_finding`/`_analyze_vulnerability` 记录 `proposal_explanations`），避免“解释-only 多数轮说不要替代、最终却采用另一轮提案”的不一致；无有效提案时仍按全部解释多数选择。测试：`tests/test_analysis.py` +1（22 项：1 轮有效提案+2 轮 explanation-only → 采用提案并返回该提案轮解释）、`tests/test_compare.py` +1（10 项：子进程运行对比脚本验证自动加载 `agent.env` 的 base_url/model，LLM 不可达时回退 `engine-fallback`）。真实 `deepseek-flash` 对比演示（rounds=3，Arrow 4 + Tomcat 6 共 10 用例 × 3 轮 = 30 次调用，总耗时 148.9s）：静态 10/10 校验通过（8.447ms）、Agent 10/10 校验通过、模式 `llm` 1 + `llm-explanation` 9、有效提案轮 1/30、stable 0/10、`source_context` 10/10、解释 10/10、与基线不同 0/10；另一次同日运行（修复前）曾 2 个有效提案/2 个不同策略，体现远端波动；报告固化 `docs/agent_compare_demo_2026-12-22.{md,json}` 与 `docs/对比演示操作清单.md`（复现命令/讲解清单/断言/排错）；Agent pytest **425 passed, 3 skipped**，mypy strict **81 源文件 0 错误**（Agent 39 + engine 42），系统 242 passed/1 warning 不变；版本 0.43.0。
- 2026-12-22 MCP HTTP SSE 响应与 MCP 接入文档刷新（v0.42.0）：`POST /mcp`（含 `/api/v1/mcp` 别名）在 `Accept` 仅含 `text/event-stream`（不含 `application/json`）时返回 `text/event-stream` SSE 响应（每条 JSON-RPC 响应一个 `event: message` / `data: <json>` 事件，`Cache-Control: no-cache`，写完即关闭）；`Accept` 同时含 `application/json` 时仍返回 JSON；通知仍为 202 空响应。新增 `tests/test_mcp_http.py` 1 项（SSE 单条 ping、批量两个事件、JSON 优先协商、通知 202、tools/call SSE 结果）。刷新过时文档：重写 `docs/mcp-setup.md` 为当前 0.42.0 口径（21 工具、stdio 本地引擎/远程、Qoder/Codex 配置、`agent.env`+`verify-llm`、HTTP `/mcp` JSON/SSE、DSH、验证与排错）；更新 `docs/qoder_policyguard_agent.md` 与 `docs/codex_policyguard_agent.md`（21 工具清单、`pg_run` 批量、`pg_scan_source` 候选、`pg_analyze_policy`/`pg_advise`、路径沙箱与 `--engine local` 配置）；修正 Windows 离线包模板 `build_offline_bundle.ps1` 工具数 20→21。Agent pytest **423 passed, 3 skipped**，mypy strict **81 源文件 0 错误**（Agent 39 + engine 42），系统 242 passed/1 warning 不变；版本 0.42.0。
- 2026-12-22 引擎/系统漂移检查与系统 validator 同步（v0.41.0）：新增 `policyguard_agent/engine_drift.py` 与 `scripts/check_engine_drift.py`（`--json`/`--engine-root`/`--app-root`）——对比系统 `policy-guard-0.5.7/app/` 与 vendored `policyguard_engine/`：`registry.py`、`rules/scanning.yml`、244 个固化样本字节/哈希一致；共享模块 AST 归一化（忽略导入/注解/文档字符串/无值 AnnAssign）按顶层组件语义对比，`INTENTIONAL_DRIFT` 登记 37 项有意差异（本地 API 数据目录覆盖、内置样本/规则路径、系统 Agent 委托、引擎热路径优化等）及原因，未登记漂移退出码 1；CI Linux job 在 mypy 后新增 `Engine drift check` 步骤；同步系统 `app/core/validator/integrity.py::_condition_holds` 空值保护与 `conflict.py::_condition_relation` 缺失 CIDR 值/IPv4-IPv6 分支到引擎版本（避免空值覆盖检查与 CIDR 冲突检查崩溃），系统 `tests/test_acceptance.py` +2（空值条件不崩溃、CIDR None 不崩溃）；新增 `tests/test_engine_drift.py` 3 项（真实仓库检查通过、归一化忽略导入/注解/文档字符串、合成资产与未登记语义漂移可检出）。Agent pytest **422 passed, 3 skipped**，mypy strict **81 源文件 0 错误**（Agent 39 + engine 42）；系统 0.5.7 **242 passed, 1 warning**；版本 0.41.0。
- 2026-12-22 MCP HTTP 接入（v0.40.0）：`pg-agent serve` 新增无状态 HTTP MCP 端点 `POST /mcp`（别名 `POST /api/v1/mcp`）——复用 `McpServer.handle` 新增 `mcp_server.process_message(registry, message)`，请求体支持 JSON-RPC 2.0 单条或批量数组，响应 `initialize`/`ping`/`tools/list`/`tools/call`/`resources/list`/`prompts/list`，通知返回 HTTP 202 空响应；`GET /mcp` 返回 405（`Allow: POST`）；`route_bucket` 将 `/mcp`、`/api/v1/mcp` 归入 `tools` 桶，继承 Bearer 鉴权、HTTP 路由限速、工具权限/速率限制与路径沙箱（越界返回 `PATH_NOT_ALLOWED`）。新增 `tests/test_mcp_http.py` 4 项（initialize/tools/list/tools/call 21 工具/notification 202/别名/缺工具名 -32602/非法 JSON 400；批量含通知与空批量/非对象/未知方法 -32601/非法请求 -32600/GET 405；`route_bucket` + Bearer 401/200 + `tools=1` 限速 429；`pg_plan_binding` 越界 PATH_NOT_ALLOWED）；Agent pytest **419 passed, 3 skipped**，mypy strict **80 源文件 0 错误**（Agent 38 + engine 42），系统 240 passed/1 warning 不变；版本 0.40.0。
- 2026-12-22 harness/MCP 路径沙箱（v0.39.0）：新增 `policyguard_agent/path_guard.py`（`parse_allowed_roots`/`PathGuard`/`PathNotAllowed`）；`AgentConfig.allowed_roots` 读取 `PG_AGENT_ALLOWED_ROOTS`（os.pathsep 分隔多个根目录），`pg-agent mcp/serve --allowed-roots` 可覆盖；`ToolRegistry.call` 在调用工具前校验所有路径参数（`zip_path`/`source_path`/`vuln_path`/`defects_path`/`description_path`/`package_dir`/`run_dir`/`output_dir`/`dest_dir`/`out_path`/`defects_out`）以及隐式默认目录（`work_dir/packages`、`bindings_fragment.json`、`exports`、`config.output_dir`），解析 `~`/相对路径/`..`/符号链接后必须位于允许根目录内，否则返回 `{"ok": false, "error": {"type": "PathNotAllowed", "code": "PATH_NOT_ALLOWED", ...}}`；未配置时保持原有不受限行为。`pg_monitor`/`pg-agent doctor`/`/healthz` 增加 `pathSandbox: {enabled, allowedRoots}`；`examples/agent.env.example` 增加注释示例。新增 `tests/test_path_guard.py` 5 项（路径解析/前缀与 `..` 绕过拒绝/相对路径、`PG_AGENT_ALLOWED_ROOTS` 与 CLI 参数、允许与越界写、越界读/默认输出/zip 目录越界、未配置保持原行为）。Agent pytest **415 passed, 3 skipped**，mypy strict **80 源文件 0 错误**（Agent 38 + engine 42），系统 240 passed/1 warning 不变；版本 0.39.0。
- 2026-12-22 LLM 配置自检命令 `pg-agent verify-llm`（v0.38.0）：新增 `policyguard_agent/verify_llm.py` 与 CLI 子命令 `verify-llm [--rounds 1-5] [--case all|supported_xss|unmapped_integer_overflow] [--out FILE] [--json]`——把真实 DeepSeek 复验固化为官方能力：内置有映射 XSS（CookieExample.java:111）与无映射 `integer_overflow`（XByteBuffer.java:288）两个 finding，调用 `analyze_policy` 并断言 LLM 实际响应（`mode` 为 `llm`/`llm-explanation`，`engine-fallback` 记为 `llm-fallback` 失败）、所有策略 `rule.type` 属于 `STRATEGY_TYPES` 白名单（否则 `unknown-rule-type`）、无映射用例 `generic_baseline=true`（否则 `missing-generic-baseline`）；未配置 `PG_AGENT_LLM_BASE_URL/MODEL` 或 `PG_AGENT_ANALYSIS_MODE=engine` 直接报错；输出 JSON 报告（含逐例耗时/mode/source/valid_rounds/stable/round_errors/rule_types/explanation，不含 API Key）与中文文本摘要，全部通过退出码 0、否则 1。新增 `tests/test_verify_llm.py` 6 项（假 OpenAI 兼容端点验证提示词 8 类类型名与 `Authorization` 透传、未知 `rule.type` 被校验门拒绝后仅解释回退基线、HTTP 500 回退 `engine-fallback` 判失败、返回策略含未知类型判失败、配置/rounds/case 校验、CLI 文本/JSON/`--out`/退出码）；真实 `deepseek-flash` 实测 `verify-llm --rounds 1 --json` 退出码 0：`supported_xss` 20.0s `mode=llm` `param_validate`+`rasp_hook` 有效 1/1、`unmapped_integer_overflow` 2.0s `mode=llm-explanation` `block_uri`+`rasp_hook` `generic_baseline=true` 有效 0/1；Agent pytest **410 passed, 3 skipped**，mypy strict **79 源文件 0 错误**（Agent 37 + engine 42），系统 240 passed/1 warning 不变；版本 0.38.0。
- 2026-12-22 策略类型白名单：提示词约束 + 校验门拦截未知 `rule.type`（v0.37.0）：Agent `analysis.py::_build_prompt` 要求 1 显式限定 `rule.type` 仅限内置 8 类策略类型（`block_ip` / `block_uri` / `param_validate` / `header_validate` / `rate_limit` / `rasp_hook` / `response_filter` / `allowlist`，动态取自 `STRATEGY_TYPES`，不得自造或使用未列出的类型名），要求 3 说明未知 `rule.type` 会被校验门拒绝；Agent 与系统 0.5.7 的 `validator/integrity.py` 新增 `_check_rule_fields` 类型白名单校验（`rule.type not in STRATEGY_TYPES` → `SYNTAX_ERROR` `未知策略类型: <type>`，`validate_policy.integrity_passed=false`），`analysis._proposal_valid` 据此将该轮记为 `invalid-policy` 并回退基线/仅解释，系统委托校验与 `pg_validate_policy` 同步拦截。新增测试：Agent `tests/test_analysis.py` 1 项（LLM 返回 `xss_param_sanitize` 提案被拒 → `llm-explanation`、`valid_rounds=0`、`round_errors=['invalid-policy']`、保留基线，且提示词含 `rule.type 仅限内置策略类型` 与 8 类类型名）、Agent `tests/engine/test_acceptance.py` 1 项与系统 `tests/test_acceptance.py` 1 项（未知类型 → `SYNTAX_ERROR`）。真实 `deepseek-flash` 复验（env 文件配置）：XSS 1 轮 `param_validate`+`rasp_hook`（43.05s，valid 1/1）、3 轮 `param_validate`+`rasp_hook`（86.23s，valid 3/3，agreement 1，stable=false），无映射 `integer_overflow` 1 轮 `block_uri`+`rasp_hook`（5.94s，`generic_baseline=true`），均只含合法类型并通过校验；Agent pytest **404 passed, 3 skipped**，系统 0.5.7 **240 passed, 1 warning**，mypy strict **78 源文件 0 错误**；版本 0.37.0。
- 2026-12-22 环境配置文件自动加载（v0.36.0）：新增 `policyguard_agent/env_file.py` 并在 `cli.main()` 启动时调用——支持 `PG_AGENT_ENV_FILE` 指定路径或默认文件（Linux/macOS `$XDG_CONFIG_HOME/policyguard/agent.env` 或 `~/.config/policyguard/agent.env`；Windows `%APPDATA%\PolicyGuard\agent.env`）；解析 `KEY=VALUE`（支持注释、`export ` 前缀、单双引号），仅加载 `PG_AGENT_*`/`POLICY_GUARD_*` 与代理变量 `NO_PROXY/HTTP_PROXY/HTTPS_PROXY`（含小写），**不覆盖已有进程环境变量**；POSIX 下文件权限含 group/other 位时向 stderr 警告 `chmod 600`；`PG_AGENT_ENV_FILE` 指向不存在文件时警告跳过，格式错误退出码 2。使用者可将 LLM/代理配置（如 `PG_AGENT_LLM_BASE_URL=https://api.deepseek.com/v1`、`PG_AGENT_LLM_MODEL=deepseek-flash`、`PG_AGENT_LLM_API_KEY`、`PG_AGENT_ANALYSIS_MODE/ROUNDS`、`NO_PROXY`、可选 `HTTPS_PROXY`）写入该文件一次，之后 `pg-agent serve/mcp/dsh/dsh-mcp` 等所有 CLI 与 harness MCP 启动自动加载，无需反复输入 Key；新增 `examples/agent.env.example` 模板；显式环境变量仍优先。新增 `tests/test_env_file.py` 6 项（解析/引号/注释/忽略非白名单/不覆盖已有 env、缺失或禁用文件、非法行/变量名、开放权限警告、`cli.main` 自动加载、XDG 默认路径）；Agent pytest **402 passed, 3 skipped**，mypy strict **78 源文件 0 错误**（Agent 36 + engine 42）；系统 0.5.7 239 passed/1 warning 不变；版本 0.36.0。
- 2026-12-22 新增 `pg_analyze_policy` MCP 工具（v0.35.0）：`tools.py` 新增第 21 个 MCP 工具 `pg_analyze_policy`（scope `llm`，对应 `POST /api/v1/analyze/policy` / `analysis.analyze_policy`）：入参可选 `kind`（finding/vulnerability，未提供时按 finding/vuln 推断）、`scan`/`finding`/`vuln`/`override`/`ttl_hours`/`source_context`/`rounds`/`llm_profile`，返回 `{policy, analysis}`（0.5.7 规则引擎基线 + 可选 LLM 提案/解释/多轮多数/回退；无映射 finding 在 LLM 激活时走通用 draft 基线；未知 `llm_profile` 返回 422/ValueError）；`ToolRegistry` 的 `ValueError` 错误保留 `AnalysisFailure.code`（如 `UNSUPPORTED_VULNERABILITY`）。`pg-agent mcp`（tools/list 21 个）、本地 HTTP `POST /api/v1/tools/pg_analyze_policy`、DSH `POST /api/v1/dsh/tasks`（tool=pg_analyze_policy）与 `pg-agent dsh-mcp` 自动暴露/转发该工具；`tool_policy.SCOPE_BY_TOOL` 新增 `pg_analyze_policy: llm`（readonly/standard 不含，需 `llm` 或 `full` scope）。新增/更新测试：`tests/test_tools.py` +2（finding→engine policy/rules/ttl、vulnerability→`POL-VULN-2026-0001`、未知 profile、无映射 `UNSUPPORTED_VULNERABILITY` 错误码；`llm_profile` 路由到指定模型并返回 `llm-explanation`），`tests/test_mcp.py`、`tests/test_tool_policy.py`、`tests/test_dsh.py` 断言含新工具；真实联调 `pg-agent serve --engine local` → `pg-agent dsh` → `pg-agent dsh-mcp`：tools/list 21 且含 `pg_analyze_policy`，DSH HTTP 任务与 MCP `tools/call` 均成功（`mode=engine`、规则 `block_uri`+`rasp_hook`）。Agent pytest **396 passed, 3 skipped**，mypy strict **77 源文件 0 错误**；系统 0.5.7 239 passed/1 warning 不变；版本 0.35.0。
- 2026-12-22 DSH 调度层与 Agent 调度增强（v0.34.0）：新增 `policyguard_agent/dsh.py`、`policyguard_agent/dsh_api.py` 与 CLI `pg-agent dsh`（HTTP 控制面，默认 127.0.0.1:27090）：`GET /healthz`、`/api/v1/dsh/tools`、`/api/v1/dsh/workers`、`GET /api/v1/dsh/tasks[/{id}]`、`POST /api/v1/dsh/tasks`（`tool`/`arguments`/`idempotency_key`/`priority`/`timeout_seconds`/`wait`/`wait_seconds`）、`POST /api/v1/dsh/tasks/{id}/cancel`（已完成 409 `DSH_TASK_FINISHED`）、`POST /api/v1/analyze/policy` 透传代理（系统可把 `POLICY_GUARD_AGENT_URL` 指向 DSH）；SQLite 任务库（默认 `pg_agent_dsh.sqlite3`，状态 PENDING/RUNNING/SUCCESS/FAILED/CANCELED）；`ThreadPoolExecutor` `--max-tasks`（默认 4）；按 worker `/healthz` 的 `scanScheduler.active+waiting` 选最少负载健康 worker（轮转破平）；瞬时失败（429/5xx/传输错误/RateLimited/scan_timeout/scan_queue_timeout）重试（默认 `--retries 2`）并换 worker，终态错误不重试；`idempotency_key` 唯一去重；取消 PENDING/RUNNING（运行中尽力而为，条件更新保留 CANCELED）；启动恢复 RUNNING→FAILED `DSH_RESTARTED`、PENDING 重新入队；`--api-token`/`--worker-token` Bearer 鉴权；`pg-agent dsh-mcp` stdio MCP 代理（20 个工具名/参数不变，每个 `tools/call` 独立线程提交 DSH 任务并轮询，返回格式同 Agent MCP）。环境变量：`PG_AGENT_DSH_WORKERS`、`PG_AGENT_DSH_DB`、`PG_AGENT_DSH_MAX_TASKS`、`PG_AGENT_DSH_TASK_TIMEOUT`、`PG_AGENT_DSH_RETRIES`、`PG_AGENT_DSH_WORKER_TOKEN`、`PG_AGENT_DSH_API_TOKEN`、`PG_AGENT_DSH_ANALYSIS_TIMEOUT`、`PG_AGENT_DSH_URL`、`PG_AGENT_DSH_CLIENT_TIMEOUT`。Agent 侧增强：`PG_AGENT_INSTANCE_ID`/`pg-agent serve --instance-id` → `/healthz.instanceId`；`X-Request-Id`/`X-DSH-Task-Id` 响应回显与向 worker 透传；`PG_AGENT_LLM_PROFILES`（JSON 白名单：base_url/model/api_key/api_key_env）+ 请求体 `llm_profile` 按任务选择 OpenAI 兼容模型（未知 profile 422/ValueError；未指定时沿用 `PG_AGENT_LLM_BASE_URL/MODEL/API_KEY`）；DSH `/api/v1/analyze/policy` 原样透传 payload（含 `llm_profile`）。新增 `tests/test_dsh.py` 7 项（最少负载路由与健康快照、503 重试+幂等去重、终态错误不重试、超时+取消、并发上限、SQLite 恢复、HTTP API 鉴权/任务/取消/分析代理 + 子进程 MCP 代理）；`tests/test_analysis.py` +2（profile 路由模型/API Key 与校验）、`tests/test_local_api.py` +2（`X-Request-Id` 回显、`PG_AGENT_INSTANCE_ID`）。真实联调：2 个 Agent worker（agent-a/agent-b）→ DSH 27390 → `pg_strategy_types` 任务 SUCCESS（attempts 1，路由 agent-b）、`pg_scan_source` Arrow 任务 SUCCESS（21 findings / 2497 filesScanned）、同 `idempotency_key` 返回同一 taskId、已完成任务 cancel 409、`/api/v1/analyze/policy` 代理 200（mode=engine、2 rules）、`dsh-mcp` initialize/tools/list/tools/call 正常（20 工具）；Agent pytest **394 passed, 3 skipped**，mypy strict **77 源文件 0 错误**（Agent 35 + engine 42）；系统 0.5.7 239 passed/1 warning 不变；文档 `docs/DSH调度层.md`；版本 0.34.0。
- 2026-12-22 并发扫描效率优化（v0.33.0）：新增 `policyguard_agent/scan_scheduler.py`（进程级有界扫描调度器）并接入 `pg-agent serve` 的 `/api/v1/scan` 与 `/api/v1/code/scan`——默认最大并行扫描数 `max(1, min(4, CPU//4))`（10 核=2），超出请求进入 FIFO 队列等待（默认排队超时 300s，超时返回 503 `scan_queue_timeout`）；当调用方/环境未显式指定 `jobs` 时按 `CPU // max_concurrency` 自动设置每扫描 semgrep `jobs`（上限 4，10 核/2 并发=4），显式 `scan_jobs`/`POLICY_GUARD_SCAN_JOBS`/`PG_AGENT_SCAN_JOBS` 仍优先；新增配置 `PG_AGENT_SCAN_MAX_CONCURRENCY`/`PG_AGENT_SCAN_QUEUE_TIMEOUT`（CLI `--scan-max-concurrency`/`--scan-queue-timeout`，`AgentConfig.scan_max_concurrency/scan_queue_timeout`），`GET /healthz` 增加 `scanScheduler` 快照（maxConcurrency/autoJobs/queueTimeoutSeconds/active/waiting/completed），`local_workflow.scan_code` 接受 `budget` 透传 `scan_directory`。优化 Python 类别语义热路径 `category_analysis._python_findings`（`_request_names`/`_validated_names` 延迟计算、仅对 `pickle.load(s)`/`re.*`/资金类调用做 request 参数污点遍历、敏感日志正则预编译），Arrow/Tomcat 发现与基线逐条一致（21/12）。验证：单次扫描 Arrow jobs=4 3.97s（前 4.06s）、jobs=1 6.07s（前 6.24s）、Tomcat jobs=4 16.75s（前 16.73s）；8 并发默认调度器实测（无额外调参）Arrow 8 请求 **39.35s / 8 成功有效 / jobs=4 / 峰值进程树 RSS 640.3MB**（优化前默认 jobs=4 无调度 60.51s/8 成功但逼近 60s 预算/峰值 2104.8MB；jobs=1 44.31s），Tomcat 8 请求 **123.41s / 8 成功有效 / 默认 60s 预算 / jobs=4 / 峰值 703.2MB**（优化前默认 jobs=4 下 4 并发 0/4 超时、jobs=1 默认 0/8 超时；仅 jobs=1+timeout=240 时 116.54s 成功）。新增 `tests/test_scan_scheduler.py` 5 项（默认并发/jobs、env 覆盖、显式 jobs 优先、并发上限与统计、排队超时）并扩展 `tests/test_local_api.py` healthz 断言；Agent pytest **383 passed, 3 skipped**，mypy strict **75 源文件 0 错误**（Agent 33 + engine 42）；版本 0.33.0。
- 2026-12-21 无映射 finding 通用 draft 基线 + LLM（v0.32.0）：`policyguard_agent/analysis.py` 在 LLM 激活（`PG_AGENT_ANALYSIS_MODE=auto|llm` 且配置 `PG_AGENT_LLM_BASE_URL`/`PG_AGENT_LLM_MODEL`）时，对 `generate_finding` 返回 `UNSUPPORTED_VULNERABILITY` 的候选 finding（无 `VULN_STRATEGY_MAP` 映射，如 `integer_overflow`/`insecure_tls`）用 `make_draft_policy` + `scoped_conditions` + `validate_policy` 构造通用 draft 基线（`block_uri` 路由隔离 + `rasp_hook` 运行时检测点），再进入原有 LLM 提案/解释/多轮多数/回退流程；未配置 LLM、`PG_AGENT_ANALYSIS_MODE=engine`、已确认漏洞、无效 route/method 仍保持原错误码（`UNSUPPORTED_VULNERABILITY`/`INVALID_ROUTE`）。提示词 facts 增加 `baseline_kind=generic-draft`/`baseline_note`，并要求 LLM 说明“通用缓解/隔离、非类型专用防护”；`analysis` 新增 `generic_baseline=true` 标记（报告 `### 策略分析` 增加“基线类型：通用 draft…”行，前端策略分析区块/历史摘要/客户端 Markdown 预览同步显示“通用 draft（无专门映射）”）。系统 `app/core/finding_generation.py` 在 `POLICY_GUARD_CORE_BACKEND=agent` 时放行无映射候选 finding 委托 Agent（builtin 后端行为不变；Agent 未启用 LLM/不可达/策略无效时失败 `UNSUPPORTED_VULNERABILITY`/`AGENT_INVALID_POLICY`，不再回退内置通用策略，`strategy_analysis.used=false`/`fallback=none` 保留错误）。对比脚本 `project_cases`/`compare_project_samples` 新增 `include_unsupported`、CLI 新增 `--include-unmapped`（需 LLM；静态侧对无映射类型仍为失败，Agent 侧走通用 draft 基线 + LLM，汇总新增 `generic_baseline_cases` 与 Markdown 行“通用 draft 基线（无策略映射）”，默认仍只对比映射支持的发现：Arrow 4 例 / Tomcat 6 例）。新增测试：Agent `tests/test_analysis.py` 3 项（通用基线+提示词+源码片段、LLM 提案/回退、engine 门控/无效路由/已确认保持 UNSUPPORTED）、`tests/test_analysis_api.py` 1 项、`tests/test_compare.py` 1 项（另扩展现有过滤测试）、`tests/engine/test_strategy_analysis_report.py` 1 项；系统 `tests/test_agent_core_backend.py` 3 项、`tests/test_strategy_analysis_report.py` 1 项；跨进程联调（假 LLM → `pg-agent serve --engine local` → 系统 `generate_finding`，`integer_overflow` finding）返回 success、`mode=llm-explanation`、`generic_baseline=true`、规则 `block_uri`+`rasp_hook`、校验通过，LLM 调用 2 次（直连 Agent 1 + 系统经 Agent 1）。Agent pytest **378 passed, 3 skipped**，系统 0.5.7 pytest **239 passed, 1 warning**，mypy strict **74 源文件 0 错误**；版本 0.32.0。
- 2026-12-21 对比脚本双真实样本调整（v0.31.0）：`scripts/compare_static_vs_agent.py` 默认从内置样例切换为 `examples/compare_samples/samples.json` 的两个真实样本（取自 `vuln_sources_300` 数据集修复前 parent 快照，固定时间戳/排序/0644 确定性重打包并记录 `archive_bytes`/`archive_sha256`；`examples/compare_samples/README.md` 说明来源、提交、构成、用法与告警）：`complex` = Apache Arrow OSS-Fuzz-28750（数据集 02-010，非 CVE；5,216 文件、9 种受支持语言 C++1,319/Java 691/Rust 286/Go 236/C# 232/Python 173/TypeScript 152/C 31/JavaScript 27、96 种扩展名、13 类格式；扫描 21 条候选：4 条 `path_traversal` 参与对比 + 17 条 `integer_overflow` 跳过；约 4–10 s，含 C++ `PartialParsing` 告警）；`concurrency` = Apache Tomcat CVE-2018-8037（数据集 14-002，类别“并发、时序与原子性”，3,422 文件、Java 2,341、54 种扩展名、10 类格式；修复提交 `ed4b9d7` 为 NioEndpoint/Nio2Endpoint 连接关闭跟踪与并发可见性修复；扫描 12 条候选：6 条 `xss` 参与对比 + 6 条 `integer_overflow` 跳过；约 17–28 s，含 6 条 `Timeout` 告警）。`project_cases` 仅将 0.5.7 `VULN_STRATEGY_MAP` 支持的发现纳入对比，并在 `project` 记录 `findings_total`/`findings`/`findings_skipped_unsupported`/`skipped_types`；新增 `load_sample_manifest`/`select_samples`/`compare_project_samples`/`render_multi_markdown`（总体对比 + 每样本总体/逐例/解释/结论，含修复摘要、构成与跳过统计），CLI 新增 `--sample all|complex|concurrency`、`--compare-samples-dir`；未配置 LLM 的 engine 模式不计入 LLM 轮次（`llm_rounds=0`）；保留 `--cases`/`--include-draft`/`--source-zip` 兼容。`tests/test_compare.py` 扩充至 8 项（清单加载与选择、未映射发现过滤、多样本聚合与多子图 Markdown、真实样本清单/SHA-256 校验 + 原 4 项）；CLI 冒烟：默认双样本无 LLM 10/10 静态与智能体基线均校验通过、`source_context` 10/10，`--sample complex` 4 例，`--cases` 兼容正常；Agent pytest **372 passed, 3 skipped**，mypy strict **74 源文件 0 错误**；系统代码未改；版本 0.31.0。
- 2026-12-21 静态分析 vs 智能体对比脚本（v0.30.0）：新增 `policyguard_agent/compare.py` 与 `scripts/compare_static_vs_agent.py`——同一输入分别跑 0.5.7 规则引擎基线（`generate_finding`）与 Agent `analyze_policy`（可选 LLM 提案/解释/校验门/多轮多数/回退），输出 JSON + Markdown 对比（总览：耗时/耗时倍数/生成校验通过/与基线不同策略/模式与来源分布/stable/有效提案轮/解释/源码片段；逐例表：静态规则数/校验/耗时 vs 智能体 mode/source/有效总轮/agreement/stable/规则数/校验/与基线相同/changed_rule_ids/耗时/source_context；策略解释摘录与自动结论）。支持内置确认样例（默认 5 个）、`--include-draft`（带合成 `source_context` 的演示草稿）、`--source-zip`（内置扫描器扫描真实项目，逐 finding 生成 payload 并从 zip 提取 ±3 行/≤1200 字 `source_context`；`--target-base-url` 可配）；`--rounds 1-5`、`--base-url/--model`、未配置 LLM 时警告并仅走 engine 基线、空扫描也输出合法报告。新增 `tests/test_compare.py`（4 项：假 LLM 双跑与 Markdown、静态基线确定性、zip 源码片段/项目 payload、空用例与非法 rounds 校验）；CLI 冒烟（无 LLM 内置 3 例 + `--source-zip examples/demo_project/source.zip` 1 finding 带 source_context）通过；系统 pytest **235 passed, 1 warning**，Agent pytest **368 passed, 3 skipped**，mypy strict **74 源文件 0 错误**（Agent 32 + engine 42）；文档同步；版本 0.30.0。
- 2026-12-21 Windows 离线包 README 更新（v0.29.1）：重写 `scripts/build_offline_bundle.ps1` 生成的 Windows 包内 `README_离线使用.md`（10 节：适用环境与 Python 3.12/cp312 要求、离线安装与自检、常用命令与退出码、`serve` 本地 HTTP API 与 `--host/--api-token/TLS`、MCP stdio、本地/内网 LLM 配置 `PG_AGENT_ANALYSIS_MODE/ROUNDS/LLM_*/LLM_TIMEOUT_SECONDS`、与 PolicyGuard 系统集成 `POLICY_GUARD_CORE_BACKEND=agent`/`POLICY_GUARD_AGENT_URL` 等、数据/绑定/审批边界与 `source_context`、故障排查、离线包约束与 `build_offline_bundle.ps1 -WithSemgrep [-PythonRuntime]` 重新构建）；`scripts/build_offline_bundle.sh` 生成的 Unix 包 README 增加“Windows 离线包部署”指引；同步修正 `docs/本地引擎与离线部署.md` 中“Windows 脚本尚未实机验证”的过时说明（CI `windows-latest` 已验证）。代码逻辑未改；系统 pytest 235 passed/1 warning、Agent pytest 364 passed/3 skipped、mypy strict 73 文件 0 错误；版本 0.29.1。
- 2026-12-21 源码片段上下文增强（v0.29.0）：Agent `analysis.py` 接受可选 `source_context`（字符串或含 `code/file/line/start_line/end_line` 对象，代码截断 1600 字；亦兼容 finding 内 `source_context`/`code_context`），并把 `related_locations`（≤6）与 `summary_trace`（≤8，每条 300 字）写入提示词事实；提示词要求解释优先引用源码上下文中的行号与关键代码、说明规则针对的代码块/效果与验证边界，不编造未提供信息，“不超过 220 字”调整为 260 字。系统新增 `app/core/source_context.py`（`POLICY_GUARD_SOURCE_CONTEXT=auto|on|off`，默认 `auto` 跟随 `POLICY_GUARD_CORE_BACKEND=agent`；命中行前后各 3 行、单行 ≤240 字、总计 ≤1200 字并带行号；安全校验相对路径/≤2 MiB/UTF-8），`/api/v1/code/scan` 在临时扫描目录内附加、`defect_adapter.adapt_defect`（集成任务）按需附加；`finding_generation.generate_finding`/`agent_core.propose_finding_policy` 将 `source_context` 随 `/api/v1/analyze/policy` 请求发送；`source_context` 随扫描记录/修订持久化（仅启用时），默认 builtin 不保留。新增系统 `tests/test_source_context.py`（5 项）与 Agent `tests/test_analysis.py` 2 项（提示词含源码/调用链、finding 内上下文与非法值校验，共 15 项）；系统 pytest **235 passed, 1 warning**，Agent pytest **364 passed, 3 skipped**，mypy strict 73 源文件 0 错误；详见 `docs/系统智能体核心算法对接.md`；版本 0.29.0。
- 2026-12-21 7B 本地模型追加复验与 LLM 超时可配置（v0.28.0）：新增 `PG_AGENT_LLM_TIMEOUT_SECONDS`（默认 60，非法/≤0 按 60；7B 单轮约 57.79 s，复验设 240）及 `tests/test_analysis.py::test_llm_timeout_env_default_and_override`（`tests/test_analysis.py` 13 项）。`mlx-community/Qwen2.5-7B-Instruct-4bit`（4,096.9 MB，下载 330.3 s，`temperature=0`、`max_tokens=1024`）6 用例（5 确认 + 1 演示草稿）× rounds=3 共 18 轮、1,040.24 s（57.79 s/轮）→ 有效提案轮 **9/18（50%）**、提案覆盖率 **3/6（50%）**（3B 1/6、0.5B 0/6）；`llm` 3（`xss_reflected`、`rce_command`、`draft_demo_sql_injection` 各 3/3 `llm-majority`、`stable=true`）/`llm-explanation` 3（`sql_injection_query`、`ssrf_localhost`、`path_traversal` 各 3 轮 `invalid-policy`，策略沿用基线）/`engine-fallback` 0；`sql_injection_query` 在 3B 上通过校验但 7B 未通过，模型增大不保证单用例更合规。草稿用例追加 rounds=3（96.72 s）与 rounds=5（218.04 s）：每次调用内部 3/3、5/5 全一致，但 3 次独立调用规则指纹各不相同（`1bacb243a09ae34d`/`795667c45641817f`/`9d11ecda82d92422`，rounds=5 等于基线），解释有细微差异，说明 `temperature=0` 仍存在跨调用波动；校验门与基线兜底必须保留。系统 pytest **230 passed, 1 warning**，Agent pytest **362 passed, 3 skipped**，mypy strict 73 源文件 0 错误；报告见 `docs/agent_local_llm_stability_2026-12-21.md` §7；版本 0.28.0。
- 2026-12-21 真实本地模型多轮稳定性复验（v0.27.0）：修复 `policyguard_agent/analysis.py::_extract_json` 对相邻多 JSON 对象（`{"explanation": ...}` 与 `{"policy": ...}` 分体输出）的解析——单对象解析失败后用 `json.JSONDecoder.raw_decode` 顺序扫描并合并 `explanation`/`policy`；新增 `tests/test_analysis.py::test_llm_split_json_objects_are_merged`。新增 `scripts/verify_analysis_stability.py`（对 `analyze_policy` 跑 rounds/repeats/用例矩阵：规则指纹 sha256、与基线 diff、mode/agreement/stable/回退原因/逐轮问题/耗时汇总，支持 JSON 与 Markdown 摘要）与报告 `docs/agent_local_llm_stability_2026-12-21.md`(+`.json`)：Apple Silicon `mlx-lm 0.32.2` + `mlx_lm.server` 本地 `Qwen2.5-3B-Instruct-4bit`（1,666.9 MB，temperature=0、max_tokens=1024、无出网）6 用例（5 确认 + 1 演示草稿）× rounds=3 共 18 轮（469.77s、26.10s/轮）→ 有效提案轮 3/18，`llm` 1（`sql_injection_query` 3/3 `llm-majority`、规则 2→2 仅 `rasp_hook` 变化）、`llm-explanation` 3、`engine-fallback` 2，逐轮问题 `empty-response` 6/`invalid-policy` 3；`sql_injection_query` 追加 rounds=3（77.74s）与 rounds=5（128.23s），3 次独立调用（11 轮）规则指纹（`8b35c932118344ab`）与解释文本完全一致；`Qwen2.5-0.5B-Instruct-4bit` 对照 rounds=3 三轮全 `empty-response` 回退（25.58s、8.53s/轮）。结论：有效提案的多轮/跨调用稳定性 100%，但 3B-4bit 提案覆盖率仅 1/6，其余由 0.5.7 规则引擎基线兜底；系统 pytest **230 passed, 1 warning**，Agent pytest **361 passed, 3 skipped**，mypy strict 73 源文件 0 错误；详见 `docs/agent_local_llm_stability_2026-12-21.md`；版本 0.27.0。
- 2026-12-20 报告与历史记录写入 strategy_analysis（v0.26.0）：系统与 vendored 引擎同步扩展——`patch_reports.markdown_report` 在条目含 `strategy_analysis` 时追加 `### 策略分析` 段（分析来源、分析模式、策略来源、模型、多轮结果轮/有效/一致/稳定、回退原因、回退错误、逐轮问题、策略解释；覆盖单条缺陷、批次合并、修订报告、ZIP 内 `防护报告.md` 与集成任务报告）；`code_workflow.protection_history` 记录新增 `strategy_analysis` 字段（无则 `null`，`GET /api/v1/code/projects/{id}/revisions` 的 `records` 携带）；前端历史表新增“分析来源”列（徽标 + 模型/多轮/回退摘要 + 解释截断与 title 全文），`buildMarkdownReport` 客户端兜底预览同步输出“策略分析”小节；内置结果（无字段）报告/历史输出保持不变。新增系统 `tests/test_strategy_analysis_report.py`（5 项）与 Agent `tests/engine/test_strategy_analysis_report.py`（5 项）；浏览器实测报告预览出现 `策略分析` 小节，历史“分析来源”列显示 `智能体 · LLM 提案`、`demo-llm · 2 轮 / 一致 2（稳定）` 与解释截断，控制台无错误；系统 pytest **230 passed, 1 warning**，Agent pytest **360 passed, 3 skipped**，mypy strict 73 源文件 0 错误；详见 `docs/系统智能体核心算法对接.md` §6；版本 0.26.0。
- 2026-12-20 前端展示智能体标记与 strategy_analysis（v0.25.0）：系统前端 `app/static/app.js` / `index.html` / `app.css` 在保留全部页面结构与路由的前提下展示策略分析来源——发现列表（步骤 2）每条发现显示来源徽标（内置规则引擎 / 智能体 · LLM 提案/LLM 解释/规则基线/回退基线 / 智能体回退 · 内置，随 `generation.policies` 与重新生成的 `policies` 同步）；结果页（步骤 3）新增 `#engine-summary` 汇总“智能体分析 N 项 / 智能体回退 M 项 / 内置规则引擎 K 项”与 LLM 参与项数；逐条交付行显示同样徽标；策略详情卡片新增 `strategy-analysis` 区块展示分析模式、策略来源（`engine-baseline`/`llm-proposal`/`llm-majority`）、模型、多轮结果（轮数/有效/一致/是否稳定）、回退原因、回退错误、逐轮问题与策略解释（`explanation`）；全部 textContent 安全渲染。新增系统 `tests/test_frontend_analysis.py`（4 项：`#engine-summary` 容器、渲染函数与标签、后端 mode/fallback 覆盖、CSS 选择器）；浏览器实测（真实系统 + `pg-agent serve --engine local` + 假 OpenAI 兼容 LLM 2 轮）确认正常态“智能体 · LLM 提案 / 2 轮 · 有效 2 · 一致 2 · 稳定 / 策略解释”与 Agent 停止时的“智能体回退 · 内置 / 回退错误 AGENT_UNAVAILABLE”展示，控制台无错误；`防护报告.md` 与历史记录列表暂不含 `strategy_analysis`（ZIP 内 `防护策略.json` 随条目包含）；系统 pytest **225 passed, 1 warning**，Agent pytest **355 passed, 3 skipped**，mypy strict 73 源文件 0 错误；详见 `docs/系统智能体核心算法对接.md` §6；版本 0.25.0。
- 2026-12-20 系统核心算法委托 Agent（v0.24.0）：PolicyGuard 系统保留后端与前端，新增可切换核心算法后端（`POLICY_GUARD_CORE_BACKEND=agent`、`POLICY_GUARD_AGENT_URL`、`POLICY_GUARD_AGENT_TOKEN`、`POLICY_GUARD_AGENT_FALLBACK=builtin|none`、`POLICY_GUARD_AGENT_TIMEOUT_SECONDS`）——`app/core/finding_generation.py`（源码/JSON 上传修订与集成任务）与 `app/api/routes_generate.py`（`POST /api/v1/policies/generate`）把“策略生成核心”委托给 Agent 的 `POST /api/v1/analyze/policy`，返回的 Policy 仅采用 `rules`，由系统强制覆盖身份/作用域/TTL 后照常校验、渲染、打包、报告与审批；默认 `builtin` 输出与历史一致。Agent 新增 `policyguard_agent/analysis.py`：每轮先建 0.5.7 引擎基线，`PG_AGENT_ANALYSIS_MODE=auto|engine|llm` 控制可选 OpenAI 兼容 LLM（`PG_AGENT_LLM_BASE_URL`/`PG_AGENT_LLM_MODEL`/`PG_AGENT_LLM_API_KEY`，本地 Ollama 或内网 API）策略提案与中文解释，`PG_AGENT_ANALYSIS_ROUNDS`/请求 `rounds`（1–5）按规则指纹多数表决（`agreement`/`stable`），提案必须通过结构校验、基线路由重限定与 `validate_policy`，失败或无有效提案回退基线（`mode=engine-fallback`/`llm-explanation`，`fallback_reason`、`round_errors` 可追溯）；本地 HTTP 新增 `POST /api/v1/analyze/policy`（参数/引擎错误 422，计入 `generate` 限速桶），`analysis` 暴露 `engine/engine_version/requested_mode/mode/model/rounds/valid_rounds/agreement/stable/policy_source/explanation/fallback_reason/round_errors`；新增 `tests/test_analysis.py`（11 项）、`tests/test_analysis_api.py`（3 项）与系统 `tests/test_agent_core_backend.py`（8 项）；系统 pytest **221 passed, 1 warning**，Agent pytest **355 passed, 3 skipped**，mypy strict **73 源文件 0 错误**；真实跨进程联调 `pg-agent serve`（engine=local）← 系统 `generate_finding` 通过；详见 `docs/系统智能体核心算法对接.md`；版本 0.24.0。
- 2026-12-20 统一策略工具面（v0.23.0）：`policyguard_agent/policies.py` 新增 `render_policy_document`，`generate_policy_document` 增加可选 `ttl_hours`（MCP/CLI 扩展，HTTP 契约不变）；MCP `pg_generate_policy` 新增 `targets`（默认 `all`）/`existing_rules` 并复用 `generate_policy_document`，`pg_validate_policy` 新增 `vuln_path`/`existing_rules` 并复用 `validate_policy_document`，`pg_render_policy` 复用 `render_policy_document`（保留原返回字段与默认渲染四类）；CLI 新增 `pg-agent generate --vuln ... [--targets ...] [--existing-rules ...] [--ttl-hours N] [--out FILE] [--policy-out FILE] [--json]`、`pg-agent validate --policy ... [--vuln ...] [--existing-rules ...] [--json]`（存在完整性问题或冲突时退出码 1）、`pg-agent render --policy ... --target ... [--out FILE] [--json]`；新增 `tests/test_policy_cli.py`（4 项：CLI 生成/参数错误与 `--policy-out` 串联校验渲染、validate 干净策略与金标准 case02/case06 退出码、render 四目标输出/写文件、MCP 与 CLI 同输入输出归一化时间戳后一致），`tests/test_mcp_policy_tools.py` 增加 `targets`/`existing_rules`/`vuln_path`/非法参数用例（7 项）；系统 0.5.7 pytest **213 passed, 1 warning**（系统未改动），Agent pytest **341 passed, 3 skipped**，mypy strict 72 源文件 0 错误；CI/Release 离线包冒烟新增死代理环境 `generate`/`validate`/`render`；版本 0.23.0。
- 2026-12-18 真实源码泛化增强：扫描器新增 C++（`.cpp/.cc/.cxx/.hpp/.hh/.h` → `cpp`）、Rust（`.rs`）、C#（`.cs`）支持并同步上传契约/说明正则/静态页/采样脚本，`vuln_sources_300` 覆盖 295/300→**300/300**（313,169 受支持文件 / 2,573.2 MB，支持 10 类语言）；规则 28→**40**（新增 C++ sql/rce/path_traversal 3 条、Rust sql/rce/path_traversal/ssrf 4 条、C# sql/rce/path_traversal/ssrf/xss 5 条，均只做有界候选提示）；扫描默认跳过测试目录/测试文件（`test/tests/__tests__/spec/specs/testdata/test_data/fixtures/autotests` 及 `test_*`、`*_test.go`、`*.test.js`、`*Test.java`、`conftest.py` 等），新增 `include_tests` 预算（`POLICY_GUARD_SCAN_INCLUDE_TESTS`/`PG_AGENT_SCAN_INCLUDE_TESTS`、CLI `--include-tests`、MCP `pg_scan_source.include_tests`、HTTP `scan_include_tests`）；`max_match_per_file` 默认 100→**1000**；类别语义新增 Go `InsecureSkipVerify` → `insecure_tls`、PHP 直接 `unserialize($_GET/...)`→`deserialization` / `CURLOPT_SSL_VERIFYPEER|VERIFYHOST` 关闭→`insecure_tls` / 敏感函数内 `rand/mt_rand`→`weak_randomness`、JS/TS `rejectUnauthorized: false`/`NODE_TLS_REJECT_UNAUTHORIZED=0`→`insecure_tls`；真实源码同 32 例队列 parent 快照复测 completed **31/32**（旧 28/32）、partial 1（harfbuzz C++ 头文件 PartialParsing）、error 0，耗时 54.8s，11 条候选（`use_after_free` 6、`insecure_tls` 4[oauth2-proxy 真实代码，2 条位于修复改动文件]、`sensitive_data_exposure` 1）；5 例原零支持样本（KDE C++、3 Rust、1 C#）探针 4 completed/1 partial（>2 MiB 文件跳过）；310 例冻结合成样本仍 **310/310 精确一致**；新增 3 项引擎测试与 2 项本地扫描切换测试；系统 pytest **213 passed, 1 warning**（系统同步改动），Agent pytest **336 passed, 3 skipped**，mypy strict 72 源文件 0 错误；详见 `docs/agent_real_source_baseline_expanded_2026-12-18.md`；版本 0.22.0。
- 2026-12-18 策略生成与校验端点迁移：本地 HTTP 新增 `POST /api/v1/policies/generate` 与 `POST /api/v1/policies/validate`，与 0.5.7 同请求/响应契约——generate 请求 `{vuln, targets?, existing_rules?}`（`targets` 默认 `["abstract"]`，`all` 展开四类）返回 `{policy, validation, rendered}`；validate 请求 `{policy, vuln?, existing_rules?}` 返回 `ValidationReport`；非法请求 422，限速桶 `generate`；`policyguard_agent/policies.py` 新增 `generate_policy_document`/`validate_policy_document` 并复用 vuln/targets/existing_rules 解析；与系统同输入端点输出对比一致（仅生成时间/到期时间戳不同）；新增 `tests/test_policies_endpoints.py`（4 项：默认与 all/modsecurity+apisix 目标生成、参数校验 422、金标准 TTL_MISSING/CONTRADICT 校验与干净策略回环、限速桶）；MCP `pg_generate_policy`/`pg_validate_policy` 与 `/api/v1/tools/*` 保持可用；系统 pytest **210 passed, 1 warning**（系统未改动），Agent pytest **331 passed, 3 skipped**，mypy strict 72 源文件 0 错误；至此 0.5.7 除登录/管理后台/静态 UI 外的 `/api/v1` 路由全部迁移到 Agent；版本 0.21.0。
- 2026-12-18 策略 Word 导出迁移：将原系统 `POST /api/v1/policies/export` 迁移到 Agent——vendored 引擎新增 `policyguard_engine/exporters/`（`docx.py` 按 0.5.7 结构生成五章报告：漏洞信息、临时防护策略建议、防护配置建议、完整性检查结果、冲突检查结果；宋体/Consolas 字体、表格与代码块，mypy strict 类型化）；新增 `policyguard_agent/policies.py`（`build_policy_docx`/`export_policy`：校验 `targets`（默认 `abstract`，`all` 展开四类）与 `existing_rules`，生成策略+校验+渲染并返回 `policyId/filename/mediaType/targets/ruleCount/integrityPassed/conflictFree/sizeBytes/sha256` 元数据）；本地 HTTP 新增 `POST /api/v1/policies/export`（与 0.5.7 相同请求体与响应头：`application/vnd.openxmlformats-officedocument.wordprocessingml.document`、`Content-Disposition: attachment; filename="report.docx"; filename*=UTF-8''POL-<vuln_id>-防护策略与校验报告.docx`，非法请求 422，限速桶 `generate`）；MCP 新增 `pg_export_policy`（scope `read`，可 `out_path` 或默认工作目录 `exports/`，`include_base64` 可选，共 **20** 个工具）；CLI 新增 `pg-agent export-docx --vuln <json> [--out FILE] [--targets ...] [--existing-rules FILE] [--json]`；`python-docx>=1.1` 升为运行时依赖并加入三平台离线包依赖下载（含 lxml 传递依赖）；新增 `tests/test_policy_export.py`（6 项：默认/all 目标 docx 内容与元数据、非法载荷、写文件与 base64、本地 API 路由/响应头/422、MCP 工具、CLI）；系统 pytest **210 passed, 1 warning**（系统未改动），Agent pytest **327 passed, 3 skipped**，mypy strict 72 源文件 0 错误；CI/Release 离线包冒烟新增死代理环境 `export-docx --targets all`；版本 0.20.0。
- 2026-12-18 评估与策略类型接口迁移：将原系统 `/api/v1/evaluate` 与 `/api/v1/strategy-types` 迁移到 Agent——vendored 引擎新增 `policyguard_engine/core/evaluator.py`（`evaluate_generation`/`evaluate_checks`/`run_evaluation`，与原系统同口径），固化样本（`samples/vulns` 131 条 + `samples/policy_cases` 113 个 JSON）随 wheel 打包到 `policyguard_engine/assets/samples/`（可用 `POLICY_GUARD_EVAL_SAMPLES`/`PG_AGENT_EVAL_SAMPLES` 覆盖）；新增 `policyguard_agent/evaluation.py`；本地 HTTP API 新增 `GET /api/v1/strategy-types` 与 `POST /api/v1/evaluate`（路由桶 `generate`），新增 MCP 工具 `pg_strategy_types`/`pg_evaluate`（scope `read`，共 19 个工具），新增 CLI `pg-agent strategy-types` 与 `pg-agent evaluate [--summary-only] [--json]`；新增 `tests/test_evaluation.py`（7 项：汇总 131/131 生成率 1.0、113/113 校验准确率 1.0、类型覆盖 8/8、完整 details、缺失样本报错、HTTP 路由与限速桶、MCP 工具、CLI）；系统 pytest **210 passed, 1 warning**，Agent pytest **321 passed, 3 skipped**，mypy strict 69 源文件 0 错误；CI/Release 离线包冒烟新增死代理环境 `evaluate`/`strategy-types`；版本 0.19.0。
- 2026-12-18 扫描预算可配置与 partial 诊断：`scanner.py` 从 `budget` 参数或环境变量读取扫描预算（`POLICY_GUARD_SCAN_TIMEOUT`/`RULE_TIMEOUT`/`MAX_FILE_BYTES`/`JOBS`/`MEMORY_MB`/`MAX_MATCH_PER_FILE`/`MAX_FINDINGS`，并兼容 `PG_AGENT_SCAN_*` 别名），结果新增 `diagnostics`（`partial`、`issue_counts`、`issues`（≤100）、`issues_truncated`、`budget`），细分 `skipped_large_file`/`skipped_unreadable`/`python_parse_error`/`semgrep_timeout`/`semgrep_too_many_matches`/`semgrep_out_of_memory`/`semgrep_parse_error`/`semgrep_error`/`findings_truncated`/`analysis_matches_truncated`/`description_hints_truncated`；`pg-agent scan` 新增 `--scan-timeout`/`--scan-rule-timeout`/`--scan-max-file-mb`/`--scan-jobs`/`--scan-max-findings`/`--scan-memory-mb` 并在文本输出展示部分完成诊断；MCP `pg_scan_source` 与 `POST /api/v1/scan` 支持预算参数；新增 12 项测试；系统 pytest **210 passed, 1 warning**，Agent pytest **314 passed, 3 skipped**，mypy strict 67 源文件 0 错误；版本 0.18.0。
- 2026-12-18 Go 规则补强与真实源码评估基线：`rules/scanning.yml` 新增 5 条 Go taint 规则（`policy-guard.go.sql_injection/rce/ssrf/path_traversal/xss`，规则 23→28），扫描器/上传契约/说明正则/静态页支持 `.go`（net/http + Gin/Echo 常见 source，database/sql/GORM、exec.Command/CommandContext、http.Get/Post/Head/NewRequest*、os.Open/ReadFile/Create/ServeFile、fmt.Fprintf/Fprint、io.WriteString 等 sink，filepath.Base/path.Base/html.EscapeString/template.*Escape 等 sanitizer）；新增 12 个 Go 冻结扫描案例 `go_support_2026_12_18`（6 正例 + 6 安全对照；扫描样本 298→**310**、支持面 269→**281**，0.5.7 复跑 **310/310 精确一致**：支持面 172 TP/0 FP/0 FN、全部 188 TP/0 FP/0 FN）；`vuln_sources_300` 支持文件覆盖 269/300→**295/300**（含 Go 64 例）；新增 Go 感知真实源码评估基线（parent 修复前 worktree 快照 + fix-diff 文件/旧行指标，32 例含 7 个 Go 样本：completed 28 / partial 4 / error 0，9 条候选含 2 条 Go xss，修复改动文件命中 1/32、旧行命中 0/9）；系统 pytest **206 passed, 1 warning**，Agent pytest **306 passed, 3 skipped**；mypy strict 67 源文件 0 错误；详见 docs/agent_real_source_baseline_2026-12-18.md；版本 0.17.0。
- 2026-12-18 扫描器批量化：`scanner.py` 改为把全部受支持文件按语言构造为 semgrep-core Targets JSON，单次 `-targets` 调用（`-j = min(4, CPU 数)`）替代逐文件 `-lang` 启动；系统与 vendored 引擎同步修改，新增混合语言单次调用回归测试；298 例扫描评估耗时约 8 分钟 → 约 78 秒且结果不变（298/298 精确一致）；`vuln_sources_300` 32 例子集复测 completed 24 / partial 8 / error 0（批量化前 24 / 5 / 3 个 `scan_timeout`），耗时 414.0 s → 166.8 s、中位 4.15 s → 0.43 s，候选仍 7 条 / 2 样本；系统 pytest **206 passed, 1 warning**，Agent pytest **305 passed, 3 skipped**；mypy strict 67 源文件 0 错误；详见 docs/agent_vuln_sources_300_subset_2026-12-18.md；版本 0.16.0。
- 2026-12-18 类型检查扩展：**mypy strict 扩展到 vendored 引擎**（`policyguard_engine/` 39 个源文件 + `policyguard_agent/` 28 个源文件，共 **67 个源文件 0 错误**）；新增 `policyguard_engine/type_aliases.py`（`JsonDict`），移除 `[tool.mypy]` 对 `policyguard_engine.*` 的 `follow_imports = "skip"` override；为 engine 的 integration store/results/projects、generator、validator、code_workflow、patch_reports、finding_labels/generation、renderers、scanner/python_summary/helper_summary/category_analysis/java_response 补齐类型注解并修复真实类型边界（缺失 value 覆盖判断、CIDR 网段版本收窄、`ast.AnnAssign` 无值跳过、描述线索类型等）；Agent 全量 pytest **304 passed, 3 skipped**；版本 0.15.0。
- 2026-12-18（批量化前基线）`vuln_sources_300` 真实源码子集抽测：300 例全量盘点 269 例含至少 1 个受支持源文件（受支持文件 245,454 个 / 1,805.3 MB；31 例当前扩展名不受支持）；确定性抽选 32 例（15 类最小样本 + 14 个 medium + 3 个规模探针，受支持文件 1,163 个）用 vendored 0.5.7 扫描器 source-only 实测：**completed 24 / partial 5 / error 3（均 `scan_timeout`）**，0 崩溃，7 条候选（`use_after_free` 6、`sensitive_data_exposure` 1，均为 `bounded-category-semantics`），0/7 落在修复提交改动文件；瓶颈为逐文件启动 `semgrep-core` + 60 s 总预算与语言扩展名覆盖（Go/Rust/C++ 等未覆盖）；新增 `scripts/sample_vuln_sources.py`、`docs/agent_vuln_sources_300_subset_2026-12-18.md`(+`.json`)，仅作工程可运行性抽测，不是准确率评估。
- 2026-12-18 扩样回归：新增 20 个多语言扫描案例（`expansion_2026_12_18`：Python/Java/JavaScript/TypeScript/PHP 各 2 正例 + 2 安全对照）、12 条合成确认记录（`VULN-2026-0120`~`0131`）与 12 个精确策略案例，样本同步到 `tests/engine/data/samples/`；新增 `tests/engine/test_expansion_samples.py`（4 项）；`run_scan_eval.py` **298/298 精确一致**（支持面 269/269，全部 182 TP/0 FP/0 FN），`run_eval.py` 生成 **131/131**、校验 **113/113**；系统 pytest **205 passed**，Agent pytest **304 passed, 3 skipped**；详见 [docs/agent_expanded_samples_2026-12-18.md](docs/agent_expanded_samples_2026-12-18.md)。
- 2026-12-18 运维 CLI：新增 `pg-agent runs`（运行历史、`--project-id` 过滤、`--json`）、`pg-agent report`（单次运行报告，`--run-dir`/`--run-id`、`--no-markdown`、`--markdown-out`、`--json`）、`pg-agent prune`（默认预演不删除；仅处理含 `run_summary.json` 且超出 `--keep` 的运行目录，支持 `--older-than`/`--apply`/`--json`，不触碰 API 工作目录等其他文件夹）；新增 `policyguard_agent/ops.py` 与 `tests/test_ops.py`（8 项）；CI 三平台离线包冒烟新增 `runs`；版本 0.11.0；Agent 全量 pytest **300 passed, 3 skipped**；mypy strict 28 个源文件 0 错误。
- 2026-12-18 修复：`pg-agent serve` 拒绝未读取请求体的 POST（如错误 Content-Type 的 `/api/v1/project/upload`）时，若请求体 ≤1MB 先排空再返回并关闭连接，避免 Windows 客户端收到连接重置（httpx `WinError 10053`）；版本 0.10.1；全量 pytest **292 passed, 3 skipped**。
- 2026-12-18 运维自检：新增 `pg-agent doctor`（只读环境自检：Python≥3.11、引擎规则文件、`semgrep-core`、引擎数据目录可写性与 SQLite 可读性、输出目录可写性、服务探活；含生效 `toolPolicy`/`servePolicy` 快照；支持 `--no-service`/`--json`，存在 fail 时退出码 1）；新增 `tests/test_doctor.py`（9 项）；CI 三平台离线包冒烟新增 `run.sh`/`run.cmd doctor`；版本 0.10.0；Agent 全量 pytest **292 passed, 3 skipped**。
- 2026-12-18 类型检查：`policyguard_agent/` 开启 **mypy strict**（`[tool.mypy]` 在 `pyproject.toml`，`mypy>=1.10` 加入 `dev` 依赖），26 个源文件 **0 错误**；补齐全部函数/方法参数与返回值注解（共享 `type_aliases.JsonDict`），vendored `policyguard_engine.*` 通过 `[[tool.mypy.overrides]] follow_imports = "skip"` 跳过；CI Linux 任务新增 `python -m mypy` 步骤；全量 `pytest` 仍 **283 passed, 3 skipped**。
- 2026-12-17 本地引擎/离线包：`pytest` **283 passed, 3 skipped**（含 107 项从系统迁移的引擎测试、7 项 local engine、6 项本地 API、7 项本地扫描、6 项 MCP 编排与策略工具、6 项 MCP 监控与报告工具、10 项工具权限与限速、4 项本地 code workflow、9 项 serve 鉴权/限速/TLS、10 项日志与错误处理）；真实 0.5.7 服务端 vs `--engine local` golden parity 一致（未绑定与已绑定两种场景，差异仅任务 ID/时间戳）；离线包（仅本地 wheel，死代理环境）`run`/`inspect`/`serve`/内置 semgrep-core 扫描全部通过；详见 [docs/本地引擎与离线部署.md](docs/本地引擎与离线部署.md)。
- CI（Linux/Windows/macOS）全绿：含 `deploy/linux` 网关端到端、MCP 冒烟、离线包构建/安装/`run`/`scan`；推 `v*` tag 由 Release 工作流自动发布三平台离线包。
- `pytest`：80 项全部通过（2026-12-14；Linux CI 跳过 2 个 Windows-only 用例），覆盖客户端/重试、编排、审批门、MCP、网关、CLI、SBOM/生产门禁、Windows 脚本和 soak 故障注入。
- 本机验收（真实 PolicyGuard 0.5.7 + Windows TLS 网关 8443）：MCP 8 工具（2026-12-15 新增可选 `pg_advise` 后为 9 工具）、批量 TEMPLATE、审批门 `AWAITING_APPROVAL`、48 条并发压测 0 失败；记录见 [docs/agent_acceptance_2026-12-13.md](docs/agent_acceptance_2026-12-13.md)。
- 并发压测：48 条固定缺陷，Agent 并发 4/8/16 吞吐 5.45/6.81/6.97 任务/s，0 失败、48/48 包完整；记录见 [docs/agent_loadtest_2026-12-13.md](docs/agent_loadtest_2026-12-13.md)。
- 10 分钟 soak：78 轮 / 936 任务 / 0 异常 / 936 包完整；记录见 [docs/agent_soak_2026-12-13.md](docs/agent_soak_2026-12-13.md)。
- 30 分钟失败注入 soak：339 轮 / 4101 任务 / 0 非预期异常；注入 503×251、reset×83 全部被重试吸收，33/33 UNSUPPORTED 按预期永久失败；记录见 [docs/agent_soak_2026-12-14.md](docs/agent_soak_2026-12-14.md)。
- Windows 任务计划：2026-12-14 通过 UAC 提权注册 `PolicyGuardAgent`（Interactive/Limited，登录延迟 30s）；停止服务后冷启动 RunNow Last result=0、探针 401/404。
- 消费方依赖采集器：本机 dev 自扫 2 资产 / 441 组件 / 3 命中（cookiecutter、GitPython、numexpr，均可能已修复）；生产消费方提交仍为 0。
- Wave 1 试点（制品级）：12/12 通过（7 组 verify_upgrade 正/负向 + 5 组通用版本校验；markdown-pdf npm install 8.1.1→9.0.0）；真实应用升级仍为 0。
- Wave 2 npm 试点（制品级）：43/43 通过（86 个制品 SBOM，integrity/package.json/SHA256 校验）；发现 1 条工单映射警告（knex/knex ↔ @curveball/a12n-server），真实应用升级仍为 0。
- GitHub fork：28/28 已创建（ricemin0216）；Wave 1–4 全部 28/28 backport 分支+tag 已推送、verify 28/28、fork 内 PR 28/28 已创建（Vul4J base=VUL4J-24）。
- Release gate CI：首轮 28/28（4 成功 / 24 失败）→ 逐仓固定旧工具链/测试命令重跑 24 成功 / 4 失败 → 3 个补丁回归（node-df、access-policy、ipycache）修正 backport 后重跑通过 → `wso2/carbon-analytics-common` 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁（Maven Central 依赖 + 标准 Axis2/Axiom 等替身）后通过，最终 **28/28 通过**；其中语法级/编译级/定向/本机冒烟门禁的受限范围与 wso2 非完整 Maven 构建的说明见 [GATE_CI_REPORT.md](remediation/internal_patches/fork_release/release_gate/GATE_CI_REPORT.md)。
- 离线 demo：5 条缺陷 → `AWAITING_APPROVAL=3`、`TEMPLATE=1`、`FAILED=1`；瞬时超时条目重试 1 次后成功。
- 真实 PolicyGuard 0.5.7（临时数据目录、28123 端口）：
  - 已绑定项目 2 条 → 均为 `AWAITING_APPROVAL`，包内含 `waf/modsecurity.conf`、`gateway/apisix.json`、`rasp/*.js` 与报告；
  - 未绑定项目 1 条 → `TEMPLATE`，缺失 `targetBaseUrl`；
  - 不支持类型 1 条 → `FAILED`，归类为永久失败；
  - 对同一运行目录执行 `resume` → `reused=2`，跳过重复上传，服务不可用时也能从账本恢复结果。
- MCP stdio 实测：`initialize` / `tools/list` / `tools/call pg_health` 正常。

详见 [docs/acceptance.md](docs/acceptance.md)。

## 目录

```
policyguard-agent/
  policyguard_agent/
    client.py        五个对接接口客户端 + build_client 工厂（remote/local）
    local_engine.py  进程内本地引擎后端（engine=local，与 client 同 6 方法）
    local_api.py     本地 HTTP API（pg-agent serve：5 契约接口 + /api/v1/run + /api/v1/analyze/policy + tools）
    analysis.py      策略分析核心（系统核心算法委托：0.5.7 基线 + 可选 LLM 提案/解释、多轮多数、校验门与回退）
    verify_llm.py    LLM 配置自检（pg-agent verify-llm：内置 XSS/无映射用例、类型白名单与回退断言）
    path_guard.py    可选路径沙箱（PG_AGENT_ALLOWED_ROOTS / --allowed-roots）
    engine_drift.py  系统 app/ 与 vendored engine 资产/语义漂移检查
    models.py        缺陷校验/归一化、结果模型
    ledger.py        SQLite 幂等账本
    package.py       安全解压与包检查
    tools.py         21 个工具与输入 schema
    mcp_server.py    stdio MCP（JSON-RPC 2.0）
    dsh.py           DSH 调度层：SQLite 任务存储、worker 负载路由、重试/幂等/取消
    dsh_api.py       DSH HTTP 控制面（pg-agent dsh）与 stdio MCP 代理（pg-agent dsh-mcp）
    env_file.py      PG_AGENT_ENV_FILE / ~/.config/policyguard/agent.env 自动加载（不覆盖已有 env）
    brain.py         失败策略、审批门、可选 LLM 审核
    orchestrator.py  批量编排
    report.py        JSON/Markdown 报告
    cli.py           pg-agent 命令（含 --engine local|remote、serve）
    stub.py          契约兼容的本地测试服务
    demo.py          离线自检
  policyguard_engine/ vendored PolicyGuard 0.5.7 引擎（scanning/generator/validator/renderers/patch_reports + assets）
  tests/             425 项测试（tests/engine/ 为从系统迁移的 107 项纯引擎测试）
  scripts/           并发压测、soak、start-local-policyguard.sh、build_offline_bundle.sh、verify_analysis_stability.py、compare_static_vs_agent.py、check_engine_drift.py
  examples/          示例源码、缺陷集、MCP 配置
  docs/              验收记录、本地引擎与离线部署说明
```

## 已知限制

- 每个任务只接受单缺陷（服务端契约），批量由 Agent fan-out；任务超时默认 60 秒，可用 `--task-timeout` 放宽。
- 服务端 worker 默认 1，压测前不要把 Agent 并发开大。
- MCP 目前是 stdio；需要 HTTP/SSE 传输可在 `mcp_server.py` 外加一层，不影响工具层。
- 可选的 LLM 审核（CLI `--advise` 或 MCP `pg_advise`，`PG_AGENT_LLM_*`）只输出提示，不参与执行，不改变确定性与审批/部署行为。
- 源码片段上下文（v0.29.0）：仅 agent 模式或 `POLICY_GUARD_SOURCE_CONTEXT=on` 时保留/发送命中行附近有限窗口（±3 行/单行 ≤240 字/≤1200 字），不保留完整源码；JSON 确认漏洞输入无片段；解释文本可能引用片段，模板/人工审批边界不变。
- 真实本地模型复验（2026-12-21，v0.27.0/v0.28.0）：3B 在 `sql_injection_query` 上 3/3、5/5 与跨 3 次调用 11/11 轮同指纹同解释，其余 5/6 用例回退基线；7B（v0.28.0）覆盖率提升至 3/6（`xss_reflected`/`rce_command`/草稿 SQL 注入各 3/3 一致），但草稿用例 3 次独立调用指纹不同（rounds=5 等于基线），单轮约 57.79 s 需调大 `PG_AGENT_LLM_TIMEOUT_SECONDS`；0.5B 全部回退；模型权重未入库、未打包，不构成生产质量承诺。详见 [docs/agent_local_llm_stability_2026-12-21.md](docs/agent_local_llm_stability_2026-12-21.md)。
- 系统核心算法委托（`POLICY_GUARD_CORE_BACKEND=agent`，v0.24.0）：只替换策略生成核心（finding 生成与 `/api/v1/policies/generate`），静态扫描/说明解析、校验/渲染/报告、审批门与全部页面路由仍在系统；LLM 未配置或失败时回退 0.5.7 基线策略（`llm-explanation` 仅返回解释）；多轮表决是规则指纹多数启发式而非置信度；LLM 只收到 finding 元数据与至多 300 字 `excerpt`，不读取完整源码。详见 [docs/系统智能体核心算法对接.md](docs/系统智能体核心算法对接.md)。
- 交付包会保留在运行目录，源码 ZIP 由服务端持久化；上线前需约定保留期与访问控制。
- 本地引擎（`--engine local`）是 PolicyGuard 0.5.7 的 vendor 副本；`pg-agent scan` / `POST /api/v1/scan` / `POST /api/v1/code/scan` 需要 `semgrep-core`；
  0.5.7 除登录/管理后台/静态 UI 外的 `/api/v1` 路由已全部迁移：五个对接接口、`/api/v1/code/*` 批量上传与修订工作流、`/api/v1/run`、`/api/v1/scan`、`/api/v1/evaluate`、`/api/v1/strategy-types`、`/api/v1/policies/generate|validate|export`（docx）；网页 UI、登录与管理后台未迁移。
- Windows 离线包脚本 `scripts/build_offline_bundle.ps1` 已在 CI Windows runner 上实际构建/安装并执行 `health/doctor/run/runs/scan/evaluate/strategy-types/export-docx/generate/validate/render` 验证。
- 真实源码评估基线（`vuln_sources_300`，2026-12-18 v0.22.0 泛化增强后）：支持 10 类语言（新增 C++/Rust/C#），300/300 样本含受支持文件；同 32 例队列 parent 快照 completed **31/32**、partial 1（harfbuzz C++ 头文件 PartialParsing）、error 0，11 条候选（`use_after_free` 6、`insecure_tls` 4[Go oauth2-proxy]、`sensitive_data_exposure` 1），4 条 Go TLS 候选中 2 条位于修复改动文件、旧行命中 0（弱启发式，非准确率）；5 例原零支持样本探针 4 completed / 1 partial（>2 MiB 文件跳过）；默认排除测试文件（`--include-tests`/`include_tests` 可包含），60 s 总预算与大文件 per-file 警告仍是边界；详见 [docs/agent_real_source_baseline_expanded_2026-12-18.md](docs/agent_real_source_baseline_expanded_2026-12-18.md)（旧基线 docs/agent_real_source_baseline_2026-12-18.md、固定树历史 docs/agent_vuln_sources_300_subset_2026-12-18.md）。
