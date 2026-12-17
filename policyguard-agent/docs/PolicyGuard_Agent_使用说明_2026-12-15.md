# PolicyGuard Agent 使用说明

版本：v1.0 · 日期：2026-12-15  
适用：Windows 本机 Qoder Desktop / Codex CLI / `pg-agent` CLI 与 MCP 工具

## 1. 概述与前提

PolicyGuard Agent 通过 `policyguard` MCP 服务器调用 PolicyGuard 的 5 个对接接口，完成「源码上传 → 单缺陷建任务 → 轮询 → 下载并解压交付包 → 包检查 → 报告/人工下一步」流程。Agent 不直接执行漏洞扫描、不生成策略本体、不自动部署，也不得伪造 `TEMPLATE` / `AWAITING_APPROVAL` 等状态。

使用前确认：

- PolicyGuard 服务已启动：`http://127.0.0.1:27080`；TLS 网关（可选）：`https://127.0.0.1:8443`（当前 Windows 参考网关默认只监听本机回环）。
- Qoder / Codex 中 `policyguard` MCP 已配置且状态为 ready/enabled。
- 若使用 `pg_advise` 或 CLI `--advise`，再配置 OpenAI 兼容 LLM（推荐本地 Ollama，无需 API key）。
- 测试阶段只使用测试域名（如 `demo.internal`），真实生产域名需要明确授权后配置绑定。

服务管理（Windows）：

```powershell
cd D:\monitor\policyguard-agent\deploy\windows
powershell -NoProfile -ExecutionPolicy Bypass -File .\status.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\start.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\stop.ps1
```

任务计划 `PolicyGuardAgent` 已注册（登录后自动启动），通常不需要手动启动。

## 2. 在 Qoder Desktop 中使用

已保存自定义 Agent：**`PolicyGuard Agent`**（`mcpServerNames=["policyguard"]`，`enabled=true`，`definitionStatus=ready`）。

使用步骤：

1. 新开一个 Qoder 会话（旧会话不会加载新 Agent/工具）。
2. 在智能体列表选择 `PolicyGuard Agent`。
3. 直接用中文说明任务，例如：

```text
使用 PolicyGuard Agent：先调用 pg_health 确认服务；
上传 D:\monitor\policyguard-agent\examples\demo_project\source.zip，project_id=demo-project；
缺陷清单使用 D:\monitor\policyguard-agent\examples\demo_project\defects_real.json；
成功后下载并 inspect 交付包，汇总状态、产物路径和人工下一步。
```

查看/管理入口：Qoder 的智能体管理/settings 中可查看 `PolicyGuard Agent`；MCP 连接器中 `policyguard` 应为 ready。若对话中看不到 `mcp__policyguard__pg_*` 工具，确认 Agent 已绑定 `policyguard` 并新开会话。

## 3. 在 Codex 中使用

已创建用户级自定义角色：

- 配置文件：`C:\Users\Lenovo\.codex\agents\policyguard-agent.toml`
- 角色名：`policyguard-agent`
- MCP 配置：`C:\Users\Lenovo\.codex\config.toml` 中 `[mcp_servers.policyguard]`（`D:\Anaconda\Scripts\pg-agent.exe mcp`）

使用步骤：

1. 新开 Codex 会话（或重启 Codex）。
2. 在提示中指定角色，例如：

```text
使用 policyguard-agent 角色：先调用 pg_health，然后上传 D:\monitor\policyguard-agent\examples\demo_project\source.zip，project_id=demo-project，按 defects_real.json 建单、轮询、取包并 inspect，最后汇报状态和人工下一步。
```

说明：

- Codex 中自定义 Agent 是**角色/子代理配置**，不是 Qoder 那样的独立“智能体”列表条目。
- `codex agents`（或会话中 `/agents`）打开的是 **Agent command center**（会话/任务切换面板），不显示自定义角色定义；`/subagents` 切换到当前会话的子代理视图。
- 非交互验证角色是否加载：

```powershell
& "C:\Program Files\WindowsApps\OpenAI.Codex_<版本>\app\resources\codex.exe" debug prompt-input
```

在输出的 `Available roles` 中应看到 `policyguard-agent`。

## 4. 标准工作流程与 9 个 MCP 工具

| 工具 | 用途 |
| --- | --- |
| `pg_health` | 探活 PolicyGuard；`probeStatus=404` 也代表服务存活 |
| `pg_upload_project` | 上传源码 ZIP 到 `project_id`（重复上传原子切换） |
| `pg_create_task` | 为单条缺陷创建任务，返回 `taskId` |
| `pg_task_status` | 查询状态（PENDING/RUNNING/SUCCESS/FAILED/CANCELED） |
| `pg_download_package` | SUCCESS 后下载并安全解压交付包 |
| `pg_cancel_task` | 取消未完成任务 |
| `pg_inspect_package` | 只读检查本地已解压包（文件清单、报告摘要、产品、模板） |
| `pg_plan_binding` | 生成本地 `bindings.json` 片段供人工合并，不修改服务端 |
| `pg_advise` | 可选调用已配置 LLM 审核 `summary` / `run_dir` / `package_dir`，仅返回提示 |

推荐顺序：

1. `pg_health` 确认服务可达；失败不要继续。
2. `pg_upload_project`：提供 `project_id` 与源码 ZIP 绝对路径。
3. `pg_create_task`：逐条提交缺陷；轮询 `pg_task_status` 到终态。
4. `status=SUCCESS` 后调用 `pg_download_package`，再 `pg_inspect_package`。
5. 汇总 taskId、状态、产品、包路径与报告，说明人工下一步。

## 5. 缺陷清单格式

Agent 不做漏洞自动发现/扫描；需提供已确认缺陷（JSON 数组/JSONL/目录），参考 `examples/demo_project/defects_real.json`：

```json
[
  {
    "defectId": "DEMO-SQL-001",
    "filePath": "app.py",
    "lineNum": 11,
    "ruleName": "sql_injection",
    "cweId": "CWE-89"
  }
]
```

- `filePath` 必须是源码 ZIP 根目录下的相对路径，使用 `/` 分隔。
- `lineNum` 从 1 开始；`defectId` 在项目内唯一。
- 不要猜测路径、行号或漏洞类型；没有缺陷清单时先让用户提供静态分析结果或使用 PolicyGuard 自带扫描入口。

## 6. 状态含义与处理

| 状态 | 含义 | 下一步 |
| --- | --- | --- |
| `TEMPLATE` | 缺少 `targetBaseUrl` 或路由绑定，输出待绑定模板 | 人工配置绑定；可用 `pg_plan_binding` 生成片段后手动合并到服务端数据目录 `integration/bindings.json`，不要伪造目标地址 |
| `AWAITING_APPROVAL` | 绑定齐全、包可部署，但 strict 模式停在人工审批 | 人工审批；Agent 禁止自动下发/加载/修改目标系统 |
| `FAILED` / `ERROR` | 输入、传输、任务或生成失败 | 查看 errorKind/错误信息/建议；永久失败不盲目重试；输入错误修正后重跑 |
| `CANCELED` | 已取消 | 记录状态，不当作成功 |
| `SUCCESS` | 任务成功 | 取包并 inspect；`TEMPLATE` 与 `AWAITING_APPROVAL` 是 Agent 编排层的判定结果 |

## 7. 可选 LLM 审核（pg_advise / --advise）

- CLI：`pg-agent run ... --advise`，审核提示写入报告 `advisorNote` / “模型审核提示”。
- MCP：调用 `pg_advise`，参数三选一：`summary`（对象）、`run_dir`（运行目录或 `run_summary.json`）、`package_dir`（已解压交付包）；可选 `model` 覆盖模型名。
- 仅返回 `note` + `advisoryOnly=true` 提示，不改变任务状态、审批门或部署行为；失败不影响主流程。
- 环境变量：`PG_AGENT_LLM_BASE_URL`、`PG_AGENT_LLM_MODEL`、可选 `PG_AGENT_LLM_API_KEY`。

本地 Ollama（当前便携版 `D:\monitor\ollama`，模型 `D:\monitor\ollama_models` 中的 `qwen2.5:0.5b`，无 API key；本机 CUDA 异常时用 CPU 模式）：

```powershell
cd D:\monitor\ollama
$env:OLLAMA_MODELS = "D:/monitor/ollama_models"
$env:OLLAMA_HOST = "127.0.0.1:11434"
$env:CUDA_VISIBLE_DEVICES = "-1"; $env:OLLAMA_VULKAN = "0"; $env:OLLAMA_LLM_LIBRARY = "cpu"
.\ollama.exe serve
```

然后设置：

```powershell
$env:PG_AGENT_LLM_BASE_URL = "http://127.0.0.1:11434/v1"
$env:PG_AGENT_LLM_MODEL = "qwen2.5:0.5b"
```

## 8. CLI 备用用法（批量/排错/不走 MCP）

```powershell
cd D:\monitor\policyguard-agent
pg-agent health --base-url http://127.0.0.1:27080
pg-agent demo                      # 离线 stub 自检，不代表真实检测
pg-agent run `
  --base-url http://127.0.0.1:27080 `
  --project-id demo-project `
  --source examples\demo_project\source.zip `
  --defects examples\demo_project\defects_real.json `
  --out runs --workers 4 --approval strict
pg-agent inspect runs\<run_dir>\packages\<defectId>
pg-agent resume --run-dir runs\<run_dir> --project-id ... --source ... --defects ...
```

- `run` 退出码：0 表示全部成功/待审批/模板；2 表示存在 `FAILED/TIMEOUT/ERROR/CANCELED`。
- 运行产物：`runs/<project>_<timestamp>/` 下的 `ledger.sqlite`、`run_summary.md/json`、`packages/<defectId>/`。
- 经由 TLS 网关（自签测试）可加 `--base-url https://127.0.0.1:8443 --no-verify-tls --token <token>`；token 从 `deploy/windows/.env` 读取，注意首行 UTF-8 BOM，不要打印/提交 token。

## 9. 配置与日常检查

- 服务探活：`pg-agent health --base-url http://127.0.0.1:27080` 或 MCP `pg_health`（`alive=true, probeStatus=404`）。
- 本地 LLM：启动 Ollama 后 `GET http://127.0.0.1:11434/v1/models` 应包含 `qwen2.5:0.5b`。
- Qoder 排错：智能体列表选 `PolicyGuard Agent` → 检查 `policyguard` MCP 是否 ready、Agent 是否绑定 `policyguard`、是否新开会话。
- Codex 排错：检查 `C:\Users\Lenovo\.codex\agents\policyguard-agent.toml` 与 `config.toml` 的 `[mcp_servers.policyguard]`；用 `debug prompt-input` 确认 `Available roles` 有 `policyguard-agent`；新开会话。
- 网关/服务重启后：确认 `27080`/`8443` 监听；Windows 参考网关已修复高并发连接复用问题，但当前单机建议总并发不超过约 64、Agent `--workers` 4–8；更高吞吐需使用 Linux nginx/Caddy 网关并评估服务端 worker。

## 10. 安全边界

- **不自动部署**：Agent 只生成配置包与报告；`AWAITING_APPROVAL` 仍需人工审批、加载与业务回归。
- **不伪造状态**：`TEMPLATE` 不等于可部署配置，`SUCCESS` 不等于漏洞已修复，静态生成不等于已验证拦截效果。
- **不泄露秘密**：不索取/回显/记录 `PG_AGENT_TOKEN`、API key、私钥；不要把 token 写入 MCP JSON、脚本或仓库。
- **测试域名原则**：除非明确授权，只使用测试域名（如 `demo.internal`）。
- **不修改服务端**：不得直接修改 PolicyGuard 数据目录、`integration/bindings.json` 或源码；`pg_plan_binding` 仅生成本地片段。
