> 完整使用说明（Qoder/Codex/CLI/Ollama）：[PolicyGuard_Agent_使用说明_2026-12-15.md](PolicyGuard_Agent_使用说明_2026-12-15.md)

# 本机 MCP 接入记录

日期：2026-12-07  
服务：`policyguard-agent 0.1.0`（`pg-agent mcp`）  
PolicyGuard 地址：`http://127.0.0.1:27080`

## 1. Qoder Desktop

已通过 App 的 MCP 连接器管理写入一个用户级自定义服务：

| 项 | 值 |
| --- | --- |
| 名称 / entryKey | `policyguard` |
| serverId | `7b446bdc-36ff-4ce0-8e95-d3836662b728` |
| 传输 | stdio |
| 状态 | `ready` |
| 工具数 | 9（`pg_health` 起，含可选 `pg_advise`） |

实际写入的配置等价于：

```json
{
  "command": "D:\\Anaconda\\Scripts\\pg-agent.exe",
  "args": ["mcp"],
  "env": {
    "PG_AGENT_BASE_URL": "http://127.0.0.1:27080",
    "PG_AGENT_MCP_DIR": "D:\\monitor\\policyguard-agent\\.mcp_data"
  }
}
```

使用方式：新开一个会话（或重启 App）后，工具会以 `mcp__policyguard__pg_*` 的形式出现。当前正在进行的会话不会热加载新服务。

## 2. Codex CLI

写入 `C:\Users\Lenovo\.codex\config.toml` 末尾：

```toml
[mcp_servers.policyguard]
command = 'D:\Anaconda\Scripts\pg-agent.exe'
args = ["mcp"]
env_vars = ["PG_AGENT_TOKEN"]
startup_timeout_sec = 30
tool_timeout_sec = 180

[mcp_servers.policyguard.env]
PG_AGENT_BASE_URL = "http://127.0.0.1:27080"
PG_AGENT_MCP_DIR = 'D:\monitor\policyguard-agent\.mcp_data'
```

说明：

- `env_vars` 只在系统存在 `PG_AGENT_TOKEN` 时透传，不把 Token 写进配置文件。
- `tool_timeout_sec = 180` 覆盖大包下载，Codex 默认 60 秒可能不够。
- 修改后需要新开 Codex 会话；可用 `codex mcp list` 查看条目。

## 3. 启动本机 PolicyGuard

配置指向 `127.0.0.1:27080`，使用前启动现有系统（不修改其源码）：

```bat
D:\monitor\policyguard-agent\scripts\start-local-policyguard.cmd
```

脚本以 `D:\monitor\monitor\.venv` 运行 `uvicorn app.main:app`，数据写到
`D:\monitor\policyguard-agent\.pg_local_data`。停止按 Ctrl+C。

也可手动：

```bat
cd /d D:\monitor\monitor
set POLICY_GUARD_DATA_DIR=D:\monitor\policyguard-agent\.pg_local_data
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 27080
```

## 4. 验证

MCP 协议层（不需要服务在跑）：

```bash
printf '%s\n%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
 | pg-agent mcp
```

应返回 `serverInfo: policyguard-agent 0.1.0` 与 9 个工具。

端到端（需要 PolicyGuard 在 27080）：

```bash
pg-agent health --base-url http://127.0.0.1:27080
pg-agent run --base-url http://127.0.0.1:27080 \
  --project-id mcp-check \
  --source examples\demo_project\source.zip \
  --defects examples\demo_project\defects_real.json \
  --out runs --workers 2
```

2026-12-07 实测：`pg_health` 返回 `{"ok": true, "alive": true}`；上述 run 在当前系统上生成
`AWAITING_APPROVAL` 结果（未绑定路由时为 `TEMPLATE`）。

## 5. 切换到内网服务

把两处 `PG_AGENT_BASE_URL` 改为实际地址即可（Qoder 在 App 的 MCP 设置中修改；Codex 直接改 config.toml）：

```toml
PG_AGENT_BASE_URL = "http://<policyguard-host>:27080"
```

若反向代理要求 Bearer Token：

- Codex：在系统环境变量设置 `PG_AGENT_TOKEN`，配置已通过 `env_vars` 透传；
- Qoder：在 App 的该 MCP 服务设置里增加环境变量 `PG_AGENT_TOKEN`（App 管理工具明确不接受提交密钥，需在界面填），或改用仅内网可达、无 Token 的部署。

Qoder 自定义 Agent 角色指令（复制到 Qoder 智能体指令框）：[qoder_policyguard_agent.md](qoder_policyguard_agent.md)；Codex 版本：[codex_policyguard_agent.md](codex_policyguard_agent.md)。

## 6. 可选 LLM 审核工具 `pg_advise`

MCP 新增 `pg_advise`，用于在 harness 里按需调用 OpenAI 兼容模型审核运行摘要或交付包（只返回提示，不改变任务状态/审批/部署）：

- 启用环境变量（放在 MCP server 的 `env` 或系统环境变量，不写入仓库）：
  - `PG_AGENT_LLM_BASE_URL`：OpenAI 兼容地址（如 `https://llm.example/v1`，代码自动追加 `/chat/completions`）
  - `PG_AGENT_LLM_MODEL`：模型名
  - `PG_AGENT_LLM_API_KEY`：可选
- 参数（三选一）：`summary`（对象）、`run_dir`（含 `run_summary.json` 的运行目录或文件路径）、`package_dir`（已解压交付包目录）；可选 `model` 覆盖模型名。
- 未配置 `PG_AGENT_LLM_BASE_URL`/`PG_AGENT_LLM_MODEL` 时工具返回 `ok=false` 并提示未启用；模型调用失败/为空返回错误，不影响其他工具。
- 本地 Ollama 示例（无需 API key）：`PG_AGENT_LLM_BASE_URL=http://127.0.0.1:11434/v1`、`PG_AGENT_LLM_MODEL=qwen2.5:0.5b`；本机便携版位于 `D:\monitor\ollama`（模型目录 `D:\monitor\ollama_models`），若 CUDA 初始化失败可设 `CUDA_VISIBLE_DEVICES=-1`、`OLLAMA_VULKAN=0`、`OLLAMA_LLM_LIBRARY=cpu` 后运行 `ollama.exe serve`。真实端点验证记录见 [agent_pg_advise_ollama_2026-12-15.md](agent_pg_advise_ollama_2026-12-15.md)。

示例 arguments：

```json
{"run_dir": "D:\monitor\policyguard-agent\runs\e2e_full_20261215\e2e-full-20261215_20261214T171159Z"}
```

返回 `data` 包含 `note`（审核提示）、`model`、`source`、`advisoryOnly=true`。

## 7. 常见问题

| 现象 | 处理 |
| --- | --- |
| 新会话看不到工具 | 重启会话/App；确认 Qoder 服务状态为 `ready` |
| 工具报“cannot reach PolicyGuard” | 未启动 27080 服务，运行第 3 节脚本 |
| `pg_health` 返回 401/403 | 反向代理鉴权未通过，检查 `PG_AGENT_TOKEN` |
| 工具超时 | Codex 已设 180 秒；大包仍慢时检查网络与磁盘 |
| 端口 27080 被占 | 改脚本端口并同步修改两处 `PG_AGENT_BASE_URL` |
