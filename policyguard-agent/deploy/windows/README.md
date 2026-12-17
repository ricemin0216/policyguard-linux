# Windows 生产化部署（参考网关）

不依赖 Linux/Docker：PolicyGuard 跑在 Windows 本机回环，参考网关在前面做 TLS、Token、IP 白名单、体积上限和审计。

```
Agent/Harness ── HTTPS 8443 ──> policyguard_agent.gateway ── HTTP 127.0.0.1:27080 ──> PolicyGuard
```

## 文件

| 文件 | 作用 |
| --- | --- |
| `init.ps1` | 生成 `.env`（随机 token）和自签证书 |
| `start.ps1` | 启动 PolicyGuard + 网关，写 PID/日志 |
| `stop.ps1` | 停止两个进程 |
| `status.ps1` | 校验进程身份（valid）并跑 401/404 探针 |
| `generate-cert.ps1` | 生成 localhost/127.0.0.1 自签证书 |
| `install-task.ps1` | 配置登录/开机自动启动任务（需管理员；支持 `-WhatIf`） |
| `run-task.ps1` | 任务实际调用的启动包装器，解析 Python 并写 `logs\task.log` |
| `verify-task.ps1` | 查看任务状态/上次结果；`-RunNow` 触发并跑一次探针 |
| `selftest.ps1` | 静态自检：文件、语法、PID 校验、停止进程树 |
| `uninstall-task.ps1` | 删除任务（可选 `-StopServices`，需管理员） |
| `task_registration/` | 任务计划注册协调材料、跟踪表、管理员通知模板 |
| `install-firewall.ps1` | 可选：开放 8443（需管理员） |
| `.env` | token/端口/数据目录（不提交） |
| `certs/` | `tls.crt`、`tls.key`（不提交） |
| `logs/` | 访问/审计日志 |

## 快速启动

```powershell
cd D:\monitor\policyguard-agent\deploy\windows
powershell -NoProfile -ExecutionPolicy Bypass -File .\init.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\start.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\status.ps1
```

`status.ps1` 期望输出：

- `no_token=401`
- `with_token=404`（探针路由不存在，证明请求到达 PolicyGuard）

停止：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\stop.ps1
```

## 自动启动（任务计划）

**本机已注册任务 `PolicyGuardAgent`**（2026-12-14 通过 UAC 提权注册，`verify-task.ps1 -RunNow` 冷启动结果 0）：默认“当前用户登录后 30 秒启动”，Principal=Interactive/Limited（服务只需回环端口与工作区写权限，无需最高权限），只启动 `run-task.ps1`，token 仍只在运行时从 `.env` 读取，不写入任务参数。迁移或重装时按下面步骤重新注册。

先预览配置（不需要管理员、不会写系统）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-task.ps1 -WhatIf
```

确认后，在**管理员 PowerShell** 中注册：

```powershell
cd D:\monitor\policyguard-agent\deploy\windows
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-task.ps1
```

可选参数：

- `-DelaySeconds 60`：登录后延迟秒数，默认 30。
- `-PythonPath D:\Anaconda\python.exe`：显式指定 agent 解释器；默认取 `python`。
- `-AtStartup`：开机即启动（SYSTEM 账户）；脚本会为 `.env`、`tls.key`、`run/`、`logs/` 补充 SYSTEM 最小权限。桌面场景优先用默认的登录启动。

检查与移除：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\verify-task.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\verify-task.ps1 -RunNow
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall-task.ps1 -StopServices
```

说明：

- 任务名默认 `PolicyGuardAgent`，重复执行 `install-task.ps1` 会覆盖旧定义（`-Force`）。
- `install-task.ps1` 把解释器路径写入 `run\agent-python.txt`，`run-task.ps1` 读取它并在 `logs\task.log` 记录每次启动。
- 任务结果非 0 时，先看 `logs\task.log`、`logs\*.err.log`，再运行 `status.ps1`。
- 不要把手动启动和任务启动同时跑；`start.ps1` 通过 PID 文件避免重复进程。
- `start.ps1` / `stop.ps1` 会核对命令行；陈旧 PID 或 PID 被其他程序复用时只清理 PID 文件，不会误杀。`stop.ps1` 用 `taskkill /T` 结束子进程树。

## Agent / MCP 接入

在 `deploy\windows\.env` 中读取 token（不要打印/提交），设置：

```powershell
$env:PG_AGENT_BASE_URL = "https://127.0.0.1:8443"
$env:PG_AGENT_TOKEN = "<从 .env 读取>"
$env:PG_AGENT_VERIFY_TLS = "false"   # 仅自签测试
```

Qoder/Codex 的 MCP 配置把 `PG_AGENT_BASE_URL` 指到 8443；`PG_AGENT_TOKEN` 用系统环境变量或 App 界面填。自签证书需要客户端信任，测试时可临时 `PG_AGENT_VERIFY_TLS=false`。

## 局域网访问（可选）

默认网关只监听 `127.0.0.1`，最安全。需要局域网访问时：

1. `.env` 改 `PG_LISTEN_HOST=0.0.0.0`、`PG_ALLOW_CIDRS=10.0.0.0/8,192.168.0.0/16`（按实际网段）。
2. 管理员运行 `install-firewall.ps1` 开放 8443（只放指定网段）。
3. 客户端信任 `certs\tls.crt`，或测试时关闭校验。
4. **不要**把 8443 暴露到公网；五个对接接口在应用内仍免登录，网关是唯一鉴权层。

## 运维

- 日志：`logs\policyguard.*.log`、`logs\gateway.*.log`、`logs\gateway_audit.jsonl`。
- 数据：默认 `D:\monitor\policyguard-agent\.pg_win_data`，备份整个目录。
- token 轮换：修改 `.env` 的 `PG_PROXY_TOKEN`，`stop.ps1` + `start.ps1`；同步更新 agent 环境变量。
- 证书：默认 365 天自签；到期重新 `generate-cert.ps1`，重启网关。
- 自动启动：管理员运行 `install-task.ps1`；不要用 Docker Desktop 跑生产。

## 限制

- 这是 Python 参考网关，适合小规模/单机；高可用或大流量请用 IIS ARP/nginx for Windows 做反代。
- 单进程网关；不要把它当作公网入口。
- 自签证书只适合内网；生产建议组织 CA。
- 该方案不改变 PolicyGuard 业务逻辑；加载、拦截效果和合法业务验证仍需人工完成。
