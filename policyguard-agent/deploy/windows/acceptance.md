# Windows 生产化验收记录

日期：2026-12-10

## 部署形态

- PolicyGuard：`127.0.0.1:27080`（不对外暴露）
- 参考网关：`https://127.0.0.1:8443`（TLS + Bearer + IP 白名单 + 审计）
- 数据目录：`D:\monitor\policyguard-agent\.pg_win_data`
- 证书：自签 `CN=localhost`，SAN `DNS:localhost, IP:127.0.0.1`，365 天

## 验收结果

| 项 | 结果 |
| --- | --- |
| 进程 | PolicyGuard pid=9316、Gateway pid=24824，alive=True、valid=True |
| 无 token | HTTP 401 |
| 有 token | HTTP 404（探针路由不存在，证明到达 PolicyGuard） |
| pg-agent client | `alive=True, probeStatus=404` |
| 审计日志 | `logs/gateway_audit.jsonl` 2 行，含 401/404，无 Authorization/token |
| 证书 SAN | DNS:localhost, IP:127.0.0.1 |

## 2026-12-13 恢复

- 修复 PID 复用误判：status/start/stop 校验命令行，陈旧 PID 自动清理。
- 服务已重启：27080/8443 监听，探针 401/404 正常。
- stop 使用进程树终止，避免 venv 子进程残留。

## 任务计划（2026-12-14 已注册，冷启动通过）

- 通过 UAC 提权执行 `install-task.ps1 -PythonPath D:\Anaconda\python.exe`：任务 `PolicyGuardAgent` 注册成功。
- 冷启动验证：停止服务后 `verify-task.ps1 -RunNow` → State Ready、Last result=0；`logs\task.log` 记录 `PolicyGuard started (pid 25688)`、`Gateway started (pid 33908)`、`start.ps1 completed`、`task runner done`；`status.ps1` valid=True；`no_token=401 with_token=404`。
- 冷启动发现并修复两处：
  - `run-task.ps1` 改为进程内调用 `start.ps1`，不再用子 PowerShell 捕获输出（长驻服务会继承管道，任务会卡在 Running）。
  - 登录任务 Principal 从 Highest 改为 Limited：服务只需回环端口与工作区写权限；同时非提权的 `status.ps1`/`start.ps1`/`stop.ps1` 能通过 Win32_Process 读到命令行（提权进程的 CommandLine 对中完整性进程不可见）。

| 项 | 结果 |
| --- | --- |
| 安装脚本 | `install-task.ps1` 支持 `-WhatIf`，默认登录后延迟 30s、当前用户、Limited（`-AtStartup` 用 SYSTEM/Highest） |
| 启动包装 | `run-task.ps1` 进程内调用 `start.ps1`，写 `logs\task.log`；冷启动实测 `start.ps1 completed` |
| 日志编码 | 任务日志统一 UTF-8 |
| 状态检查 | `verify-task.ps1` 可读任务/触发器/上次结果；`-RunNow` 触发并跑探针 |
| 移除 | `uninstall-task.ps1` 支持 `-StopServices` |
| 注册状态 | 已注册（2026-12-14 通过 UAC 提权执行 `install-task.ps1`） |
| 任务主体 | `PolicyGuardAgent`；Lenovo / Interactive / Limited；登录触发延迟 30s；Python `D:\Anaconda\python.exe` |
| 冷启动验证 | Last result=0；pid 25688/33908 valid=True；探针 401/404 |
| 静态自检 | `selftest.ps1` 17 项通过；`install-task.ps1 -WhatIf` 正常 |

## 使用

```powershell
cd D:\monitor\policyguard-agent\deploy\windows
powershell -NoProfile -ExecutionPolicy Bypass -File status.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File stop.ps1
```

Agent/MCP 通过网关：`PG_AGENT_BASE_URL=https://127.0.0.1:8443`，`PG_AGENT_TOKEN` 从 `.env` 读取；自签测试需 `PG_AGENT_VERIFY_TLS=false`。

## 边界

- 默认只监听 127.0.0.1；局域网访问需 `PG_LISTEN_HOST=0.0.0.0`、`PG_ALLOW_CIDRS`、`install-firewall.ps1`。
- 参考网关适合单机/小规模；高可用请用 IIS/nginx。
- 自签证书仅内网；生产建议组织 CA。
- 不自动下发配置，业务加载/拦截验证仍需人工。