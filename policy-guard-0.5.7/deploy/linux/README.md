# PolicyGuard 0.5.7 Linux 裸机部署（无 Docker）

适用于不能运行 Docker 的 Linux 服务器 / 信创环境。服务默认只监听 `127.0.0.1:27080`；
对局域网或跨机访问时，请在前面加 TLS 反向代理（例如 `policyguard-agent/deploy/prod/` 的 nginx 方案），
不要把本服务的明文端口直接暴露到不可信网络。

```
浏览器 / Agent ──> 反向代理(可选, TLS) ──> PolicyGuard 127.0.0.1:27080
```

## 目录

| 文件 | 作用 |
| --- | --- |
| `init.sh` | 创建 `run/`、`logs/`、`data/` 与默认 `.env`（不覆盖已有文件） |
| `start.sh` | 后台启动 uvicorn 服务，写 `run/policyguard.pid` 与日志，等待 `/healthz` |
| `stop.sh` | 停止服务（校验 PID 命令行，避免误杀复用 PID 的其他进程） |
| `status.sh` | 校验 PID 并探测 `/healthz`，返回版本号 |
| `install-service.sh` | 渲染并安装 systemd 单元 `policy-guard.service`（支持 `--user`、`--dry-run`） |
| `uninstall-service.sh` | 停用并移除 systemd 单元 |
| `verify-service.sh` | 检查 systemd 状态并探测 `/healthz` |
| `selftest.sh` | 静态自检：脚本语法、关键防护逻辑、单元文件 |
| `policy-guard.service.in` | systemd 单元模板（`@...@` 占位符由安装脚本替换） |
| `policy-guard.env.example` | 环境变量模板 |

## 1. 准备运行环境（一次）

在 `policy-guard-0.5.7/` 源码目录执行（需要 Python 3.11+、`python3-venv`）：

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
python3 -m venv .venv-scanner
.venv-scanner/bin/python -m pip install semgrep==1.182.1
bash deploy/linux/init.sh
```

离线机器：在有网络的同架构机器上用 `pip download` 准备 wheel，或把
`POLICY_GUARD_SEMGREP_CORE` 指向已有的 `semgrep-core` 二进制（`scanner.py discover_core` 也会查 `PATH`）。

## 2. 启动方式 A：systemd（推荐）

```sh
sudo bash deploy/linux/install-service.sh            # 安装并启动 policy-guard.service
bash deploy/linux/verify-service.sh                  # active + /healthz
journalctl -u policy-guard -n 100 --no-pager         # 日志
sudo bash deploy/linux/uninstall-service.sh          # 停用并移除单元
```

- 指定运行用户/组：`sudo PG_SERVICE_USER=policyguard PG_SERVICE_GROUP=policyguard bash deploy/linux/install-service.sh`
- 只渲染不安装（无 systemd 的机器审阅用）：`bash deploy/linux/install-service.sh --dry-run`
- 普通用户级服务：`bash deploy/linux/install-service.sh --user`（需 `loginctl enable-linger` 保持常驻）

## 3. 启动方式 B：PID 脚本（无 systemd）

```sh
bash deploy/linux/start.sh
bash deploy/linux/status.sh
bash deploy/linux/stop.sh
```

日志在 `deploy/linux/logs/policyguard.out.log` / `policyguard.err.log`，
PID 在 `deploy/linux/run/policyguard.pid`，数据默认在 `deploy/linux/data/`（可用 `.env` 的
`POLICY_GUARD_DATA_DIR` 覆盖）。

## 4. 配置（deploy/linux/.env）

```ini
PG_LISTEN_HOST=127.0.0.1
PG_PORT=27080
POLICY_GUARD_DATA_DIR=/opt/policy-guard/deploy/linux/data
POLICY_GUARD_TASK_WORKERS=4
POLICY_GUARD_TASK_TIMEOUT_SECONDS=120
```

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `PG_LISTEN_HOST` | `127.0.0.1` | 监听地址；仅建议改 `0.0.0.0` 且处于可信内网时 |
| `PG_PORT` | `27080` | 监听端口 |
| `POLICY_GUARD_DATA_DIR` | `deploy/linux/data` | 账号、扫描、集成任务与配置包数据目录（备份整个目录） |
| `POLICY_GUARD_TASK_WORKERS` | `4` | 对接任务 worker 并发（1–16） |
| `POLICY_GUARD_TASK_TIMEOUT_SECONDS` | `120` | 单任务超时秒数 |
| `PG_PYTHON` | 自动探测 | 指定 venv 解释器 `.venv/bin/python` |

## 5. 验收与排错

```sh
curl -fsS http://127.0.0.1:27080/healthz     # {"status":"ok","version":"0.5.7"}
```

- 首次访问 `http://127.0.0.1:27080/` 创建管理员；升级请保留原 `POLICY_GUARD_DATA_DIR`。
- 端口占用：`ss -ltnp 'sport = :27080'`（无 `ss` 时用 `netstat -ltnp`）。
- 升级：`bash deploy/linux/stop.sh`（或 `systemctl stop policy-guard`）→ 备份数据目录 → 更新源码 →
  重新 `pip install -e .` → 再启动。
- 页面、上传扫描或生成失败时先看 `deploy/linux/logs/policyguard.err.log` 或 `journalctl -u policy-guard`。
- 本服务的五个对接接口 `/api/v1/project/upload`、`/api/v1/task/...` 在应用内免登录，按受信内网协议设计；
  跨机暴露前必须放在带 Token / IP 白名单 / TLS 的反向代理之后（见 `policyguard-agent/deploy/prod/README.md`）。
