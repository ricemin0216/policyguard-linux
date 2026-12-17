# Linux 部署（参考网关，无 Docker）

对应 `deploy/windows/` 的 Linux 版本：PolicyGuard 跑在 Linux 本机回环 `127.0.0.1:27080`，
参考网关 `policyguard_agent.gateway` 在前端做 TLS、Bearer Token、IP 白名单和审计。

```
Agent/Harness ── HTTPS 8443 ──> policyguard_agent.gateway ── HTTP 127.0.0.1:27080 ──> PolicyGuard
```

与 `deploy/prod/` 的区别：`deploy/prod/` 是面向生产的多容器/nginx/systemd 加固方案；
本目录是单机、免 Docker、脚本化启停的参考网关方案，适合验收、测试和小规模内网使用。

## 文件

| 文件 | 作用 |
| --- | --- |
| `init.sh` | 生成 `.env`（随机 token、端口、数据/源码路径）与自签证书 |
| `generate-cert.sh` | 生成 localhost/127.0.0.1 自签证书（`openssl`，365 天） |
| `start.sh` | 启动 PolicyGuard + 网关，写 PID/日志，等待 `/healthz` |
| `stop.sh` | 按校验过的 PID 停止网关与 PolicyGuard |
| `status.sh` | 校验进程身份（valid）并跑 `no_token=401` / `with_token=404` 与 `/healthz` 探针 |
| `install-service.sh` | 渲染并安装 systemd 单元 `policyguard.service`、`policyguard-gateway.service`（支持 `--user`、`--no-start`、`--dry-run`） |
| `uninstall-service.sh` | 停用并移除两个 systemd 单元 |
| `verify-service.sh` | 检查两个单元 active 并探测 `/healthz` 与 401/404 |
| `selftest.sh` | 静态自检：文件、语法、PID 校验/探针逻辑、单元加固项、无 CRLF |
| `policyguard.service.in` / `policyguard-gateway.service.in` | systemd 单元模板 |
| `lib.sh` | 共享 shell 函数（加载 .env、PID 校验、探活） |
| `.env` | token/端口/路径（`init.sh` 生成，不提交、不打印） |
| `certs/` | `tls.crt`、`tls.key`（600） |
| `logs/` | `policyguard.*.log`、`gateway.*.log`、`gateway_audit.jsonl` |
| `run/` | PID 文件、`run/systemd/`（dry-run 渲染产物） |

## 目录布局

脚本默认按同级目录查找 PolicyGuard 源码：

```
<parent>/
  policy-guard-0.5.7/     # PolicyGuard 系统源码（含 .venv）
  policyguard-agent/      # 本仓库（含 .venv）
```

也可以用 `.env` 的 `PG_ROOT` / `PG_PYTHON` / `PG_AGENT_PYTHON` 显式指定。

## 快速启动（PID 脚本）

先分别在两个项目装好依赖（见各自 README 的 Linux 源码运行章节）：

```sh
bash deploy/linux/init.sh      # 生成 .env（随机 token）和自签证书
bash deploy/linux/start.sh     # 启动 PolicyGuard + 网关
bash deploy/linux/status.sh    # 期望 no_token=401 with_token=404
bash deploy/linux/stop.sh
```

`status.sh` 期望输出：

- `policyguard.pid pid=<n> alive=true valid=true`
- `gateway.pid pid=<n> alive=true valid=true`
- `200 {"status":"ok","version":"0.5.7"}`
- `no_token=401 with_token=404`（探针路由不存在，证明请求带着正确 token 到达了 PolicyGuard）

## 自动启动（systemd）

```sh
sudo bash deploy/linux/install-service.sh            # 安装并启动两个单元
bash deploy/linux/verify-service.sh                  # active + 探针
journalctl -u policyguard -u policyguard-gateway -n 100 --no-pager
sudo bash deploy/linux/uninstall-service.sh          # 停用并移除
```

- 只渲染不安装（无 systemd / 审阅）：`bash deploy/linux/install-service.sh --dry-run`
- 普通用户级：`bash deploy/linux/install-service.sh --user`（需要 `loginctl enable-linger $USER` 才能开机常驻）
- 指定运行用户：`sudo PG_SERVICE_USER=policyguard PG_SERVICE_GROUP=policyguard bash deploy/linux/install-service.sh`
- 单元含 `ProtectHome=true` 与 `ProtectSystem=strict`：建议把项目放在 `/opt/` 下（例如 `/opt/policyguard/...`）；
  如果放在用户主目录，删除单元里的 `ProtectHome=true` 或改 `ReadWritePaths` 后再安装。
- 证书与 `.env` 路径在安装时嵌入单元（`@ENV_FILE@`、`@CERTFILE@`、`@KEYFILE@`）；移动目录后重新执行 `install-service.sh`。

## 配置（deploy/linux/.env）

```ini
PG_PROXY_TOKEN=<48 位十六进制随机 token>
PG_LISTEN_HOST=127.0.0.1
PG_HTTPS_PORT=8443
PG_HTTP_PORT=27080
PG_ALLOW_CIDRS=127.0.0.1/32
POLICY_GUARD_TASK_WORKERS=4
POLICY_GUARD_TASK_TIMEOUT_SECONDS=120
PG_DATA_DIR=/opt/policyguard/policyguard-agent/.pg_linux_data
PG_ROOT=/opt/policyguard/policy-guard-0.5.7
PG_PYTHON=/opt/policyguard/policy-guard-0.5.7/.venv/bin/python
PG_AGENT_PYTHON=/opt/policyguard/policyguard-agent/.venv/bin/python
```

## Agent / MCP 接入

从 `deploy/linux/.env` 读取 token（不要打印/提交），设置：

```sh
export PG_AGENT_BASE_URL="https://127.0.0.1:8443"
export PG_AGENT_TOKEN="<从 .env 读取的 PG_PROXY_TOKEN>"
export PG_AGENT_VERIFY_TLS="false"   # 仅自签测试；生产证书请信任 CA 或设置 PG_AGENT_VERIFY_TLS=true
```

MCP 配置片段见 `examples/mcp.linux.json`（`command` 指向 agent venv 的 `pg-agent`）。

自签证书只适合内网测试；生产请使用组织 CA 证书，或改用 `deploy/prod/` 的 nginx TLS 方案。

## 局域网访问（可选）

默认网关只监听 `127.0.0.1`（最安全）。需要局域网访问时：

1. `.env` 改 `PG_LISTEN_HOST=0.0.0.0`、`PG_ALLOW_CIDRS=10.0.0.0/8,192.168.0.0/16`（按实际网段）。
2. 防火墙放行 8443 且只允许指定网段，例如 `firewalld`：
   `sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.0.0/8 port port=8443 protocol=tcp accept' && sudo firewall-cmd --reload`
   （Ubuntu/Debian 用 `ufw allow from 10.0.0.0/8 to any port 8443 proto tcp`。）
3. 重启服务（`stop.sh` + `start.sh` 或 `systemctl restart policyguard-gateway`）。

## 运维

- 日志：`logs/policyguard.*.log`、`logs/gateway.*.log`、`logs/gateway_audit.jsonl`；systemd 下用 `journalctl`。
- 数据：默认 `policyguard-agent/.pg_linux_data`（`PG_DATA_DIR`），备份整个目录。
- token 轮换：修改 `.env` 的 `PG_PROXY_TOKEN` → `stop.sh` + `start.sh`（或重启两个 unit）；同步更新 agent 环境变量。
- 证书：默认 365 天自签；到期运行 `generate-cert.sh` 后重启网关。
- 端口占用：`ss -ltnp 'sport = :8443'` 或 `ss -ltnp 'sport = :27080'`。

## 限制

- 这是 Python 参考网关，适合小规模/单机；高可用或大流量请用 `deploy/prod/`（nginx/Caddy + systemd/Compose）。
- 单进程网关；不要把它暴露到公网。
- 该方案不改变 PolicyGuard 业务逻辑；加载、拦截效果和合法业务验证仍需人工完成。
