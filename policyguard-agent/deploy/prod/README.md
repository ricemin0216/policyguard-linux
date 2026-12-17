# PolicyGuard 生产加固部署

目标：只暴露一个 TLS 入口，五个对接接口在应用内仍是“受信内网免登录”，由反代补 Bearer Token、IP 白名单、限流、体积上限和审计。

```
Agent/Harness ── HTTPS 8443 ──> nginx/Caddy ── HTTP 27080（仅容器网络/回环）──> PolicyGuard
                                   │
                                   └─ token / IP allowlist / rate limit / body limit / JSON access log
```

## 文件

| 文件 | 作用 |
| --- | --- |
| `nginx.conf.template` | 主方案：TLS、Bearer、IP 白名单、限流、体积上限、审计日志 |
| `Caddyfile` | 备用方案，Caddy 2.7+ |
| `docker-compose.prod.yml` | 只发布 8443；27080 不映射到宿主机 |
| `policyguard.service` | 非 Docker 的 systemd 单元（仅监听 127.0.0.1） |
| `.env.example` | 环境变量模板 |
| `harden_check.py` | 静态加固检查 |
| `certs/` | 放 `tls.crt` / `tls.key` |

## 快速启动（Docker）

```bash
cd policyguard-agent/deploy/prod
cp .env.example .env
# 生成 token，写入 .env 的 PG_PROXY_TOKEN
openssl rand -hex 32
# 放证书到 certs/tls.crt、certs/tls.key（或先用自签测试）
docker compose -f docker-compose.prod.yml up -d --build
```

验证：

```bash
TOKEN=$(grep '^PG_PROXY_TOKEN=' .env | cut -d= -f2)
# 无 token：401
curl -k -i https://127.0.0.1:8443/api/v1/task/__probe__/status
# 有 token：404 是预期（探针路由不存在，证明请求已到 PolicyGuard）
curl -k -i -H "Authorization: Bearer $TOKEN" https://127.0.0.1:8443/api/v1/task/__probe__/status
```

`27080` 不应出现在宿主机端口列表；`docker compose ps` 只看到 `8443`。

## 非 Docker（systemd）

```bash
sudo useradd --system --home /opt/policyguard --shell /usr/sbin/nologin policyguard
sudo mkdir -p /var/lib/policyguard /etc/policyguard
sudo cp policyguard.service /etc/systemd/system/
sudo cp .env.example /etc/policyguard/policyguard.env   # 修改 token/数据目录
sudo systemctl daemon-reload && sudo systemctl enable --now policyguard
```

Nginx 单独用 `nginx.conf.template` 生成 `nginx.conf`，`PG_UPSTREAM=http://127.0.0.1:27080`。

## Caddy 备用

```bash
export PG_PROXY_TOKEN=...
export PG_UPSTREAM=http://127.0.0.1:27080
caddy run --config Caddyfile
```

Caddy 负责 TLS；IP 白名单、token、反代已在 Caddyfile 中。请求体上限用 nginx 方案更直接。

## Agent / MCP 接入

```bash
export PG_AGENT_BASE_URL=https://policyguard.example.com:8443
export PG_AGENT_TOKEN=<同一个代理 token>
```

Qoder/Codex 的 MCP 配置把 `PG_AGENT_BASE_URL` 指到 8443，`PG_AGENT_TOKEN` 用系统环境变量/App 界面填入；不要把 token 写进 JSON 或仓库。

## 加固检查

```bash
export PG_PROXY_TOKEN=$(openssl rand -hex 32)
python harden_check.py
```

全部 PASS 后再上线；任一 FAIL 不要发布。

## 运维

- **轮换 token**：更新 `.env` 后 `docker compose up -d proxy`；同步更新 agent 环境变量。旧 token 立即失效。
- **证书**：到期前 30 天替换 `certs/tls.crt`/`tls.key` 并 reload proxy。
- **日志**：nginx JSON 访问日志在 `nginx-logs` 卷；默认不记录 Authorization。
- **备份**：备份 `policyguard-data` 卷（SQLite + sources + tasks）和 `/var/lib/policyguard`。
- **回滚**：保留上一版镜像 tag 和 `.env`；回滚只换 image/token，不动数据卷。
- **监控**：探针 `GET /api/v1/task/__probe__/status` 期望 404；401/403 突增检查 token/IP 配置。

## 安全边界

- 不要把 27080 直接发布到宿主机或公网。
- 五个对接接口在应用内仍免登录，反代是唯一鉴权层；变更反代必须同步回归。
- 反代会剥离上游 `Authorization`，避免代理 token 泄漏给应用。
- 该加固不改变 PolicyGuard 业务逻辑；生产加载、拦截效果和合法业务验证仍需人工完成。
