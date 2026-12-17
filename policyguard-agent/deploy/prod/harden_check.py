"""Static hardening checks for deploy/prod. Exit 1 on any FAIL."""

from __future__ import annotations

import os
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent


def read(name: str) -> str:
    path = BASE / name
    return path.read_text(encoding="utf-8") if path.exists() else ""


def main() -> int:
    checks: list[tuple[str, bool, str]] = []

    nginx = read("nginx.conf.template")
    caddy = read("Caddyfile")
    compose = read("docker-compose.prod.yml")
    service = read("policyguard.service")
    env = read(".env.example")

    checks.append(("nginx TLS", "ssl_protocols" in nginx and "ssl_certificate" in nginx, "TLS 配置"))
    checks.append(("nginx token auth", 'Authorization' in nginx and "pg_auth_ok" in nginx, "Bearer 校验"))
    checks.append(("nginx IP allowlist", "allow 10.0.0.0/8" in nginx and "deny all" in nginx, "IP 白名单"))
    checks.append(("nginx body limit", "client_max_body_size" in nginx, "请求体上限"))
    checks.append(("nginx rate limit", "limit_req_zone" in nginx and "limit_req " in nginx, "限流"))
    checks.append(("nginx strips token", 'proxy_set_header Authorization ""' in nginx, "不向上游透传代理 token"))
    checks.append(("caddy TLS/auth/IP", all(x in caddy for x in ("tls ", "remote_ip", "Authorization", "reverse_proxy")), "Caddy 备用配置"))
    checks.append(("compose proxy only", "8443:8443" in compose and "27080:27080" not in compose and "expose:" in compose, "只暴露 8443"))
    checks.append(("compose token required", "PG_PROXY_TOKEN:?" in compose, "缺少 token 时拒绝启动"))
    checks.append(("systemd no-new-privs", "NoNewPrivileges=true" in service, "systemd 加固"))
    checks.append(("systemd protect", "ProtectSystem=strict" in service and "ReadWritePaths=/var/lib/policyguard" in service, "只写数据目录"))
    checks.append(("env example token", "PG_PROXY_TOKEN=" in env, "环境变量模板"))

    token = os.environ.get("PG_PROXY_TOKEN", "")
    checks.append(("token length", len(token) >= 24 and "replace" not in token.lower(), "令牌至少 24 字符且非占位符"))

    failed = 0
    for name, ok, note in checks:
        print(("PASS" if ok else "FAIL"), name, "-", note)
        if not ok:
            failed += 1
    print(f"\n{len(checks) - failed}/{len(checks)} passed")
    if token and len(token) < 24:
        print("WARN: PG_PROXY_TOKEN 太短")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
