#!/bin/sh
# 检查 systemd 单元状态并运行 /healthz 与网关 401/404 探针。
# 用法: verify-service.sh [--user]
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
AGENT_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
MODE=system
for arg in "$@"; do
  case "$arg" in
    --user) MODE=user ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) die "未知参数: $arg" ;;
  esac
done
command -v systemctl >/dev/null 2>&1 || die "未找到 systemctl"

load_env "$SCRIPT_DIR/.env"
PG_HTTP_PORT=${PG_HTTP_PORT:-27080}
PG_HTTPS_PORT=${PG_HTTPS_PORT:-8443}
TOKEN=${PG_PROXY_TOKEN:-}
AGENT_PY=$(find_agent_python "$AGENT_ROOT")
[ -n "$AGENT_PY" ] && [ -x "$AGENT_PY" ] || die "未找到 agent Python 解释器"

ok=true
for unit in policyguard.service policyguard-gateway.service; do
  if [ "$MODE" = user ]; then
    state=$(systemctl --user is-active "$unit" 2>/dev/null || true)
  else
    state=$(systemctl is-active "$unit" 2>/dev/null || true)
  fi
  echo "systemd: $unit is-active=$state"
  [ "$state" = active ] || ok=false
done
[ "$ok" = true ] || { echo "unit 未全部 active；见 journalctl -u policyguard -u policyguard-gateway"; exit 1; }

probe_url "$AGENT_PY" "http://127.0.0.1:$PG_HTTP_PORT/healthz"
probe_gateway "$AGENT_PY" "$TOKEN" "https://127.0.0.1:$PG_HTTPS_PORT/api/v1/task/__probe__/status"
echo "Expected: no_token=401 with_token=404 (probe route absent)"
