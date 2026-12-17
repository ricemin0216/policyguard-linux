#!/bin/sh
# 检查 systemd 单元状态并探测 /healthz。
# 用法: verify-service.sh [--user]
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
APP_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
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
PG_PORT=${PG_PORT:-27080}
PY=$(find_python "$APP_ROOT")

if [ "$MODE" = user ]; then
  state=$(systemctl --user is-active policy-guard.service 2>/dev/null || true)
else
  state=$(systemctl is-active policy-guard.service 2>/dev/null || true)
fi
echo "systemd: policy-guard.service is-active=$state"
[ "$state" = active ] || { echo "service is not active; see journalctl -u policy-guard"; exit 1; }
[ -n "$PY" ] || die "未找到 Python 解释器"
probe_url "$PY" "http://127.0.0.1:$PG_PORT/healthz"
