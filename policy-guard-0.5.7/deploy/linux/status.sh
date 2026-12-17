#!/bin/sh
# 校验 PolicyGuard 进程身份（valid）并探测 /healthz。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
APP_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

load_env "$SCRIPT_DIR/.env"
PG_PORT=${PG_PORT:-27080}
PY=$(find_python "$APP_ROOT")

pid=$(read_pid "$SCRIPT_DIR/run/policyguard.pid")
valid=false
if [ -z "$pid" ]; then
  echo "policyguard.pid pid=missing valid=False"
  echo "服务未正确运行；先执行 deploy/linux/start.sh"
  exit 1
fi
if kill -0 "$pid" 2>/dev/null; then alive=true; else alive=false; fi
if pid_matches "$pid" "uvicorn" "app.main:app"; then valid=true; fi
echo "policyguard.pid pid=$pid alive=$alive valid=$valid"
if [ "$valid" != true ]; then
  echo "服务未正确运行；先执行 deploy/linux/start.sh"
  exit 1
fi
[ -n "$PY" ] || die "未找到 Python 解释器"
probe_url "$PY" "http://127.0.0.1:$PG_PORT/healthz" || true
