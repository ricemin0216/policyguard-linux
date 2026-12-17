#!/bin/sh
# 后台启动 PolicyGuard（uvicorn），写 PID/日志并等待 /healthz 就绪。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
APP_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
RUN_DIR="$SCRIPT_DIR/run"
LOG_DIR="$SCRIPT_DIR/logs"
PID_FILE="$RUN_DIR/policyguard.pid"

load_env "$SCRIPT_DIR/.env"
PG_LISTEN_HOST=${PG_LISTEN_HOST:-127.0.0.1}
PG_PORT=${PG_PORT:-27080}
POLICY_GUARD_DATA_DIR=${POLICY_GUARD_DATA_DIR:-$SCRIPT_DIR/data}
export POLICY_GUARD_DATA_DIR
export POLICY_GUARD_TASK_WORKERS=${POLICY_GUARD_TASK_WORKERS:-4}
export POLICY_GUARD_TASK_TIMEOUT_SECONDS=${POLICY_GUARD_TASK_TIMEOUT_SECONDS:-120}

PY=$(find_python "$APP_ROOT")
[ -n "$PY" ] || die "未找到 Python 解释器；请先创建 .venv 或设置 PG_PYTHON"
[ -x "$PY" ] || die "Python 解释器不可执行: $PY"

mkdir -p "$RUN_DIR" "$LOG_DIR" "$POLICY_GUARD_DATA_DIR"

existing=$(read_pid "$PID_FILE")
if [ -n "$existing" ] && pid_matches "$existing" "uvicorn" "app.main:app"; then
  echo "PolicyGuard 已在运行: pid=$existing http://$PG_LISTEN_HOST:$PG_PORT/"
  exit 0
fi
rm -f "$PID_FILE"

cd "$APP_ROOT"
nohup "$PY" -m uvicorn app.main:app --host "$PG_LISTEN_HOST" --port "$PG_PORT" --log-level warning \
  >> "$LOG_DIR/policyguard.out.log" 2>> "$LOG_DIR/policyguard.err.log" &
pid=$!
printf '%s\n' "$pid" > "$PID_FILE"
echo "PolicyGuard started: pid=$pid http://$PG_LISTEN_HOST:$PG_PORT/"

i=0
while [ "$i" -lt 40 ]; do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "PolicyGuard 进程已退出，最近错误日志：" >&2
    tail -n 20 "$LOG_DIR/policyguard.err.log" >&2 || true
    rm -f "$PID_FILE"
    exit 1
  fi
  if probe_url "$PY" "http://127.0.0.1:$PG_PORT/healthz" >/dev/null 2>&1; then
    echo "Health check OK: http://127.0.0.1:$PG_PORT/healthz"
    exit 0
  fi
  sleep 0.5 2>/dev/null || sleep 1
  i=$((i + 1))
done
echo "警告：20 秒内 /healthz 未就绪，请查看 $LOG_DIR/policyguard.err.log" >&2
exit 1
