#!/bin/sh
# 启动 PolicyGuard（uvicorn）+ 参考加固网关（HTTPS 8443 -> HTTP 27080），写 PID/日志。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
AGENT_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

if [ ! -f "$SCRIPT_DIR/.env" ] || [ ! -f "$SCRIPT_DIR/certs/tls.crt" ] || [ ! -f "$SCRIPT_DIR/certs/tls.key" ]; then
  sh "$SCRIPT_DIR/init.sh"
fi
load_env "$SCRIPT_DIR/.env"

TOKEN=${PG_PROXY_TOKEN:-}
[ -n "$TOKEN" ] && [ ${#TOKEN} -ge 24 ] || die "PG_PROXY_TOKEN missing or too short (<24) in $SCRIPT_DIR/.env"
PG_LISTEN_HOST=${PG_LISTEN_HOST:-127.0.0.1}
PG_HTTPS_PORT=${PG_HTTPS_PORT:-8443}
PG_HTTP_PORT=${PG_HTTP_PORT:-27080}
PG_ALLOW_CIDRS=${PG_ALLOW_CIDRS:-127.0.0.1/32}
DATA_DIR=${PG_DATA_DIR:-$AGENT_ROOT/.pg_linux_data}
WORKERS=${POLICY_GUARD_TASK_WORKERS:-4}
TASK_TIMEOUT=${POLICY_GUARD_TASK_TIMEOUT_SECONDS:-120}

PG_ROOT=${PG_ROOT:-}
if [ -z "$PG_ROOT" ] || [ ! -d "$PG_ROOT" ]; then
  for cand in "$AGENT_ROOT/../policy-guard-0.5.7" "$AGENT_ROOT/../monitor"; do
    if [ -d "$cand" ]; then PG_ROOT=$(CDPATH= cd -- "$cand" && pwd); break; fi
  done
fi
[ -n "$PG_ROOT" ] && [ -d "$PG_ROOT" ] || die "未找到 PolicyGuard 源码目录；请在 .env 设置 PG_ROOT"
PG_PY=$(find_system_python "$PG_ROOT")
[ -n "$PG_PY" ] && [ -x "$PG_PY" ] || die "未找到 PolicyGuard venv 解释器（$PG_ROOT/.venv/bin/python）；请先安装系统依赖或设置 PG_PYTHON"
AGENT_PY=$(find_agent_python "$AGENT_ROOT")
[ -n "$AGENT_PY" ] && [ -x "$AGENT_PY" ] || die "未找到 agent Python 解释器（$AGENT_ROOT/.venv/bin/python）；请先 pip install -e ."

RUN_DIR="$SCRIPT_DIR/run"
LOG_DIR="$SCRIPT_DIR/logs"
mkdir -p "$RUN_DIR" "$LOG_DIR" "$DATA_DIR"

# ---------------------------------------------------------------- PolicyGuard
PG_PID_FILE="$RUN_DIR/policyguard.pid"
pg_pid=$(read_pid "$PG_PID_FILE")
if [ -n "$pg_pid" ] && pid_matches "$pg_pid" "uvicorn" "app.main:app"; then
  echo "PolicyGuard already running: pid=$pg_pid 127.0.0.1:$PG_HTTP_PORT"
else
  rm -f "$PG_PID_FILE"
  (
    cd "$PG_ROOT"
    POLICY_GUARD_DATA_DIR="$DATA_DIR" \
    POLICY_GUARD_TASK_WORKERS="$WORKERS" \
    POLICY_GUARD_TASK_TIMEOUT_SECONDS="$TASK_TIMEOUT" \
    nohup "$PG_PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$PG_HTTP_PORT" --log-level warning \
      >> "$LOG_DIR/policyguard.out.log" 2>> "$LOG_DIR/policyguard.err.log" &
    echo $! > "$PG_PID_FILE"
  )
  echo "PolicyGuard started: 127.0.0.1:$PG_HTTP_PORT (pid $(read_pid "$PG_PID_FILE"))"
fi

# -------------------------------------------------------------------- Gateway
GW_PID_FILE="$RUN_DIR/gateway.pid"
gw_pid=$(read_pid "$GW_PID_FILE")
if [ -n "$gw_pid" ] && pid_matches "$gw_pid" "policyguard_agent.gateway"; then
  echo "Gateway already running: pid=$gw_pid https://$PG_LISTEN_HOST:$PG_HTTPS_PORT"
else
  rm -f "$GW_PID_FILE"
  OLD_IFS=$IFS
  IFS=','
  set --
  for cidr in $PG_ALLOW_CIDRS; do
    cidr=$(printf '%s' "$cidr" | tr -d ' \t')
    if [ -n "$cidr" ]; then set -- "$@" --allow "$cidr"; fi
  done
  IFS=$OLD_IFS
  (
    cd "$AGENT_ROOT"
    PG_PROXY_TOKEN="$TOKEN" \
    nohup "$AGENT_PY" -m policyguard_agent.gateway \
      --upstream "http://127.0.0.1:$PG_HTTP_PORT" \
      --listen-host "$PG_LISTEN_HOST" \
      --listen-port "$PG_HTTPS_PORT" \
      --certfile "$SCRIPT_DIR/certs/tls.crt" \
      --keyfile "$SCRIPT_DIR/certs/tls.key" \
      --audit "$LOG_DIR/gateway_audit.jsonl" \
      "$@" >> "$LOG_DIR/gateway.out.log" 2>> "$LOG_DIR/gateway.err.log" &
    echo $! > "$GW_PID_FILE"
  )
  echo "Gateway started: https://$PG_LISTEN_HOST:$PG_HTTPS_PORT -> 127.0.0.1:$PG_HTTP_PORT (pid $(read_pid "$GW_PID_FILE"))"
fi

# ------------------------------------------------------------------ readiness
i=0
ready=0
while [ "$i" -lt 40 ]; do
  if probe_url "$AGENT_PY" "http://127.0.0.1:$PG_HTTP_PORT/healthz" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.5 2>/dev/null || sleep 1
  i=$((i + 1))
done
if [ "$ready" = 1 ]; then
  echo "PolicyGuard health OK: http://127.0.0.1:$PG_HTTP_PORT/healthz"
else
  echo "警告：20 秒内 PolicyGuard /healthz 未就绪，请查看 $LOG_DIR/policyguard.err.log" >&2
fi
echo "Data dir: $DATA_DIR"
echo "Token is stored in $SCRIPT_DIR/.env (not displayed)."
echo "Run status.sh to verify, stop.sh to stop."
