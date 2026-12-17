#!/bin/sh
# 校验两个进程身份（valid）并跑 401/404 网关探针与 /healthz 探针。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
AGENT_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

load_env "$SCRIPT_DIR/.env"
PG_HTTPS_PORT=${PG_HTTPS_PORT:-8443}
PG_HTTP_PORT=${PG_HTTP_PORT:-27080}
TOKEN=${PG_PROXY_TOKEN:-}
AGENT_PY=$(find_agent_python "$AGENT_ROOT")

all_ok=true
for spec in "gateway.pid:policyguard_agent.gateway" "policyguard.pid:uvicorn|app.main:app"; do
  name=${spec%%:*}
  pattern=${spec#*:}
  pid=$(read_pid "$SCRIPT_DIR/run/$name")
  if [ -z "$pid" ]; then
    echo "$name pid=missing valid=False"
    all_ok=false
    continue
  fi
  if kill -0 "$pid" 2>/dev/null; then alive=true; else alive=false; fi
  case "$pattern" in
    "uvicorn|app.main:app")
      if pid_matches "$pid" "uvicorn" "app.main:app"; then valid=true; else valid=false; fi
      ;;
    *)
      if pid_matches "$pid" "$pattern"; then valid=true; else valid=false; fi
      ;;
  esac
  echo "$name pid=$pid alive=$alive valid=$valid"
  [ "$valid" = true ] || all_ok=false
done

if [ "$all_ok" != true ]; then
  echo "Services are not running correctly; run start.sh first."
  exit 1
fi
[ -n "$AGENT_PY" ] && [ -x "$AGENT_PY" ] || die "未找到 agent Python 解释器"

probe_url "$AGENT_PY" "http://127.0.0.1:$PG_HTTP_PORT/healthz" || true
probe_gateway "$AGENT_PY" "$TOKEN" "https://127.0.0.1:$PG_HTTPS_PORT/api/v1/task/__probe__/status" || true
echo "Expected: no_token=401 with_token=404 (probe route absent)"
