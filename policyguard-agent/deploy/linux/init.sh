#!/bin/sh
# 生成 deploy/linux/.env（随机 token）与自签证书；不覆盖已有 .env / 证书。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
AGENT_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

mkdir -p "$SCRIPT_DIR/certs" "$SCRIPT_DIR/run" "$SCRIPT_DIR/logs"
chmod 700 "$SCRIPT_DIR/certs" "$SCRIPT_DIR/run" "$SCRIPT_DIR/logs" 2>/dev/null || true

detect_pg_root() {
  if [ -n "${PG_ROOT:-}" ] && [ -d "$PG_ROOT" ]; then
    (CDPATH= cd -- "$PG_ROOT" && pwd)
    return 0
  fi
  for cand in "$AGENT_ROOT/../policy-guard-0.5.7" "$AGENT_ROOT/../monitor"; do
    if [ -d "$cand" ]; then
      (CDPATH= cd -- "$cand" && pwd)
      return 0
    fi
  done
  return 0
}

if [ ! -f "$SCRIPT_DIR/.env" ]; then
  pg_root=$(detect_pg_root)
  [ -n "$pg_root" ] || pg_root="$AGENT_ROOT/../policy-guard-0.5.7"
  sys_py=$(find_system_python "$pg_root")
  agent_py=$(find_agent_python "$AGENT_ROOT")
  if command -v python3 >/dev/null 2>&1; then
    token=$(python3 -c "import secrets; print(secrets.token_hex(24))")
  elif command -v openssl >/dev/null 2>&1; then
    token=$(openssl rand -hex 24)
  else
    token=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
  fi
  umask 077
  cat > "$SCRIPT_DIR/.env" <<EOF
PG_PROXY_TOKEN=$token
PG_LISTEN_HOST=127.0.0.1
PG_HTTPS_PORT=8443
PG_HTTP_PORT=27080
PG_ALLOW_CIDRS=127.0.0.1/32
POLICY_GUARD_TASK_WORKERS=4
POLICY_GUARD_TASK_TIMEOUT_SECONDS=120
PG_DATA_DIR=$AGENT_ROOT/.pg_linux_data
PG_ROOT=$pg_root
PG_PYTHON=$sys_py
PG_AGENT_PYTHON=$agent_py
EOF
  chmod 600 "$SCRIPT_DIR/.env"
  echo "created .env with a random token (not displayed)"
fi

if [ ! -f "$SCRIPT_DIR/certs/tls.crt" ] || [ ! -f "$SCRIPT_DIR/certs/tls.key" ]; then
  sh "$SCRIPT_DIR/generate-cert.sh"
fi

echo "init done: $SCRIPT_DIR"
