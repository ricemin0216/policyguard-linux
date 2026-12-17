#!/bin/sh
# 渲染并安装 systemd 单元：policyguard.service + policyguard-gateway.service。
# 用法: install-service.sh [--user] [--no-start] [--dry-run]
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
AGENT_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

MODE=system
START=1
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --user) MODE=user ;;
    --no-start) START=0 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) die "未知参数: $arg" ;;
  esac
done

[ -f "$SCRIPT_DIR/.env" ] || sh "$SCRIPT_DIR/init.sh" >/dev/null
load_env "$SCRIPT_DIR/.env"

TOKEN=${PG_PROXY_TOKEN:-}
[ -n "$TOKEN" ] || die "PG_PROXY_TOKEN missing in $SCRIPT_DIR/.env"
PG_LISTEN_HOST=${PG_LISTEN_HOST:-127.0.0.1}
PG_HTTPS_PORT=${PG_HTTPS_PORT:-8443}
PG_HTTP_PORT=${PG_HTTP_PORT:-27080}
PG_ALLOW_CIDRS=${PG_ALLOW_CIDRS:-127.0.0.1/32}
DATA_DIR=${PG_DATA_DIR:-$AGENT_ROOT/.pg_linux_data}

PG_ROOT=${PG_ROOT:-}
if [ -z "$PG_ROOT" ] || [ ! -d "$PG_ROOT" ]; then
  for cand in "$AGENT_ROOT/../policy-guard-0.5.7" "$AGENT_ROOT/../monitor"; do
    if [ -d "$cand" ]; then PG_ROOT=$(CDPATH= cd -- "$cand" && pwd); break; fi
  done
fi
[ -n "$PG_ROOT" ] && [ -d "$PG_ROOT" ] || die "未找到 PolicyGuard 源码目录；请在 .env 设置 PG_ROOT"

PG_PY=$(find_system_python "$PG_ROOT")
[ -n "$PG_PY" ] && [ -x "$PG_PY" ] || die "未找到 PolicyGuard venv 解释器（$PG_ROOT/.venv/bin/python）"
AGENT_PY=$(find_agent_python "$AGENT_ROOT")
[ -n "$AGENT_PY" ] && [ -x "$AGENT_PY" ] || die "未找到 agent Python 解释器（$AGENT_ROOT/.venv/bin/python）"

abs_python() {
  case "$1" in
    /*) printf '%s' "$1" ;;
    *) printf '%s/%s' "$(CDPATH= cd -- "$(dirname -- "$1")" && pwd)" "$(basename -- "$1")" ;;
  esac
}
PG_PY=$(abs_python "$PG_PY")
AGENT_PY=$(abs_python "$AGENT_PY")

ALLOW_ARGS=""
OLD_IFS=$IFS
IFS=','
for cidr in $PG_ALLOW_CIDRS; do
  cidr=$(printf '%s' "$cidr" | tr -d ' \t')
  if [ -n "$cidr" ]; then ALLOW_ARGS="$ALLOW_ARGS --allow $cidr"; fi
done
IFS=$OLD_IFS

SERVICE_USER=${PG_SERVICE_USER:-$(id -un)}
SERVICE_GROUP=${PG_SERVICE_GROUP:-$(id -gn "$SERVICE_USER" 2>/dev/null || id -gn)}
ENV_FILE="$SCRIPT_DIR/.env"
CERTFILE="$SCRIPT_DIR/certs/tls.crt"
KEYFILE="$SCRIPT_DIR/certs/tls.key"
LOG_DIR="$SCRIPT_DIR/logs"
AUDIT="$LOG_DIR/gateway_audit.jsonl"
mkdir -p "$DATA_DIR" "$LOG_DIR"

if [ "$DRY_RUN" = 1 ]; then
  OUT_DIR="$SCRIPT_DIR/run/systemd"
else
  if [ "$MODE" = user ]; then
    OUT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  else
    OUT_DIR="/etc/systemd/system"
  fi
  command -v systemctl >/dev/null 2>&1 || die "未找到 systemctl；可用 --dry-run 仅渲染单元文件"
fi
mkdir -p "$OUT_DIR"

render_unit() {
  src=$1
  dst=$2
  sed \
    -e "s|@PG_USER@|$SERVICE_USER|g" \
    -e "s|@PG_GROUP@|$SERVICE_GROUP|g" \
    -e "s|@PG_ROOT@|$PG_ROOT|g" \
    -e "s|@AGENT_ROOT@|$AGENT_ROOT|g" \
    -e "s|@ENV_FILE@|$ENV_FILE|g" \
    -e "s|@PG_PYTHON@|$PG_PY|g" \
    -e "s|@AGENT_PYTHON@|$AGENT_PY|g" \
    -e "s|@HTTP_PORT@|$PG_HTTP_PORT|g" \
    -e "s|@HTTPS_PORT@|$PG_HTTPS_PORT|g" \
    -e "s|@LISTEN_HOST@|$PG_LISTEN_HOST|g" \
    -e "s|@DATA_DIR@|$DATA_DIR|g" \
    -e "s|@LOG_DIR@|$LOG_DIR|g" \
    -e "s|@CERTFILE@|$CERTFILE|g" \
    -e "s|@KEYFILE@|$KEYFILE|g" \
    -e "s|@AUDIT@|$AUDIT|g" \
    -e "s|@ALLOW_ARGS@|$ALLOW_ARGS|g" \
    "$src" > "$dst"
  if [ "$MODE" = user ]; then
    # 用户级单元不使用 User=/Group=（由登录用户身份运行）。
    grep -vE '^(User|Group)=' "$dst" > "$dst.tmp" && mv "$dst.tmp" "$dst"
  fi
}

render_unit "$SCRIPT_DIR/policyguard.service.in" "$OUT_DIR/policyguard.service"
render_unit "$SCRIPT_DIR/policyguard-gateway.service.in" "$OUT_DIR/policyguard-gateway.service"
echo "units written: $OUT_DIR/policyguard.service $OUT_DIR/policyguard-gateway.service"

if [ "$DRY_RUN" = 1 ]; then
  echo "dry-run：未调用 systemctl，未修改系统。"
  exit 0
fi

if [ "$MODE" = user ]; then
  systemctl --user daemon-reload
  if [ "$START" = 1 ]; then
    systemctl --user enable --now policyguard.service policyguard-gateway.service
    systemctl --user --no-pager status policyguard.service policyguard-gateway.service || true
  fi
else
  systemctl daemon-reload
  if [ "$START" = 1 ]; then
    systemctl enable --now policyguard.service policyguard-gateway.service
    systemctl --no-pager status policyguard.service policyguard-gateway.service || true
  fi
fi
echo "完成：/healthz 验收请运行 bash deploy/linux/verify-service.sh$([ "$MODE" = user ] && echo ' --user')"
