#!/bin/sh
# 渲染并安装 systemd 单元 policy-guard.service。
# 用法: install-service.sh [--user] [--no-start] [--dry-run]
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
APP_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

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
PG_LISTEN_HOST=${PG_LISTEN_HOST:-127.0.0.1}
PG_PORT=${PG_PORT:-27080}
POLICY_GUARD_DATA_DIR=${POLICY_GUARD_DATA_DIR:-$SCRIPT_DIR/data}
PY=$(find_python "$APP_ROOT")
[ -n "$PY" ] || die "未找到 Python 解释器；请先创建 .venv 或设置 PG_PYTHON"
case "$PY" in
  /*) ;;
  *) PY=$(CDPATH= cd -- "$(dirname -- "$PY")" && pwd)/$(basename -- "$PY") ;;
esac

SERVICE_USER=${PG_SERVICE_USER:-$(id -un)}
SERVICE_GROUP=${PG_SERVICE_GROUP:-$(id -gn "$SERVICE_USER" 2>/dev/null || id -gn)}
ENV_FILE="$SCRIPT_DIR/.env"
mkdir -p "$POLICY_GUARD_DATA_DIR"

UNIT_SRC="$SCRIPT_DIR/policy-guard.service.in"
if [ "$DRY_RUN" = 1 ]; then
  OUT_DIR="$SCRIPT_DIR/run/systemd"
  mkdir -p "$OUT_DIR"
  UNIT_DST="$OUT_DIR/policy-guard.service"
else
  if [ "$MODE" = user ]; then
    UNIT_DST="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/policy-guard.service"
    OUT_DIR=$(dirname -- "$UNIT_DST")
  else
    UNIT_DST="/etc/systemd/system/policy-guard.service"
    OUT_DIR=$(dirname -- "$UNIT_DST")
  fi
  command -v systemctl >/dev/null 2>&1 || die "未找到 systemctl；可用 --dry-run 仅渲染单元文件"
  mkdir -p "$OUT_DIR"
fi

sed \
  -e "s|@PG_USER@|$SERVICE_USER|g" \
  -e "s|@PG_GROUP@|$SERVICE_GROUP|g" \
  -e "s|@APP_ROOT@|$APP_ROOT|g" \
  -e "s|@ENV_FILE@|$ENV_FILE|g" \
  -e "s|@PYTHON@|$PY|g" \
  -e "s|@LISTEN_HOST@|$PG_LISTEN_HOST|g" \
  -e "s|@PORT@|$PG_PORT|g" \
  -e "s|@DATA_DIR@|$POLICY_GUARD_DATA_DIR|g" \
  "$UNIT_SRC" > "$UNIT_DST"

if [ "$MODE" = user ]; then
  # 用户级单元不使用 User=/Group=（由登录用户身份运行）。
  grep -vE '^(User|Group)=' "$UNIT_DST" > "$UNIT_DST.tmp" && mv "$UNIT_DST.tmp" "$UNIT_DST"
fi
echo "unit written: $UNIT_DST"

if [ "$DRY_RUN" = 1 ]; then
  echo "dry-run：未调用 systemctl，未修改系统。"
  exit 0
fi

if [ "$MODE" = user ]; then
  systemctl --user daemon-reload
  if [ "$START" = 1 ]; then
    systemctl --user enable --now policy-guard.service
    systemctl --user --no-pager status policy-guard.service || true
  fi
else
  systemctl daemon-reload
  if [ "$START" = 1 ]; then
    systemctl enable --now policy-guard.service
    systemctl --no-pager status policy-guard.service || true
  fi
fi
echo "完成：/healthz 验收请运行 bash deploy/linux/verify-service.sh$([ "$MODE" = user ] && echo ' --user')"
