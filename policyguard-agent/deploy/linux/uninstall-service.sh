#!/bin/sh
# 停用并移除 systemd 单元 policyguard.service 与 policyguard-gateway.service。
# 用法: uninstall-service.sh [--user]
set -eu
MODE=system
for arg in "$@"; do
  case "$arg" in
    --user) MODE=user ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "ERROR: 未知参数: $arg" >&2; exit 1 ;;
  esac
done
if [ "$MODE" = user ]; then
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
else
  UNIT_DIR=/etc/systemd/system
fi
if command -v systemctl >/dev/null 2>&1; then
  if [ "$MODE" = user ]; then
    systemctl --user disable --now policyguard-gateway.service policyguard.service 2>/dev/null || true
  else
    systemctl disable --now policyguard-gateway.service policyguard.service 2>/dev/null || true
  fi
fi
rm -f "$UNIT_DIR/policyguard-gateway.service" "$UNIT_DIR/policyguard.service"
if command -v systemctl >/dev/null 2>&1; then
  if [ "$MODE" = user ]; then
    systemctl --user daemon-reload 2>/dev/null || true
  else
    systemctl daemon-reload 2>/dev/null || true
  fi
fi
echo "policyguard.service + policyguard-gateway.service removed ($MODE)"
