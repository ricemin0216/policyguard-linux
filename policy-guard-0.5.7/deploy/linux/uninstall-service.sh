#!/bin/sh
# 停用并移除 systemd 单元 policy-guard.service。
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
if command -v systemctl >/dev/null 2>&1; then
  if [ "$MODE" = user ]; then
    systemctl --user disable --now policy-guard.service 2>/dev/null || true
    rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/policy-guard.service"
    systemctl --user daemon-reload 2>/dev/null || true
  else
    systemctl disable --now policy-guard.service 2>/dev/null || true
    rm -f /etc/systemd/system/policy-guard.service
    systemctl daemon-reload 2>/dev/null || true
  fi
else
  if [ "$MODE" = user ]; then
    rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/policy-guard.service"
  else
    rm -f /etc/systemd/system/policy-guard.service
  fi
  echo "未找到 systemctl，仅移除单元文件"
fi
echo "policy-guard.service removed ($MODE)"
