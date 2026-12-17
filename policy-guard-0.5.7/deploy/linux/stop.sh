#!/bin/sh
# 停止 start.sh 启动的 PolicyGuard 进程（校验命令行，不误杀复用 PID 的其他进程）。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"
PID_FILE="$SCRIPT_DIR/run/policyguard.pid"

pid=$(read_pid "$PID_FILE")
if [ -z "$pid" ]; then
  echo "PolicyGuard 未运行（无有效 PID 文件）"
  rm -f "$PID_FILE"
  exit 0
fi
if ! kill -0 "$pid" 2>/dev/null; then
  echo "PolicyGuard PID $pid 已不存在，清理 PID 文件"
  rm -f "$PID_FILE"
  exit 0
fi
if ! pid_matches "$pid" "uvicorn" "app.main:app"; then
  echo "跳过：PID $pid 不是 PolicyGuard 进程，仅清理 PID 文件"
  rm -f "$PID_FILE"
  exit 0
fi

kill "$pid" 2>/dev/null || true
i=0
while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 10 ]; do
  sleep 0.5 2>/dev/null || sleep 1
  i=$((i + 1))
done
if kill -0 "$pid" 2>/dev/null; then
  kill -9 "$pid" 2>/dev/null || true
  echo "PolicyGuard killed -9: pid=$pid"
else
  echo "PolicyGuard stopped: pid=$pid"
fi
rm -f "$PID_FILE"
