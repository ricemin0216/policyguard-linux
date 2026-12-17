#!/bin/sh
# 停止网关与 PolicyGuard（校验 PID 命令行，避免误杀复用 PID 的其他进程）。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"

stop_service "$SCRIPT_DIR/run/gateway.pid" "policyguard_agent.gateway"
stop_service "$SCRIPT_DIR/run/policyguard.pid" "uvicorn" "app.main:app"
