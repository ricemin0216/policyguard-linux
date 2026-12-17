#!/bin/sh
# 创建 deploy/linux 运行目录与默认 .env（不覆盖已有文件）。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib.sh"

mkdir -p "$SCRIPT_DIR/run" "$SCRIPT_DIR/logs" "$SCRIPT_DIR/data"
chmod 700 "$SCRIPT_DIR/run" "$SCRIPT_DIR/logs" "$SCRIPT_DIR/data" 2>/dev/null || true

if [ ! -f "$SCRIPT_DIR/.env" ]; then
  DATA_DIR="$SCRIPT_DIR/data"
  sed "s|@DATA_DIR@|$DATA_DIR|g" "$SCRIPT_DIR/policy-guard.env.example" > "$SCRIPT_DIR/.env"
  chmod 600 "$SCRIPT_DIR/.env"
  echo "created $SCRIPT_DIR/.env"
fi

echo "init done: $SCRIPT_DIR"
echo "data dir: $SCRIPT_DIR/data"
