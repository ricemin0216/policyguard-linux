#!/bin/sh
# 启动现有 PolicyGuard 系统（127.0.0.1:27080），不修改其源码。
# 数据保存在 policyguard-agent/.pg_local_data。
# 可用 PG_ROOT 指定 PolicyGuard 源码目录；默认查找同级 policy-guard-0.5.7 或 monitor 目录。
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)
POLICY_GUARD_DATA_DIR=${POLICY_GUARD_DATA_DIR:-$ROOT/.pg_local_data}
export POLICY_GUARD_DATA_DIR

if [ -z "${PG_ROOT:-}" ]; then
  for cand in "$ROOT/../policy-guard-0.5.7" "$ROOT/../monitor"; do
    if [ -d "$cand" ]; then PG_ROOT=$cand; break; fi
  done
fi
[ -n "${PG_ROOT:-}" ] || { echo "[ERROR] PolicyGuard source dir not found; set PG_ROOT" >&2; exit 1; }
PG_ROOT=$(CDPATH= cd -- "$PG_ROOT" && pwd)

PY=
for cand in "$PG_ROOT/.venv/bin/python" "$PG_ROOT/.venv-linux/bin/python" "$PG_ROOT/.venv-macos/bin/python"; do
  if [ -x "$cand" ]; then PY=$cand; break; fi
done
if [ -z "$PY" ]; then
  echo "[ERROR] PolicyGuard venv python not found under $PG_ROOT (.venv/bin/python)" >&2
  exit 1
fi

cd "$PG_ROOT"
echo "PolicyGuard local: http://127.0.0.1:27080"
echo "Data dir: $POLICY_GUARD_DATA_DIR"
echo "Press Ctrl+C to stop."
exec "$PY" -m uvicorn app.main:app --host 127.0.0.1 --port 27080 --log-level warning
