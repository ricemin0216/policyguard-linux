#!/bin/sh
# 静态自检：不启动服务、不改系统。
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$DIR/lib.sh"
fail=0

check() {
  if [ "$2" = 0 ]; then
    echo "PASS $1"
  else
    echo "FAIL $1 $3"
    fail=$((fail + 1))
  fi
}

for f in lib.sh init.sh start.sh stop.sh status.sh install-service.sh uninstall-service.sh verify-service.sh selftest.sh policy-guard.service.in policy-guard.env.example README.md; do
  [ -f "$DIR/$f" ]
  check "file $f" $? ""
done

for f in lib.sh init.sh start.sh stop.sh status.sh install-service.sh uninstall-service.sh verify-service.sh selftest.sh; do
  sh -n "$DIR/$f" 2>/dev/null
  check "syntax $f" $? ""
done

grep -q 'pid_matches' "$DIR/start.sh"
check "start validates process command line" $? ""
grep -q 'app.main:app' "$DIR/stop.sh"
check "stop checks uvicorn pattern" $? ""
grep -q 'healthz' "$DIR/status.sh"
check "status probes healthz" $? ""
grep -q '/proc/' "$DIR/lib.sh"
check "pid cmdline via /proc with ps fallback" $? ""
grep -q 'ProxyHandler' "$DIR/lib.sh"
check "health probe bypasses system proxy" $? ""
grep -q '^ExecStart=@PYTHON@ -m uvicorn app.main:app' "$DIR/policy-guard.service.in"
check "unit runs uvicorn app.main:app" $? ""
grep -q '^Restart=on-failure' "$DIR/policy-guard.service.in"
check "unit restarts on failure" $? ""
grep -q '^ReadWritePaths=@DATA_DIR@' "$DIR/policy-guard.service.in"
check "unit limits writable paths" $? ""
grep -q 'NoNewPrivileges=true' "$DIR/policy-guard.service.in"
check "unit sets NoNewPrivileges" $? ""

if grep -l "$(printf '\r')" "$DIR"/*.sh "$DIR"/*.in "$DIR"/*.example >/dev/null 2>&1; then
  check "no CRLF line endings" 1
else
  check "no CRLF line endings" 0 ""
fi

if [ "$fail" -gt 0 ]; then
  echo "$fail check(s) failed"
  exit 1
fi
echo "linux selftest passed"
