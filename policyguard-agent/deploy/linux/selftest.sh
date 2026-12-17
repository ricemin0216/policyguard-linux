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

for f in lib.sh init.sh generate-cert.sh start.sh stop.sh status.sh install-service.sh uninstall-service.sh verify-service.sh selftest.sh policyguard.service.in policyguard-gateway.service.in README.md; do
  [ -f "$DIR/$f" ]
  check "file $f" $? ""
done

for f in lib.sh init.sh generate-cert.sh start.sh stop.sh status.sh install-service.sh uninstall-service.sh verify-service.sh selftest.sh; do
  sh -n "$DIR/$f" 2>/dev/null
  check "syntax $f" $? ""
done

grep -q 'pid_matches' "$DIR/start.sh"
check "start validates process command line" $? ""
grep -q 'app.main:app' "$DIR/start.sh"
check "start checks uvicorn app pattern" $? ""
grep -q 'policyguard_agent.gateway' "$DIR/start.sh"
check "start checks gateway pattern" $? ""
grep -q 'stop_service.*gateway.pid.*policyguard_agent.gateway' "$DIR/stop.sh"
check "stop stops gateway by validated PID" $? ""
grep -q 'stop_service.*policyguard.pid.*app.main:app' "$DIR/stop.sh"
check "stop stops policyguard by validated PID" $? ""
grep -q 'valid=' "$DIR/status.sh"
check "status reports valid flag" $? ""
grep -q 'probe_gateway' "$DIR/status.sh"
check "status runs 401/404 gateway probe" $? ""
grep -q '/proc/' "$DIR/lib.sh"
check "pid cmdline via /proc with ps fallback" $? ""
grep -q 'ProxyHandler' "$DIR/lib.sh"
check "probes bypass system proxy" $? ""
grep -q 'PG_PROXY_TOKEN' "$DIR/init.sh"
check "init generates token into .env" $? ""
grep -q 'PG_PROXY_TOKEN' "$DIR/start.sh"
check "start requires proxy token" $? ""
grep -q '^Restart=on-failure' "$DIR/policyguard.service.in"
check "policyguard unit restarts on failure" $? ""
grep -q '^Restart=on-failure' "$DIR/policyguard-gateway.service.in"
check "gateway unit restarts on failure" $? ""
grep -q 'NoNewPrivileges=true' "$DIR/policyguard-gateway.service.in"
check "gateway unit sets NoNewPrivileges" $? ""
grep -q 'ReadWritePaths=@LOG_DIR@' "$DIR/policyguard-gateway.service.in"
check "gateway unit limits writable paths" $? ""

if grep -l "$(printf '\r')" "$DIR"/*.sh "$DIR"/*.in >/dev/null 2>&1; then
  check "no CRLF line endings" 1
else
  check "no CRLF line endings" 0 ""
fi

if [ "$fail" -gt 0 ]; then
  echo "$fail check(s) failed"
  exit 1
fi
echo "linux selftest passed"
