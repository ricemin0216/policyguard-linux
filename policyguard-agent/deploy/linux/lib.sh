# Shared POSIX shell helpers for policyguard-agent deploy/linux scripts (sourced, not executed).

die() {
  echo "ERROR: $*" >&2
  exit 1
}

# load_env FILE: export KEY=VALUE lines; skip comments/blank lines and strip CR.
load_env() {
  [ -f "$1" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line=$(printf '%s' "$line" | tr -d '\r')
    case "$line" in
      ''|\#*) continue ;;
      *=*) ;;
      *) continue ;;
    esac
    key=${line%%=*}
    val=${line#*=}
    case "$key" in
      ''|*[!A-Za-z0-9_]*) continue ;;
    esac
    export "$key=$val"
  done < "$1"
}

# read_pid PID_FILE: print numeric pid, or nothing when the file is missing/invalid.
read_pid() {
  [ -f "$1" ] || return 0
  pid=$(tr -d ' \r\n' < "$1" 2>/dev/null || true)
  case "$pid" in
    ''|*[!0-9]*) return 0 ;;
  esac
  printf '%s' "$pid"
}

# process_cmdline PID: read the full command line (Linux /proc, ps fallback for other POSIX).
process_cmdline() {
  if [ -r "/proc/$1/cmdline" ]; then
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null || true
  else
    ps -p "$1" -o command= 2>/dev/null || true
  fi
}

# pid_matches PID PATTERN [PATTERN2]: true only when the live process command line matches.
pid_matches() {
  cmd=$(process_cmdline "$1")
  [ -n "$cmd" ] || return 1
  case "$cmd" in
    *"$2"*) ;;
    *) return 1 ;;
  esac
  if [ -n "${3:-}" ]; then
    case "$cmd" in
      *"$3"*) ;;
      *) return 1 ;;
    esac
  fi
  return 0
}

# probe_url PYTHON URL: print "<status> <body>"; exit 0 only for HTTP 200.
# Bypasses system HTTP proxies so loopback probes are not captured by desktop proxies.
probe_url() {
  "$1" - "$2" <<'PY'
import sys
import urllib.error
import urllib.request

url = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open(url, timeout=3) as response:
        body = response.read(4096).decode("utf-8", "replace").strip().replace("\n", " ")
        print(response.status, body)
        sys.exit(0 if response.status == 200 else 1)
except urllib.error.HTTPError as exc:
    body = exc.read(4096).decode("utf-8", "replace").strip().replace("\n", " ")
    print(exc.code, body)
    sys.exit(1)
except Exception as exc:  # connection refused / timeout / DNS
    print(0, type(exc).__name__)
    sys.exit(1)
PY
}

# probe_gateway PYTHON TOKEN URL: print "no_token=<code> with_token=<code>" and exit 0
# only when the gateway answers 401 without a token and 404 (probe route absent) with one.
# Uses unverified TLS and bypasses system HTTP proxies (self-signed loopback gateway).
probe_gateway() {
  "$1" - "$2" "$3" <<'PY'
import ssl
import sys
import urllib.error
import urllib.request

token, url = sys.argv[1], sys.argv[2]
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
)


def probe(headers):
    request = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(request, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:
        return 0


no_token = probe({})
with_token = probe({"Authorization": "Bearer " + token})
print(f"no_token={no_token} with_token={with_token}")
sys.exit(0 if (no_token, with_token) == (401, 404) else 1)
PY
}

# find_agent_python AGENT_ROOT: print first usable agent interpreter path.
find_agent_python() {
  if [ -n "${PG_AGENT_PYTHON:-}" ]; then
    printf '%s' "$PG_AGENT_PYTHON"
    return 0
  fi
  for cand in "$1/.venv/bin/python" "$1/.venv-linux/bin/python" "$1/.venv-macos/bin/python"; do
    if [ -x "$cand" ]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  command -v python3 2>/dev/null || command -v python 2>/dev/null || true
}

# find_system_python PG_ROOT: print first usable PolicyGuard interpreter path.
find_system_python() {
  if [ -n "${PG_PYTHON:-}" ]; then
    printf '%s' "$PG_PYTHON"
    return 0
  fi
  for cand in "$1/.venv/bin/python" "$1/.venv-linux/bin/python" "$1/.venv-macos/bin/python"; do
    if [ -x "$cand" ]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  printf '%s' ""
}

# stop_service PID_FILE PATTERN1 [PATTERN2]: stop one validated service and remove its PID file.
# NAME is taken from the PID file basename for logging.
stop_service() {
  stop_pid_file=$1
  stop_name=$(basename -- "$stop_pid_file" .pid)
  stop_pid=$(read_pid "$stop_pid_file")
  if [ -z "$stop_pid" ]; then
    echo "$stop_name: 未运行（无有效 PID 文件）"
    rm -f "$stop_pid_file"
    return 0
  fi
  if ! kill -0 "$stop_pid" 2>/dev/null; then
    echo "$stop_name: PID $stop_pid 已不存在，清理 PID 文件"
    rm -f "$stop_pid_file"
    return 0
  fi
  if ! pid_matches "$stop_pid" "$2" "${3:-}"; then
    echo "skip $stop_name: PID $stop_pid 不是预期服务进程，仅清理 PID 文件"
    rm -f "$stop_pid_file"
    return 0
  fi
  kill "$stop_pid" 2>/dev/null || true
  stop_i=0
  while kill -0 "$stop_pid" 2>/dev/null && [ "$stop_i" -lt 10 ]; do
    sleep 0.5 2>/dev/null || sleep 1
    stop_i=$((stop_i + 1))
  done
  if kill -0 "$stop_pid" 2>/dev/null; then
    kill -9 "$stop_pid" 2>/dev/null || true
    echo "$stop_name: killed -9 (pid $stop_pid)"
  else
    echo "$stop_name: stopped (pid $stop_pid)"
  fi
  rm -f "$stop_pid_file"
}
