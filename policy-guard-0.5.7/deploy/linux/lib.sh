# Shared POSIX shell helpers for PolicyGuard deploy/linux scripts (sourced, not executed).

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

# find_python APP_ROOT: print first usable interpreter path.
find_python() {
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
  command -v python3 2>/dev/null || command -v python 2>/dev/null || true
}
