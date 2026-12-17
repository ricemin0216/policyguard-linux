#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

if [ -n "${PYTHON:-}" ]; then
  py=$PYTHON
else
  py=
  for candidate in .venv/bin/python .venv-linux/bin/python .venv-macos/bin/python python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      py=$candidate
      break
    fi
  done
  if [ -z "$py" ]; then
    echo "No Python interpreter found. Create .venv or set PYTHON=/path/to/python" >&2
    exit 1
  fi
fi

exec "$py" packaging/build.py "$@"
