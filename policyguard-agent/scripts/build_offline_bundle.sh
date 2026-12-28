#!/bin/sh
# Build a self-contained offline bundle for the current OS/arch (run on an ONLINE build machine).
#
# Usage:
#   sh scripts/build_offline_bundle.sh [--out DIR] [--python-runtime DIR] [--with-semgrep]
#
# Output: <out>/policyguard-agent-offline-<version>-<os>-<arch>/
#   wheels/                     policyguard-agent + runtime dependency wheels
#   policyguard_engine/assets/bin/semgrep-core   (bundled when discoverable or --with-semgrep)
#   python/                     optional portable Python runtime (--python-runtime DIR)
#   install.sh / run.sh         target-machine offline install and launcher
#   examples/                   demo project + MCP config example
#   README_离线使用.md / SHA256SUMS.txt
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)
OUT=$ROOT/dist
WITH_SEMGREP=0
PYTHON_RUNTIME=""

while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2 ;;
    --python-runtime) PYTHON_RUNTIME=$2; shift 2 ;;
    --with-semgrep) WITH_SEMGREP=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
  esac
done

PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for cand in "$ROOT/.venv/bin/python" "$ROOT/.venv-linux/bin/python" "$ROOT/.venv-macos/bin/python"; do
    if [ -x "$cand" ]; then PY=$cand; break; fi
  done
fi
[ -n "$PY" ] || PY=$(command -v python3 2>/dev/null || command -v python 2>/dev/null || true)
[ -n "$PY" ] || { echo "ERROR: python3 not found" >&2; exit 1; }

VERSION=$("$PY" - "$ROOT/pyproject.toml" <<'PY'
import sys, tomllib
from pathlib import Path
print(tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["project"]["version"])
PY
)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in darwin) OS=macos ;; esac
ARCH=$(uname -m)
NAME="policyguard-agent-offline-${VERSION}-${OS}-${ARCH}"
BUNDLE="$OUT/$NAME"
SCRATCH=$(mktemp -d)
cleanup() { rm -rf "$SCRATCH"; }
trap cleanup EXIT

rm -rf "$BUNDLE"
mkdir -p "$BUNDLE/wheels" "$BUNDLE/policyguard_engine/assets/bin" "$BUNDLE/examples"

echo "[1/4] building policyguard-agent wheel ($VERSION)"
if "$PY" -c "import setuptools" >/dev/null 2>&1; then
  "$PY" -m pip wheel --quiet --no-deps --no-build-isolation --wheel-dir "$BUNDLE/wheels" "$ROOT"
else
  # fresh venvs on Python 3.12 may not ship setuptools; use an isolated build instead
  "$PY" -m pip wheel --quiet --no-deps --wheel-dir "$BUNDLE/wheels" "$ROOT"
fi

echo "[2/4] downloading runtime dependency wheels (httpx, pydantic, pyyaml, python-docx, reportlab + transitives)"
"$PY" -m pip download --quiet --only-binary=:all: --dest "$BUNDLE/wheels" "httpx>=0.27" "pydantic>=2.7" "pyyaml>=6.0" "python-docx>=1.1" "reportlab>=4.2"

echo "[3/4] bundling semgrep-core"
CORE=
if [ "$WITH_SEMGREP" = 1 ]; then
  "$PY" -m pip download --quiet --only-binary=:all: --dest "$SCRATCH/semgrep" "semgrep==1.182.1"
  "$PY" - "$SCRATCH/semgrep" "$BUNDLE/policyguard_engine/assets/bin" <<'PY'
import sys, zipfile
from pathlib import Path
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
wheels = sorted(src.glob("semgrep-*.whl"))
if not wheels:
    raise SystemExit("semgrep wheel not found")
with zipfile.ZipFile(wheels[0]) as archive:
    for name in archive.namelist():
        if name.endswith("/"):
            continue
        if "/semgrep/bin/" in name:
            rel = name.split("/semgrep/bin/", 1)[1]
        elif name.startswith("semgrep/bin/"):
            rel = name[len("semgrep/bin/"):]
        else:
            continue
        base = rel.rsplit("/", 1)[-1]
        if "/" not in rel and base.lower().startswith("semgrep-core"):
            target = dst / base
        elif rel.startswith("libs/"):
            target = dst / rel
        elif "/" not in rel and base.lower().endswith(".dll"):
            target = dst / rel
        else:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(archive.read(name))
        if base.lower().startswith("semgrep-core"):
            try:
                target.chmod(0o755)
            except OSError:
                pass
print("semgrep-core extracted:", sorted(p.name for p in dst.glob("semgrep-core*")))
PY
else
  CORE=$("$PY" - <<'PY'
try:
    from policyguard_engine.scanning import discover_core
    print(discover_core() or "")
except Exception:
    print("")
PY
)
  if [ -n "$CORE" ] && [ -f "$CORE" ]; then
    cp "$CORE" "$BUNDLE/policyguard_engine/assets/bin/$(basename -- "$CORE")"
    chmod +x "$BUNDLE/policyguard_engine/assets/bin/$(basename -- "$CORE")"
    if [ -d "$(dirname -- "$CORE")/libs" ]; then
      cp -R "$(dirname -- "$CORE")/libs" "$BUNDLE/policyguard_engine/assets/bin/libs"
    fi
    echo "  bundled local semgrep-core (+libs): $CORE"
  else
    echo "  NOTE: semgrep-core not found locally; core local-engine flow still works."
    echo "        Re-run with --with-semgrep to fetch semgrep==1.182.1 for this platform."
  fi
fi

if [ -n "$PYTHON_RUNTIME" ]; then
  [ -d "$PYTHON_RUNTIME" ] || { echo "ERROR: --python-runtime is not a directory: $PYTHON_RUNTIME" >&2; exit 1; }
  cp -R "$PYTHON_RUNTIME" "$BUNDLE/python"
  echo "  portable python runtime: $PYTHON_RUNTIME"
fi

cp -R "$ROOT/examples/demo_project" "$BUNDLE/examples/demo_project"
cp "$ROOT/examples/mcp.linux.json" "$BUNDLE/examples/mcp.linux.json"

cat > "$BUNDLE/install.sh" <<'SH'
#!/bin/sh
# 目标机离线安装：用本目录 wheels/ 创建 .venv 并安装 policyguard-agent（不访问网络）。
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$DIR"

PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for cand in "$DIR/python/bin/python3" "$DIR/python/bin/python3.12" "$DIR/python/bin/python3.11" "$DIR/python/bin/python"; do
    if [ -x "$cand" ]; then PY=$cand; break; fi
  done
fi
if [ -z "$PY" ]; then
  for name in python3.13 python3.12 python3.11 python3 python; do
    if command -v "$name" >/dev/null 2>&1 && "$name" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
      PY=$(command -v "$name")
      break
    fi
  done
fi
[ -n "$PY" ] || { echo "ERROR: 未找到 Python 3.11+；可用 PYTHON=/path/to/python3 指定，或把便携运行时放到 $DIR/python/" >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || { echo "ERROR: 需要 Python >= 3.11（当前 $($PY --version 2>&1)）" >&2; exit 1; }

if [ ! -x "$DIR/.venv/bin/python" ]; then
  "$PY" -m venv "$DIR/.venv"
fi
"$DIR/.venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-index \
  --find-links "$DIR/wheels" policyguard-agent

BINDIR="$DIR/policyguard_engine/assets/bin"
if [ -f "$BINDIR/semgrep-core" ] || [ -f "$BINDIR/semgrep-core.exe" ]; then
  "$DIR/.venv/bin/python" - "$BINDIR" <<'PY'
import shutil, sys
from pathlib import Path
import policyguard_engine
src = Path(sys.argv[1])
dst = Path(policyguard_engine.__file__).resolve().parent / "assets" / "bin"
dst.mkdir(parents=True, exist_ok=True)
for path in src.rglob("*"):
    if path.is_file():
        target = dst / path.relative_to(src)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
for name in ("semgrep-core", "semgrep-core.exe"):
    candidate = dst / name
    if candidate.is_file():
        candidate.chmod(0o755)
print("semgrep-core installed:", dst)
PY
fi

echo "installed: $DIR/.venv"
echo "next:"
echo "  $DIR/run.sh health --engine local"
echo "  $DIR/run.sh run --engine local --project-id demo --source $DIR/examples/demo_project/source.zip --defects $DIR/examples/demo_project/defects_real.json --out runs"
echo "  $DIR/run.sh serve          # 本地 HTTP API http://127.0.0.1:27100"
SH
chmod +x "$BUNDLE/install.sh"

cat > "$BUNDLE/run.sh" <<'SH'
#!/bin/sh
# 运行离线包内已安装的 pg-agent。
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$DIR/.venv/bin/pg-agent" "$@"
SH
chmod +x "$BUNDLE/run.sh"

cat > "$BUNDLE/README_离线使用.md" <<'MD'
# PolicyGuard Agent 离线使用说明

本目录是可在无网络机器上直接使用的 PolicyGuard Agent 离线包（内置 0.5.7 引擎，**不再需要 PolicyGuard 服务、网关或 Token**）。

## 安装（离线目标机，一次）

```sh
sh install.sh
```

- 需要 Python 3.11+；没有系统 Python 时，把便携 CPython 运行时放到本目录 `python/` 下（构建时用 `--python-runtime DIR` 打入），或 `PYTHON=/path/to/python3 sh install.sh`。
- 安装只用 `wheels/` 目录里的本地 wheel（`--no-index`），不会访问网络。
- 安装后入口：`./run.sh`（等价于 `.venv/bin/pg-agent`）。

## 使用

```sh
# 1) 探活本地引擎（无网络调用）
./run.sh health --engine local

# 2) 一条命令跑完整流程：上传源码 → 逐缺陷生成 → 校验 → 渲染 → 打包 → 报告
./run.sh run --engine local \
  --project-id demo --engine-data engine_data \
  --source examples/demo_project/source.zip \
  --defects examples/demo_project/defects_real.json \
  --out runs --workers 2

# 3) 只读检查交付包
./run.sh inspect runs/<run_dir>/packages/<defectId>

# 3a) 策略分析（终端展示思考过程），默认生成可视化 HTML 与 Agent 原生 PDF（harness 内直接打开/下载，无需浏览器打印）
VULN_SAMPLE=$(.venv/bin/python -c "from policyguard_engine.paths import engine_root; print(engine_root() / 'assets' / 'samples' / 'vulns' / 'sql_injection_query.json')")
./run.sh analyze --vuln "$VULN_SAMPLE" --out analysis.json
# → analysis.html、analysis.pdf、analysis.json（--pdf-report-out FILE 指定 PDF 路径；--no-pdf-report / --no-visual-report 分别关闭）

# 3b) 本地静态扫描（使用包内 semgrep-core 与规则，结果为候选发现）
./run.sh scan --source examples/demo_project/source.zip

# 3c) 策略与校验 Word 报告（python-docx 已随离线包安装）
./run.sh export-docx --vuln <VulnRecord.json> --out policy-report.docx --targets all

# 4) 本地 HTTP API（127.0.0.1:27100，默认即本地引擎）
./run.sh serve --port 27100
curl -F externalProjectId=demo -F file=@examples/demo_project/source.zip http://127.0.0.1:27100/api/v1/project/upload
curl -X POST -H 'Content-Type: application/json' \
  -d '{"defectId":"D1","filePath":"app.py","lineNum":11,"ruleName":"sql_injection","cweId":"CWE-89"}' \
  http://127.0.0.1:27100/api/v1/task/demo/create
# 一步式：curl -F project_id=demo -F source=@source.zip -F defects=@defects.json http://127.0.0.1:27100/api/v1/run
# 分析报告：POST /api/v1/analyze/policy/visual-report（PPT 风格 HTML）与 /api/v1/analyze/policy/visual-report.pdf（Agent 原生 PDF，?download=1 为附件下载）

# 5) MCP stdio（供 Qoder / Codex 等 harness）
PG_AGENT_ENGINE=local ./run.sh mcp
```

## Windows 离线包部署

- Windows 目标机请使用 Release 中的 `policyguard-agent-offline-<ver>-windows-x64.zip`，解压后按其内 `README_离线使用.md` 用 PowerShell 执行 `install.ps1` 与 `run.cmd`（不要在本 Linux/macOS 包中运行 Windows 脚本）。
- 官方 Windows 包 wheels 为 cp312（目标机推荐 64 位 Python 3.12，或构建时用 `-PythonRuntime` 打入便携运行时）；Windows 的离线 API、本地 LLM 配置、与 PolicyGuard 系统集成（`POLICY_GUARD_CORE_BACKEND=agent`）及故障排查见 Windows 包内 `README_离线使用.md`。

## 绑定与审批

- 未配置目标地址/路由的缺陷输出 `TEMPLATE`（待绑定模板，`.template.txt`），不伪造地址。
- 将 `bindings.json`（形如 `{"<projectId>": {"targetBaseUrl": "https://test.internal", "routes": {"app.py:11": {"path": "/search", "method": "GET"}}}}`）
  放到引擎数据目录（`--engine-data`，默认 `pg_agent_engine/`）后重新运行，可生成可部署配置并进入 `AWAITING_APPROVAL`（strict 审批门）。
- Agent 不自动部署；审批、加载、业务回归由人工完成。

## 说明

- `--engine local` 模式完全在本机进程内完成扫描数据规范化、策略生成、完整性/冲突校验、ModSecurity/OpenRASP/APISIX 渲染与配置包打包。
- `semgrep-core`（可选，随包或由 `PG_AGENT_SEMGREP_CORE` 指定）仅在调用源码静态扫描（`policyguard_engine.scanning.scan_directory`）时需要；五个对接接口与 `run` 流程不依赖它。
- 本地引擎默认数据目录 `pg_agent_engine/`（`--engine-data` 或 `PG_AGENT_ENGINE_DATA` 可改），保留源码快照、任务与 `bindings.json`，备份整个目录即可。
- 离线包与构建机的 OS/架构/Python 小版本绑定；换平台请在该平台（或同平台在线机）重新执行 `scripts/build_offline_bundle.sh`。
MD

echo "[4/4] writing SHA256SUMS.txt"
"$PY" - "$BUNDLE" <<'PY'
import hashlib, sys
from pathlib import Path
bundle = Path(sys.argv[1])
lines = []
for path in sorted(bundle.rglob("*")):
    if path.is_file() and path.name != "SHA256SUMS.txt":
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(bundle).as_posix()}")
(bundle / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"  {len(lines)} files hashed")
PY

echo "BUNDLE=$BUNDLE"
du -sh "$BUNDLE" 2>/dev/null || true
