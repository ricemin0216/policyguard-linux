# Build a self-contained offline bundle for Windows (run on an ONLINE Windows build machine).
#
# Usage (PowerShell 7):
#   pwsh -NoProfile -File scripts/build_offline_bundle.ps1 [-OutDir DIR] [-PythonRuntime DIR] [-WithSemgrep]
#
# Output: <OutDir>\policyguard-agent-offline-<version>-windows-<arch>\
#   wheels\                     policyguard-agent + runtime dependency wheels
#   policyguard_engine\assets\bin\semgrep-core.exe   (when discoverable or -WithSemgrep)
#   python\                     optional portable Python runtime (-PythonRuntime DIR)
#   install.ps1 / run.cmd       target-machine offline install and launcher
#   examples\                   demo project + MCP config examples
#   README_离线使用.md / SHA256SUMS.txt
param(
    [string]$OutDir = "",
    [string]$PythonRuntime = "",
    [switch]$WithSemgrep
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $OutDir) { $OutDir = Join-Path $Root "dist" }

function Find-Python {
    if ($env:PYTHON) { return $env:PYTHON }
    foreach ($cand in @((Join-Path $Root ".venv\Scripts\python.exe"), (Join-Path $Root ".venv-windows\Scripts\python.exe"))) {
        if (Test-Path $cand) { return $cand }
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "python not found; install Python 3.11+ or set PYTHON"
}

$py = Find-Python
$version = (& $py -c "import sys, tomllib, pathlib; print(tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))['project']['version'])" (Join-Path $Root "pyproject.toml")).Trim()
if ($LASTEXITCODE -ne 0) { throw "failed to read version from pyproject.toml" }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "x64" }
    "ARM64" { "arm64" }
    default { "$($env:PROCESSOR_ARCHITECTURE)".ToLower() }
}
$name = "policyguard-agent-offline-$version-windows-$arch"
$bundle = Join-Path $OutDir $name
if (Test-Path $bundle) { Remove-Item -Recurse -Force $bundle }
$wheels = Join-Path $bundle "wheels"
$binDir = Join-Path $bundle "policyguard_engine\assets\bin"
New-Item -ItemType Directory -Force -Path $wheels, $binDir, (Join-Path $bundle "examples") | Out-Null

Write-Host "[1/4] building policyguard-agent wheel ($version)"
& $py -m pip wheel --quiet --no-deps --wheel-dir $wheels $Root
if ($LASTEXITCODE -ne 0) { throw "pip wheel failed" }

Write-Host "[2/4] downloading runtime dependency wheels (httpx, pydantic, pyyaml, python-docx + transitives)"
& $py -m pip download --quiet --only-binary=:all: --dest $wheels "httpx>=0.27" "pydantic>=2.7" "pyyaml>=6.0" "python-docx>=1.1"
if ($LASTEXITCODE -ne 0) { throw "pip download failed" }

Write-Host "[3/4] bundling semgrep-core"
if ($WithSemgrep) {
    $scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("pg-semgrep-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $scratch | Out-Null
    & $py -m pip download --quiet --only-binary=:all: --dest $scratch "semgrep==1.182.1"
    if ($LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force $scratch; throw "semgrep wheel download failed" }
    $extract = @'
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
print("semgrep-core extracted:", sorted(p.name for p in dst.glob("semgrep-core*")))
'@
    $extract | & $py - $scratch $binDir
    if ($LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force $scratch; throw "semgrep extraction failed" }
    Remove-Item -Recurse -Force $scratch
} else {
    $discover = @'
try:
    from policyguard_engine.scanning import discover_core
    print(discover_core() or "")
except Exception:
    print("")
'@
    $core = ($discover | & $py - | Out-String).Trim()
    if ($core -and (Test-Path $core)) {
        Copy-Item $core (Join-Path $binDir (Split-Path -Leaf $core))
        $libs = Join-Path (Split-Path -Parent $core) "libs"
        if (Test-Path $libs) { Copy-Item -Recurse $libs (Join-Path $binDir "libs") }
        Write-Host "  bundled local semgrep-core: $core"
    } else {
        Write-Host "  NOTE: semgrep-core not found locally; core local-engine flow still works."
        Write-Host "        Re-run with -WithSemgrep to fetch semgrep==1.182.1 for this platform."
    }
}

if ($PythonRuntime) {
    if (-not (Test-Path $PythonRuntime)) { throw "-PythonRuntime is not a directory: $PythonRuntime" }
    Copy-Item -Recurse $PythonRuntime (Join-Path $bundle "python")
    Write-Host "  portable python runtime: $PythonRuntime"
}

Copy-Item -Recurse (Join-Path $Root "examples\demo_project") (Join-Path $bundle "examples\demo_project")
Copy-Item (Join-Path $Root "examples\mcp.json") (Join-Path $bundle "examples\mcp.json")
Copy-Item (Join-Path $Root "examples\mcp.linux.json") (Join-Path $bundle "examples\mcp.linux.json")

$installPs1 = @'
$ErrorActionPreference = "Stop"
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Dir

$py = $env:PYTHON
if (-not $py -and (Test-Path (Join-Path $Dir "python\python.exe"))) { $py = Join-Path $Dir "python\python.exe" }
if (-not $py) {
    foreach ($candidate in @("python", "py")) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        & $cmd.Source -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) { $py = $cmd.Source; break }
    }
}
if (-not $py) { throw "Python 3.11+ not found. Set `$env:PYTHON or place a portable runtime under .\python\" }
& $py -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
if ($LASTEXITCODE -ne 0) { throw "Python 3.11+ is required (found: $(& $py --version 2>&1))" }

$venvPy = Join-Path $Dir ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPy)) {
    & $py -m venv (Join-Path $Dir ".venv")
    if ($LASTEXITCODE -ne 0) { throw "venv creation failed" }
}
& $venvPy -m pip install --quiet --disable-pip-version-check --no-index --find-links (Join-Path $Dir "wheels") policyguard-agent
if ($LASTEXITCODE -ne 0) { throw "offline wheel install failed" }

$binSrc = Join-Path $Dir "policyguard_engine\assets\bin"
if ((Test-Path (Join-Path $binSrc "semgrep-core.exe")) -or (Test-Path (Join-Path $binSrc "semgrep-core"))) {
    $copyCore = @"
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
print("semgrep-core installed:", dst)
"@
    $copyCore | & $venvPy - $binSrc
    if ($LASTEXITCODE -ne 0) { throw "semgrep-core copy failed" }
}

Write-Host "installed: $(Join-Path $Dir '.venv')"
Write-Host "next:"
Write-Host "  $(Join-Path $Dir 'run.cmd') health --engine local"
Write-Host "  $(Join-Path $Dir 'run.cmd') run --engine local --project-id demo --source $(Join-Path $Dir 'examples\demo_project\source.zip') --defects $(Join-Path $Dir 'examples\demo_project\defects_real.json') --out runs"
Write-Host "  $(Join-Path $Dir 'run.cmd') serve --port 27100"
'@
Set-Content -Path (Join-Path $bundle "install.ps1") -Value $installPs1 -Encoding UTF8

$runCmd = @'
@echo off
setlocal
"%~dp0.venv\Scripts\pg-agent.exe" %*
'@
Set-Content -Path (Join-Path $bundle "run.cmd") -Value $runCmd -Encoding ASCII

$readme = @'
# PolicyGuard Agent 离线使用说明（Windows）

本目录是可在无网络 Windows 机器上直接使用的 PolicyGuard Agent 离线包（内置 0.5.7 引擎，不再需要 PolicyGuard 服务、网关或 Token）。

## 安装（离线目标机，一次）

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

- 需要 Python 3.11+；没有时把便携 CPython 运行时放到本目录 `python\` 下，或 `$env:PYTHON="C:\Python312\python.exe"` 后安装。
- 只用 `wheels\` 本地 wheel 安装（`--no-index`），不访问网络。
- 入口：`.\run.cmd`（等价于 `.venv\Scripts\pg-agent.exe`）。

## 使用

```powershell
.\run.cmd health --engine local
.\run.cmd run --engine local --project-id demo --engine-data engine_data `
  --source examples\demo_project\source.zip --defects examples\demo_project\defects_real.json --out runs --workers 2
.\run.cmd inspect runs\<run_dir>\packages\<defectId>
.\run.cmd scan --source examples\demo_project\source.zip
.\run.cmd export-docx --vuln <VulnRecord.json> --out policy-report.docx --targets all
.\run.cmd serve --port 27100
$env:PG_AGENT_ENGINE = "local"; .\run.cmd mcp
```

## 说明

- 未配置目标地址/路由的缺陷输出 `TEMPLATE`（待绑定模板）；把 `bindings.json` 放到引擎数据目录（`--engine-data`，默认 `pg_agent_engine\`）后重跑可生成可部署配置并停在 `AWAITING_APPROVAL`（strict 审批门）。
- Agent 不自动部署；审批、加载、业务回归由人工完成。
- `semgrep-core.exe` 仅在源码静态扫描时需要；五个对接接口与 `run` 流程不依赖它。
- 离线包与构建机的 Windows 架构/Python 小版本绑定；换平台请重新执行 `scripts\build_offline_bundle.ps1`。
'@
Set-Content -Path (Join-Path $bundle "README_离线使用.md") -Value $readme -Encoding UTF8

Write-Host "[4/4] writing SHA256SUMS.txt"
$sum = @'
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
'@
$sum | & $py - $bundle
if ($LASTEXITCODE -ne 0) { throw "SHA256SUMS generation failed" }

Write-Host "BUNDLE=$bundle"
