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

Write-Host "[2/4] downloading runtime dependency wheels (httpx, pydantic, pyyaml, python-docx, reportlab + transitives)"
& $py -m pip download --quiet --only-binary=:all: --dest $wheels "httpx>=0.27" "pydantic>=2.7" "pyyaml>=6.0" "python-docx>=1.1" "reportlab>=4.2"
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

本目录是可在无网络 Windows 机器上直接使用的 PolicyGuard Agent 离线包（内置 0.5.7 引擎，不再需要 PolicyGuard 服务、网关或 Token 即可完成策略生成、校验、渲染、打包与本地静态扫描）。

## 1. 适用环境与前置条件

- Windows 10/11 **x64**（官方 Release 的 Windows 包在 `windows-latest` runner 上构建并做离线冒烟验证）。
- 64 位 Python：官方 Release 的 Windows 包 `wheels\` 为 **cp312**（由 Python 3.12 构建），目标机推荐安装 **64 位 Python 3.12**；仅 3.11 等其它小版本会因无匹配 wheel 安装失败（可在同版本机器重新执行 `scripts\build_offline_bundle.ps1`，或用 `-PythonRuntime` 打入便携运行时）。
- 解压到**当前用户可写**、路径尽量简单的目录（例如 `D:\PolicyGuardAgent\policyguard-agent-offline-<version>-windows-x64`），避免解压到 `C:\Program Files` 等需要管理员权限的位置。
- 全程**无需联网、无需管理员权限、无需反向代理/Token**（除非要把 `serve` 暴露给其他机器或接入本地/内网 LLM 端点）。

## 2. 安装（离线目标机，一次）

```powershell
Set-Location D:\PolicyGuardAgent\policyguard-agent-offline-<version>-windows-x64
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

如果 Python 不在 PATH，先把 64 位 Python 3.12 路径告诉安装脚本，或把便携 CPython 运行时放到本目录 `python\python.exe`：

```powershell
$env:PYTHON = "C:\Python312\python.exe"
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

`install.ps1` 会：创建本地 `.venv`、仅用 `wheels\` 中的本地 wheel（`--no-index`）安装 `policyguard-agent`、把随包 `semgrep-core.exe` 复制到引擎 `assets\bin`（用于 `scan`），不访问网络。入口为 `run.cmd`（等价于 `.venv\Scripts\pg-agent.exe`）。

安装后自检：

```powershell
.\run.cmd health --engine local
.\run.cmd doctor --engine local --no-service
```

`health` 应返回 `status: ok`、`engine: local`、`engineVersion: 0.5.7`；`doctor` 会检查 Python、规则文件、`semgrep-core`、数据目录可写性与 SQLite 可读性。

## 3. 常用命令（离线）

```powershell
# 探活本地引擎（无网络调用）
.\run.cmd health --engine local

# 一条命令跑完整流程：源码 ZIP + 缺陷清单 → 策略生成 → 校验 → 渲染 → 打包 → 报告
.\run.cmd run --engine local --project-id demo --engine-data engine_data `
  --source examples\demo_project\source.zip --defects examples\demo_project\defects_real.json `
  --out runs --workers 2

# 只读检查交付包
.\run.cmd inspect runs\<run_dir>\packages\<defectId>

# 策略分析（终端展示思考过程），默认生成可视化 HTML 与 Agent 原生 PDF（harness 内直接打开/下载，无需浏览器打印）
$vulnSample = (& .\.venv\Scripts\python.exe -c "from policyguard_engine.paths import engine_root; print(engine_root() / 'assets' / 'samples' / 'vulns' / 'sql_injection_query.json')").Trim()
.\run.cmd analyze --vuln $vulnSample --out analysis.json
# → analysis.html、analysis.pdf、analysis.json（--pdf-report-out FILE 指定 PDF 路径；--no-pdf-report / --no-visual-report 分别关闭）

# 本地静态扫描（使用包内 semgrep-core 与规则；结果为候选发现）
.\run.cmd scan --source examples\demo_project\source.zip --out scan.json

# 固化样本评估 / 策略类型 / 策略生成、校验、渲染 / Word 报告
.\run.cmd evaluate --summary-only --json
.\run.cmd strategy-types
.\run.cmd generate --vuln <VulnRecord.json> --targets all --out generate.json --policy-out policy.json
.\run.cmd validate --policy policy.json --vuln <VulnRecord.json> --json
.\run.cmd render --policy policy.json --target modsecurity --out policy.conf
.\run.cmd export-docx --vuln <VulnRecord.json> --out policy-report.docx --targets all

# 运行历史、报告、清理（默认预演不删除）
.\run.cmd runs --out runs
.\run.cmd report --run-id <runId> --out runs --markdown-out report.md
.\run.cmd prune --out runs --keep 10
```

退出码：`0` 成功（`run` 全部成功/待审批/模板）；`2` `run/resume` 存在 `FAILED/TIMEOUT/ERROR/CANCELED`；`1` 其它错误；`130` 中断。CLI 未设置 `PG_AGENT_ENGINE=local` 时默认 `remote`，因此离线使用请按上面示例显式带 `--engine local`（或先 `$env:PG_AGENT_ENGINE = "local"`）。

## 4. 本地 HTTP API（serve）

```powershell
.\run.cmd serve --port 27100
# 需要内网其他机器访问时（受信内网 + 必须启用鉴权/TLS 或反向代理）：
.\run.cmd serve --host 0.0.0.0 --port 27100 --api-token "<TOKEN>"
```

- 默认仅监听 `127.0.0.1:27100`，默认本地引擎，无出站网络调用。`/healthz` 不鉴权；启用 `--api-token` 后其余请求需 `Authorization: Bearer <TOKEN>`。
- 可选 `--tls-cert` / `--tls-key` 直接启用 HTTPS；也可置于 TLS 反向代理后。HTTP 层支持 `--http-rate-limit`、`--http-rate-window` 与 `--http-route-limits`（桶：`run,scan,generate,task,tools,read`）。
- 关键端点：`GET /healthz`、`POST /api/v1/run`、`POST /api/v1/scan`、`POST /api/v1/analyze/policy`（系统核心算法委托）、`POST /api/v1/analyze/policy/visual-report` 与 `/visual-report.pdf`（PPT 风格 HTML 与 Agent 原生 PDF 报告，harness 内直接打开/下载，`?download=1` 为附件）、`/api/v1/code/*`（扫描→修订工作流）、`/api/v1/policies/generate|validate|export`、`/api/v1/tools`、`/api/v1/tools/{name}`；五个对接接口 `/api/v1/project/upload`、`/api/v1/task/{projectId}/create` 等保持 0.5.7 契约。
- 自测示例（不需要网络）：

```powershell
Invoke-RestMethod http://127.0.0.1:27100/healthz
Invoke-RestMethod -Method Post -ContentType application/json `
  -Uri http://127.0.0.1:27100/api/v1/tools/pg_health -Body '{}'
```

（`curl.exe` 也可用于调用；`/api/v1/analyze/policy` 等 JSON 接口的请求体格式见仓库文档 `docs/系统智能体核心算法对接.md`。）

## 5. MCP stdio（Codex / Qoder 等 harness）

```powershell
$env:PG_AGENT_ENGINE = "local"
.\run.cmd mcp
```

在 harness 的 MCP 配置中指向本目录的 `.venv\Scripts\pg-agent.exe`（`args: ["mcp"]`）并设置 `PG_AGENT_ENGINE=local`、`PG_AGENT_ENGINE_DATA=<引擎数据目录>`；可参考 `examples\mcp.json` 修改路径。共 21 个 MCP 工具（编排 `pg_run`、扫描 `pg_scan_source`、策略分析 `pg_analyze_policy`、策略 generate/validate/render/export、评估与监控报告等）。

## 6. 智能体（LLM）分析（可选，本地/内网端点）

不配置 LLM 时，`/api/v1/analyze/policy` 与系统委托走确定性 0.5.7 规则基线（`analysis.mode=engine`）。要启用大模型提案/解释，请准备**本地或内网 OpenAI 兼容端点**（例如 Windows 上的 Ollama `http://127.0.0.1:11434/v1` + `qwen2.5:0.5b`，或内网 API 网关）；模型权重不在本离线包中。

```powershell
$env:PG_AGENT_ANALYSIS_MODE = "llm"          # auto（默认，有 LLM 就用）/ engine / llm
$env:PG_AGENT_ANALYSIS_ROUNDS = "3"          # 1-5 轮多数表决
$env:PG_AGENT_LLM_BASE_URL = "http://127.0.0.1:11434/v1"
$env:PG_AGENT_LLM_MODEL = "qwen2.5:0.5b"
$env:PG_AGENT_LLM_API_KEY = "<可选>"         # 可留空；不会写入日志
$env:PG_AGENT_LLM_TIMEOUT_SECONDS = "240"    # 7B 等慢本地模型建议调大（默认 60）
.\run.cmd serve --port 27100
```

- 每轮先由内置 0.5.7 引擎生成基线策略；LLM 仅可给 `explanation`（策略沿用基线，`mode=llm-explanation`）或完整 `policy` 提案（须通过结构/路由作用域/完整性/冲突/PoC 覆盖校验，否则回退基线 `mode=engine-fallback`）；`rounds` 轮按规则指纹多数表决，返回 `analysis.mode/policy_source/model/rounds/valid_rounds/agreement/stable/explanation/fallback_reason/round_errors`。
- 小模型（0.5B/3B）常只给解释或不通过校验；更大模型（7B 等）覆盖率更高但仍有跨调用波动，**校验门与规则引擎基线兜底始终保留**。实际提案能力以本机模型复验为准，不代表生产质量。
- 运行期不访问公网；只要本地/内网 LLM 端点可达即可离线使用。

## 7. 与 PolicyGuard 系统集成（保留系统后端与前端，仅核心算法委托 Agent）

本离线包只包含 Agent（不含 PolicyGuard 前端/后端源码；官方 0.5.7 Windows exe 为原始版本，不含 v0.24+ 的“系统核心算法委托 Agent / 前端智能体标记 / 报告与历史写入 strategy_analysis / 源码片段增强”功能）。若使用仓库 `policy-guard-0.5.7/` 修改后的系统源码（建议跑在 Linux/macOS 主机或 Python 环境），在**系统侧**配置：

```powershell
$env:POLICY_GUARD_CORE_BACKEND = "agent"                  # 默认 builtin；agent 时委托核心算法
$env:POLICY_GUARD_AGENT_URL = "http://<Windows主机IP>:27100"
$env:POLICY_GUARD_AGENT_TOKEN = "<与 serve --api-token 一致>"   # 可选
$env:POLICY_GUARD_AGENT_FALLBACK = "builtin"              # builtin 回退 / none 显式失败
$env:POLICY_GUARD_AGENT_TIMEOUT_SECONDS = "60"            # LLM 较慢时调大
$env:POLICY_GUARD_SOURCE_CONTEXT = "auto"                 # auto 跟随 agent 模式；on/off 强制
```

系统仍负责参数校验、身份/作用域/TTL 强制对齐、完整性/冲突校验、渲染、打包、报告、审批门与全部页面路由；Agent 返回的策略仅采用 `rules`，`strategy_analysis` 记录 `used/mode/model/rounds/agreement/explanation` 等并展示在页面/报告/历史。跨机访问时请给 `serve` 配 `--host 0.0.0.0 --api-token` 并优先启用 TLS 或置于反向代理之后，防火墙只放行受信网段到 `27100`。

## 8. 数据目录、绑定与审批边界

- 引擎数据目录：`--engine-data` 或 `PG_AGENT_ENGINE_DATA`（默认 `pg_agent_engine\`，含源码快照、任务、`bindings.json`）；备份整个目录即可。
- 未配置目标地址/路由的缺陷输出 `TEMPLATE`（待绑定模板 `.template.txt`），不伪造地址；把 `bindings.json`（形如 `{"<projectId>": {"targetBaseUrl": "https://test.internal", "routes": {"app.py:11": {"path": "/search", "method": "GET"}}}}`）放到引擎数据目录后重跑，可生成可部署配置并停在 `AWAITING_APPROVAL`（strict 审批门）。
- Agent 不自动部署；审批、加载、业务回归由人工完成。静态扫描为候选发现，不代表漏洞已确认或代码安全；校验覆盖结构/冲突/已知输入覆盖，不代替真实动态拦截验证。
- 源码片段 `source_context`：仅在 agent 模式或 `POLICY_GUARD_SOURCE_CONTEXT=on` 时保留/发送命中行前后各 3 行（单行 ≤240 字、总计 ≤1200 字，带行号），不保留完整源码；默认 builtin 不保留源码摘录。

## 9. 故障排查

- `install.ps1` 报找不到 Python 3.11+：设置 `$env:PYTHON="C:\Python312\python.exe"` 或把便携运行时放到 `python\python.exe`；确保是 **64 位**。
- `pip install` 报 `No matching distribution found for policyguard-agent`：目标机 Python 小版本与 `wheels\` 不匹配（官方 Windows 包为 cp312 → 需 64 位 Python 3.12），换用 3.12 或重新构建离线包。
- PowerShell 提示禁止运行脚本：使用 `powershell -ExecutionPolicy Bypass -File .\install.ps1`。
- `scan` 报找不到 semgrep-core：安装后确认 `policyguard_engine\assets\bin\semgrep-core.exe` 存在；也可设 `POLICY_GUARD_SEMGREP_CORE=C:\path\to\semgrep-core.exe`；`run`、五个对接接口与 `policies/*` 不依赖它。
- `serve` 本机可访问但其他机器不可访问：检查是否传了 `--host 0.0.0.0`、Windows 防火墙入站 27100（仅受信网段）、以及 `--api-token`/TLS；`serve` 默认只监听 `127.0.0.1`。
- LLM 分析总是回退：检查 `PG_AGENT_LLM_BASE_URL`/`PG_AGENT_LLM_MODEL` 是否可达且模型名正确，查看 `analysis.mode`/`fallback_reason`/`round_errors`；慢模型调大 `PG_AGENT_LLM_TIMEOUT_SECONDS`。
- 日志：`PG_AGENT_LOG_LEVEL`（默认 `WARNING`，排错设 `DEBUG`）、`PG_AGENT_LOG_FILE`、`PG_AGENT_LOG_FORMAT=text|json`；`PG_AGENT_DEBUG=1` 保留完整堆栈。端口被占用时换 `--port`。
- 文件校验：解压后可用 `Get-FileHash <zip>`（SHA256）核对下载；离线包内附 `SHA256SUMS.txt` 列出各文件哈希。

## 10. 离线包约束与重新构建

- 本包与构建机的 **OS/架构/Python 小版本绑定**；官方包为 Windows x64 / cp312。Linux/macOS 目标机请使用对应平台的离线包（`policyguard-agent-offline-<ver>-linux-x86_64.tar.gz` / `...-macos-arm64.tar.gz`）。
- 重新构建（在**在线** Windows 构建机，PowerShell 7）：`pwsh -NoProfile -File scripts\build_offline_bundle.ps1 -OutDir dist -WithSemgrep [-PythonRuntime DIR]`；`-PythonRuntime DIR` 可把便携 CPython 运行时打入 `python\`（目标机无 Python 时可用）。
- 快速验证（死代理离线环境，可选）：设置 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY=http://127.0.0.1:9` 后执行 `health --engine local`、`run --engine local ...`、`scan` 等应不依赖外网。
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
