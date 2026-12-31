$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

if (-not (Test-Path ".env") -or -not (Test-Path "certs\tls.crt")) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "init.ps1")
}

$envMap = @{}
Get-Content (Join-Path $root ".env") | ForEach-Object {
    if ($_ -match '^\s*([^#=]+)=(.*)$') {
        $envMap[$matches[1].Trim()] = $matches[2].Trim()
    }
}
$token = $envMap["PG_PROXY_TOKEN"]
if (-not $token -or $token.Length -lt 24) { throw "PG_PROXY_TOKEN missing or too short" }
$listenHost = $envMap["PG_LISTEN_HOST"]
$httpsPort = [int]$envMap["PG_HTTPS_PORT"]
$httpPort = [int]$envMap["PG_HTTP_PORT"]
$allow = $envMap["PG_ALLOW_CIDRS"]
$dataDir = $envMap["PG_DATA_DIR"]
$workers = $envMap["POLICY_GUARD_TASK_WORKERS"]
$timeout = $envMap["POLICY_GUARD_TASK_TIMEOUT_SECONDS"]
$configFile = $envMap["POLICY_GUARD_CONFIG_FILE"]
if ($configFile) { $env:POLICY_GUARD_CONFIG_FILE = $configFile }

$agentRoot = Resolve-Path (Join-Path $root "..\..")
$monitor = Resolve-Path (Join-Path (Split-Path $agentRoot -Parent) "monitor")
$pgPython = Join-Path $monitor ".venv\Scripts\python.exe"
$pgApp = Join-Path (Split-Path $agentRoot -Parent) "policyguard-linux\policy-guard-0.5.7"
if (-not (Test-Path (Join-Path $pgApp "app\main.py"))) { $pgApp = $monitor }
$pgApp = Resolve-Path $pgApp
if (-not (Test-Path $pgPython)) { throw "PolicyGuard venv python not found: $pgPython" }
$agentPython = if ($env:PG_AGENT_PYTHON) { $env:PG_AGENT_PYTHON } else { "python" }
$agentRepo = Join-Path (Split-Path $agentRoot -Parent) "policyguard-linux\policyguard-agent"
$agentServePython = if ($env:PG_AGENT_SERVE_PYTHON) { $env:PG_AGENT_SERVE_PYTHON } else { Join-Path $agentRepo ".venv\Scripts\python.exe" }
$agentCorePort = 27100
if ($envMap["PG_AGENT_CORE_PORT"]) { $agentCorePort = [int]$envMap["PG_AGENT_CORE_PORT"] }

New-Item -ItemType Directory -Force -Path (Join-Path $root "run") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $root "logs") | Out-Null
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

function Get-ProcessInfo([int]$ProcessId) {
    return Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
}

function Test-Running($pidFile, $pattern) {
    if (Test-Path $pidFile) {
        $existing = 0
        if (-not [int]::TryParse((Get-Content $pidFile -Raw).Trim(), [ref]$existing)) {
            Remove-Item $pidFile -Force
            return $false
        }
        $info = Get-ProcessInfo $existing
        if ($info -and $info.CommandLine -and $info.CommandLine -match $pattern) {
            return $true
        }
        if ($info) {
            Write-Host "Removing stale pid file $pidFile (pid $existing is $($info.Name), not the expected service)"
        } else {
            Write-Host "Removing stale pid file $pidFile (pid $existing is gone)"
        }
        Remove-Item $pidFile -Force
    }
    return $false
}

$pgPid = Join-Path $root "run\policyguard.pid"
$gwPid = Join-Path $root "run\gateway.pid"
$agentApiPid = Join-Path $root "run\agent-api.pid"

if (-not (Test-Running $agentApiPid "policyguard_agent\.cli")) {
    if (-not (Test-Path $agentServePython)) { throw "Agent venv python not found: $agentServePython" }
    $a = Start-Process -FilePath $agentServePython `
        -ArgumentList @("-m", "policyguard_agent.cli", "serve", "--engine", "local", "--host", "127.0.0.1", "--port", "$agentCorePort") `
        -WorkingDirectory $agentRepo -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $root "logs\agent-api.out.log") `
        -RedirectStandardError (Join-Path $root "logs\agent-api.err.log")
    Set-Content $agentApiPid $a.Id
    Write-Host "Agent core API started: http://127.0.0.1:$agentCorePort (pid $($a.Id))"
}

if (-not (Test-Running $pgPid "uvicorn.*app\.main:app")) {
    $env:POLICY_GUARD_DATA_DIR = $dataDir
    $env:POLICY_GUARD_TASK_WORKERS = $workers
    $env:POLICY_GUARD_TASK_TIMEOUT_SECONDS = $timeout
    $p = Start-Process -FilePath $pgPython `
        -ArgumentList @("-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "$httpPort", "--log-level", "warning") `
        -WorkingDirectory $pgApp -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $root "logs\policyguard.out.log") `
        -RedirectStandardError (Join-Path $root "logs\policyguard.err.log")
    Set-Content $pgPid $p.Id
    Write-Host "PolicyGuard started: 127.0.0.1:$httpPort (pid $($p.Id))"
}

if (-not (Test-Running $gwPid "policyguard_agent\.gateway")) {
    $allowArgs = @()
    foreach ($cidr in ($allow -split ",")) {
        if ($cidr.Trim()) { $allowArgs += @("--allow", $cidr.Trim()) }
    }
    $env:PG_PROXY_TOKEN = $token
    $gwArgs = @(
        "-m", "policyguard_agent.gateway",
        "--upstream", "http://127.0.0.1:$httpPort",
        "--listen-host", $listenHost,
        "--listen-port", "$httpsPort",
        "--certfile", (Join-Path $root "certs\tls.crt"),
        "--keyfile", (Join-Path $root "certs\tls.key"),
        "--audit", (Join-Path $root "logs\gateway_audit.jsonl")
    ) + $allowArgs
    $g = Start-Process -FilePath $agentPython -ArgumentList $gwArgs `
        -WorkingDirectory $agentRoot -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $root "logs\gateway.out.log") `
        -RedirectStandardError (Join-Path $root "logs\gateway.err.log")
    Set-Content $gwPid $g.Id
    Remove-Item Env:PG_PROXY_TOKEN -ErrorAction SilentlyContinue
    Write-Host "Gateway started: https://$listenHost`:$httpsPort -> 127.0.0.1:$httpPort (pid $($g.Id))"
}

Start-Sleep -Seconds 2
Write-Host "Data dir: $dataDir"
Write-Host "Token is stored in deploy\windows\.env (not displayed)."
Write-Host "Run status.ps1 to verify, stop.ps1 to stop."
