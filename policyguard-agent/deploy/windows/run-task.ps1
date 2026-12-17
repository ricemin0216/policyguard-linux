$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$logDir = Join-Path $root "logs"
$runDir = Join-Path $root "run"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
New-Item -ItemType Directory -Force -Path $runDir | Out-Null

$log = Join-Path $logDir "task.log"
# keep the task log small; one rotated copy is enough for a startup script
if ((Test-Path $log) -and (Get-Item $log).Length -gt 5MB) {
    Move-Item -Force $log "$log.1"
}
function Write-TaskLog([string]$message) {
    "$(Get-Date -Format o) [$env:USERNAME] $message" | Add-Content -Path $log -Encoding UTF8
}

Write-TaskLog "task runner start"

# Resolve the agent interpreter explicitly. A scheduled task started at logon
# may have a different PATH than the interactive shell.
$pythonFile = Join-Path $runDir "agent-python.txt"
if (Test-Path $pythonFile) {
    $configured = (Get-Content $pythonFile -Raw).Trim()
    if ($configured -and (Test-Path $configured)) {
        $env:PG_AGENT_PYTHON = $configured
    }
}
if (-not $env:PG_AGENT_PYTHON) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { $env:PG_AGENT_PYTHON = $cmd.Source }
}
if ($env:PG_AGENT_PYTHON) {
    Write-TaskLog "agent python: $env:PG_AGENT_PYTHON"
} else {
    Write-TaskLog "WARN: python not found; gateway may fail to start"
}

$start = Join-Path $root "start.ps1"
try {
    # Run start.ps1 in this process. Spawning a child powershell.exe and
    # capturing its stdout keeps the pipe open while the long-lived services
    # inherited from it are alive, which leaves the scheduled task stuck in
    # Running after a cold start.
    $output = & $start *>&1
    foreach ($line in $output) {
        Write-TaskLog "  $line"
    }
    Write-TaskLog "start.ps1 completed"
} catch {
    Write-TaskLog "ERROR: $($_.Exception.Message)"
    exit 1
}
Write-TaskLog "task runner done"
