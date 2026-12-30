$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$targets = @(
    @{ Name = "gateway.pid"; Pattern = "policyguard_agent\.gateway" },
    @{ Name = "policyguard.pid"; Pattern = "uvicorn.*app\.main:app" },
    @{ Name = "agent-api.pid"; Pattern = "policyguard_agent\.cli" }
)

foreach ($target in $targets) {
    $file = Join-Path $root "run\$($target.Name)"
    if (-not (Test-Path $file)) { continue }
    $procId = 0
    if (-not [int]::TryParse((Get-Content $file -Raw).Trim(), [ref]$procId)) {
        Remove-Item $file -Force
        continue
    }
    $info = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
    if ($info -and $info.CommandLine -and $info.CommandLine -match $target.Pattern) {
        # venv launchers may have child processes; kill the tree so the port is released.
        & taskkill.exe /PID $procId /T /F | Out-Null
        Write-Host "stopped $($target.Name) (pid $procId tree)"
    } elseif ($info) {
        Write-Host "skip $($target.Name): pid $procId is $($info.Name), not the expected service"
    } else {
        Write-Host "$($target.Name): pid $procId already gone"
    }
    Remove-Item $file -Force
}
