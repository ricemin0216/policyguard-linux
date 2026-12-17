[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$TaskName = "PolicyGuardAgent",
    [switch]$AtStartup,
    [ValidateRange(0, 600)][int]$DelaySeconds = 30,
    [string]$PythonPath = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$start = Join-Path $root "start.ps1"
$runner = Join-Path $root "run-task.ps1"
$envFile = Join-Path $root ".env"
$certs = Join-Path $root "certs"

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

foreach ($required in @($start, $runner, $envFile, (Join-Path $certs "tls.crt"), (Join-Path $certs "tls.key"))) {
    if (-not (Test-Path $required)) {
        throw "Missing required file: $required. Run init.ps1 first."
    }
}

$isAdmin = Test-Administrator
if (-not $isAdmin -and -not $WhatIfPreference) {
    throw "Creating a scheduled task requires an elevated PowerShell. Re-run as Administrator or use -WhatIf to preview."
}

if (-not $PythonPath) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { $PythonPath = $cmd.Source }
}
if (-not $PythonPath -or -not (Test-Path $PythonPath)) {
    throw "python.exe not found. Pass -PythonPath D:\path\to\python.exe."
}
& $PythonPath -c "import httpx" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "The selected python cannot import httpx: $PythonPath"
}

$userId = "$env:USERDOMAIN\$env:USERNAME"
$powershell = Join-Path $PSHOME "powershell.exe"
$actionArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$runner`""

$action = New-ScheduledTaskAction -Execute $powershell `
    -Argument $actionArgs -WorkingDirectory $root

if ($AtStartup) {
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $mode = "At startup (SYSTEM)"
} else {
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $userId
    # Services only bind loopback ports and write inside this workspace;
    # running at Limited (medium integrity) avoids unnecessary elevation and
    # keeps their command lines visible to status/start/stop scripts run by
    # the normal user.
    $principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Limited
    $mode = "At logon ($userId)"
}
if ($DelaySeconds -gt 0) {
    $trigger.Delay = "PT${DelaySeconds}S"
}

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 2)

Write-Host "Task name : $TaskName"
Write-Host "Trigger   : $mode, delay ${DelaySeconds}s"
Write-Host "Action    : $powershell $actionArgs"
Write-Host "Work dir  : $root"
Write-Host "Python    : $PythonPath"

if ($PSCmdlet.ShouldProcess($TaskName, "Register scheduled task")) {
    $runDir = Join-Path $root "run"
    New-Item -ItemType Directory -Force -Path $runDir | Out-Null
    Set-Content -Path (Join-Path $runDir "agent-python.txt") -Value $PythonPath -Encoding ASCII

    if ($AtStartup) {
        # SYSTEM does not inherit the interactive user's ACLs. Grant only the
        # read/modify rights the startup path needs.
        & icacls.exe $envFile /grant "SYSTEM:(R)" | Out-Null
        & icacls.exe (Join-Path $certs "tls.key") /grant "SYSTEM:(R)" | Out-Null
        & icacls.exe $runDir /grant "SYSTEM:(OI)(CI)(M)" | Out-Null
        & icacls.exe (Join-Path $root "logs") /grant "SYSTEM:(OI)(CI)(M)" | Out-Null
    }

    Register-ScheduledTask -TaskName $TaskName `
        -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description "PolicyGuard Agent reference gateway; workspace $root" -Force | Out-Null

    Write-Host "Registered. Verify with: powershell -NoProfile -ExecutionPolicy Bypass -File .\verify-task.ps1"
}
