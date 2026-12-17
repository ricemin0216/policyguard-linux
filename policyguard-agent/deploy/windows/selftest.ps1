$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$fail = 0

function Check($name, $condition, $detail = "") {
    if ($condition) {
        Write-Host "PASS $name"
    } else {
        Write-Host "FAIL $name $detail"
        $script:fail++
    }
}

$required = @("start.ps1", "stop.ps1", "status.ps1", "run-task.ps1", "install-task.ps1", "verify-task.ps1")
foreach ($file in $required) {
    Check "file $file" (Test-Path (Join-Path $root $file))
}

foreach ($file in @("start.ps1", "stop.ps1", "status.ps1", "run-task.ps1", "install-task.ps1", "verify-task.ps1")) {
    $path = Join-Path $root $file
    if (-not (Test-Path $path)) { continue }
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null
    Check "parse $file" ($errors.Count -eq 0) (($errors | ForEach-Object { $_.Message }) -join "; ")
}

$start = Get-Content (Join-Path $root "start.ps1") -Raw
$stop = Get-Content (Join-Path $root "stop.ps1") -Raw
$status = Get-Content (Join-Path $root "status.ps1") -Raw
Check "start validates process command line" ($start -match "Get-CimInstance Win32_Process")
Check "start checks uvicorn pattern" ($start -match "uvicorn\.\*app")
Check "start checks gateway pattern" ($start -match "policyguard_agent")
Check "stop kills process tree" ($stop -match "taskkill\.exe.*\/T")
Check "status reports valid flag" ($status -match "valid=")

if ($fail -gt 0) {
    Write-Host "$fail check(s) failed"
    exit 1
}
Write-Host "windows selftest passed"
