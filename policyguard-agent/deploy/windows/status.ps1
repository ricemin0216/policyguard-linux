$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$envMap = @{}
Get-Content (Join-Path $root ".env") | ForEach-Object {
    if ($_ -match '^\s*([^#=]+)=(.*)$') {
        $envMap[$matches[1].Trim()] = $matches[2].Trim()
    }
}
$token = $envMap["PG_PROXY_TOKEN"]
$httpsPort = $envMap["PG_HTTPS_PORT"]

$targets = @(
    @{ Name = "policyguard.pid"; Pattern = "uvicorn.*app\.main:app" },
    @{ Name = "gateway.pid"; Pattern = "policyguard_agent\.gateway" },
    @{ Name = "agent-api.pid"; Pattern = "policyguard_agent\.cli" }
)
$allValid = $true
foreach ($target in $targets) {
    $file = Join-Path $root "run\$($target.Name)"
    if (-not (Test-Path $file)) {
        Write-Host "$($target.Name) pid=missing valid=False"
        $allValid = $false
        continue
    }
    $procId = 0
    if (-not [int]::TryParse((Get-Content $file -Raw).Trim(), [ref]$procId)) {
        Write-Host "$($target.Name) pid=invalid valid=False"
        $allValid = $false
        continue
    }
    $info = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
    $alive = [bool]$info
    $valid = [bool]($info -and $info.CommandLine -and $info.CommandLine -match $target.Pattern)
    Write-Host "$($target.Name) pid=$procId alive=$alive valid=$valid"
    if (-not $valid) { $allValid = $false }
}

if (-not $allValid) {
    Write-Host "Services are not running correctly; run start.ps1 first."
    exit 1
}

$agentPython = "python"
$pythonFile = Join-Path $root "run\agent-python.txt"
if (Test-Path $pythonFile) {
    $configured = (Get-Content $pythonFile -Raw).Trim()
    if ($configured -and (Test-Path $configured)) { $agentPython = $configured }
}

$env:PG_PROXY_TOKEN = $token
Push-Location $root
try {
    $result = & $agentPython -c "import os,httpx; t=os.environ['PG_PROXY_TOKEN']; u='https://127.0.0.1:$httpsPort/api/v1/task/__probe__/status'; a=httpx.get(u,headers={'Authorization':'Bearer '+t},verify=False,timeout=8); b=httpx.get(u,verify=False,timeout=8); print(f'no_token={b.status_code} with_token={a.status_code}')" 2>&1
    $code = $LASTEXITCODE
    Write-Host $result
    if ($code -ne 0) { exit $code }
} finally {
    Pop-Location
    Remove-Item Env:PG_PROXY_TOKEN -ErrorAction SilentlyContinue
}

Write-Host "Expected: no_token=401 with_token=404 (probe route absent)"
