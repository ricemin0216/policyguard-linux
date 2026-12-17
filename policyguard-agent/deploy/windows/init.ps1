$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

if (-not (Test-Path "certs")) { New-Item -ItemType Directory -Path "certs" | Out-Null }
if (-not (Test-Path "run")) { New-Item -ItemType Directory -Path "run" | Out-Null }
if (-not (Test-Path "logs")) { New-Item -ItemType Directory -Path "logs" | Out-Null }

$envFile = Join-Path $root ".env"
if (-not (Test-Path $envFile)) {
    $token = & python -c "import secrets; print(secrets.token_hex(24))"
    $lines = @(
        "PG_PROXY_TOKEN=$token",
        "PG_LISTEN_HOST=127.0.0.1",
        "PG_HTTPS_PORT=8443",
        "PG_HTTP_PORT=27080",
        "PG_ALLOW_CIDRS=127.0.0.1/32",
        "POLICY_GUARD_TASK_WORKERS=4",
        "POLICY_GUARD_TASK_TIMEOUT_SECONDS=120",
        "PG_DATA_DIR=D:\monitor\policyguard-agent\.pg_win_data"
    )
    Set-Content -Path $envFile -Value $lines -Encoding UTF8
    icacls $envFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
    Write-Host "created .env with a random token (not displayed)"
}

if (-not (Test-Path "certs\tls.crt") -or -not (Test-Path "certs\tls.key")) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "generate-cert.ps1")
}

Write-Host "init done: $root"
