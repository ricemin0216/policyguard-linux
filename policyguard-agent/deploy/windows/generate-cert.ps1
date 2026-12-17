$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$certs = Join-Path $root "certs"
New-Item -ItemType Directory -Force -Path $certs | Out-Null
$crt = Join-Path $certs "tls.crt"
$key = Join-Path $certs "tls.key"

& openssl req -x509 -newkey rsa:2048 -nodes -days 365 `
  -keyout $key -out $crt `
  -subj "/CN=localhost" `
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>$null

if (-not (Test-Path $crt) -or -not (Test-Path $key)) {
    throw "openssl failed to generate certificate"
}
icacls $key /inheritance:r /grant:r "$($env:USERNAME):(R)" | Out-Null
Write-Host "self-signed certificate generated: $crt"
