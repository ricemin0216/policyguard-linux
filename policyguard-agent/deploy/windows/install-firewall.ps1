# Requires an elevated PowerShell. Only needed if PG_LISTEN_HOST is 0.0.0.0.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$envMap = @{}
Get-Content (Join-Path $root ".env") | ForEach-Object {
    if ($_ -match '^\s*([^#=]+)=(.*)$') { $envMap[$matches[1].Trim()] = $matches[2].Trim() }
}
$port = [int]$envMap["PG_HTTPS_PORT"]
$allow = $envMap["PG_ALLOW_CIDRS"] -split ","

Get-NetFirewallRule -DisplayName "PolicyGuard Agent 8443" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName "PolicyGuard Agent 8443" -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort $port -RemoteAddress $allow -Profile Private,Domain | Out-Null
Write-Host "Firewall rule created for TCP $port from: $($allow -join ', ')"
