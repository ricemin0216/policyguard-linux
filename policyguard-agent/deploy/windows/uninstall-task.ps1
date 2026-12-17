[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$TaskName = "PolicyGuardAgent",
    [switch]$StopServices
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-Host "Task '$TaskName' is not registered; nothing to remove."
} elseif (-not (Test-Administrator) -and -not $WhatIfPreference) {
    throw "Removing a scheduled task requires an elevated PowerShell."
} elseif ($PSCmdlet.ShouldProcess($TaskName, "Unregister scheduled task")) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed task '$TaskName'."
}

if ($StopServices) {
    $stop = Join-Path $root "stop.ps1"
    if (Test-Path $stop) {
        if ($PSCmdlet.ShouldProcess("PolicyGuard processes", "Stop services")) {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $stop
        }
    }
}
