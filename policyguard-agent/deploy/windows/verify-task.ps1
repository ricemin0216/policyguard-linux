[CmdletBinding()]
param(
    [string]$TaskName = "PolicyGuardAgent",
    [switch]$RunNow,
    [ValidateRange(3, 120)][int]$WaitSeconds = 15
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-Host "Scheduled task '$TaskName' is not registered."
    exit 2
}
$info = Get-ScheduledTaskInfo -TaskName $TaskName

Write-Host "Task       : $($task.TaskName)"
Write-Host "State      : $($task.State)"
Write-Host "Principal  : $($task.Principal.UserId) / $($task.Principal.LogonType) / $($task.Principal.RunLevel)"
Write-Host "Action     : $($task.Actions.Execute) $($task.Actions.Arguments)"
Write-Host "Work dir   : $($task.Actions.WorkingDirectory)"
foreach ($trigger in $task.Triggers) {
    $delay = if ($trigger.Delay) { $trigger.Delay } else { "-" }
    Write-Host "Trigger    : $($trigger.CimClass.CimClassName) delay=$delay"
}
Write-Host "Last run   : $($info.LastRunTime)"
Write-Host "Last result: $($info.LastTaskResult) (0x$('{0:X8}' -f $info.LastTaskResult))"
Write-Host "Next run   : $($info.NextRunTime)"

if ($RunNow) {
    Write-Host "Starting task now..."
    Start-ScheduledTask -TaskName $TaskName
    for ($i = 0; $i -lt $WaitSeconds; $i++) {
        Start-Sleep -Seconds 1
        $state = (Get-ScheduledTask -TaskName $TaskName).State
        if ($state -ne "Running") { break }
    }
    $info = Get-ScheduledTaskInfo -TaskName $TaskName
    Write-Host "After start: state=$((Get-ScheduledTask -TaskName $TaskName).State) result=$($info.LastTaskResult)"
    $status = Join-Path $root "status.ps1"
    if (Test-Path $status) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $status
    }
}

if ($info.LastTaskResult -ne 0 -and $info.LastTaskResult -ne 267011) {
    Write-Warning "Last task result is not success. See logs\task.log and logs\*.err.log."
    exit 1
}
