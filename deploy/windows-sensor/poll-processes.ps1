<#
.SYNOPSIS
Backward-compatible entrypoint for the HighWall Windows process sensor.

.DESCRIPTION
This wrapper preserves the original deploy/windows-sensor/poll-processes.ps1
path. New integrations may call src/HighWall.ProcessSensor.ps1 directly.
#>
$ErrorActionPreference = "Stop"
$entrypoint = [IO.Path]::Combine($PSScriptRoot, "src", "HighWall.ProcessSensor.ps1")
& $entrypoint @args
$succeeded = $?
if (-not $succeeded) {
    exit 1
}
