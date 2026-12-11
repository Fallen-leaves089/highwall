# Stop the HighWall APT Workbench demo server.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File subprojects/platform/scripts/stop_workbench_demo.ps1
#   powershell -ExecutionPolicy Bypass -File subprojects/platform/scripts/stop_workbench_demo.ps1 -Port 18094

param(
    [int]$Port = 18093
)

$ErrorActionPreference = 'Stop'

$listener = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if (-not $listener) {
    Write-Host "Nothing is listening on port $Port."
    exit 0
}

$processIds = $listener | Select-Object -ExpandProperty OwningProcess -Unique
foreach ($processId in $processIds) {
    if ($processId -and $processId -gt 0) {
        Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped process $processId on port $Port."
    }
}
