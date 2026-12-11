# Start the HighWall APT Workbench in demo mode.
#
# The demo mode needs no database, no message bus and no container. The script
# builds the console when the bundle is missing and then serves the console and
# the API from one loopback process.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File subprojects/platform/scripts/start_workbench_demo.ps1
#   powershell -ExecutionPolicy Bypass -File subprojects/platform/scripts/start_workbench_demo.ps1 -SkipBuild

param(
    [string]$BindAddress = '127.0.0.1',
    [int]$Port = 18093,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$platformRoot = Split-Path -Parent $PSScriptRoot
$consoleRoot = Join-Path $platformRoot 'console'
$apiRoot = Join-Path $platformRoot 'console-api'
$distRoot = Join-Path $consoleRoot 'dist'

if (-not (Test-Path (Join-Path $apiRoot 'highwall_console_api'))) {
    throw "The console API package was not found in $apiRoot."
}

if (-not $SkipBuild) {
    if (-not (Test-Path (Join-Path $distRoot 'index.html'))) {
        Write-Host 'Building the workbench console...'
        Push-Location $consoleRoot
        try {
            npm ci
            npm run build
        }
        finally {
            Pop-Location
        }
    }
}

$env:WORKBENCH_MODE = 'demo'
$env:WORKBENCH_API_LISTEN = $BindAddress
$env:WORKBENCH_API_PORT = "$Port"
$env:WORKBENCH_RESPONSE_EXECUTOR = 'simulated'
if (Test-Path (Join-Path $distRoot 'index.html')) {
    $env:WORKBENCH_CONSOLE_DIST = $distRoot
}

Write-Host "Workbench demo: http://$BindAddress`:$Port/ (API under /api/v1)"

Push-Location $apiRoot
try {
    python -m highwall_console_api
}
finally {
    Pop-Location
}
