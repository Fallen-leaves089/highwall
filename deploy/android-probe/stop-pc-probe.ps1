param(
    [string]$RuntimeRoot = "D:\highwall-runtime\android"
)

$ErrorActionPreference = "Stop"
$pidFile = Join-Path $RuntimeRoot "probe-gateway.pid"
if (-not (Test-Path -LiteralPath $pidFile -PathType Leaf)) {
    Write-Output "phone_probe_gateway=stopped"
    exit 0
}

$processId = [int](Get-Content -LiteralPath $pidFile -Raw)
$process = Get-CimInstance Win32_Process -Filter "ProcessId=$processId" -ErrorAction SilentlyContinue
if ($process) {
    if ($process.CommandLine -notlike "*pc-probe-gateway.mjs*") {
        throw "refusing to stop unrelated process $processId"
    }
    Stop-Process -Id $processId -Force
}
Remove-Item -LiteralPath $pidFile -Force
Write-Output "phone_probe_gateway=stopped"
