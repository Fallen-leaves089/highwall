param(
    [string]$Root = "D:\highwall-runtime\platform-lab"
)

$ErrorActionPreference = "Stop"
$env:HIGHWALL_LAB_ROOT = $Root.Replace("\", "/")
$compose = Join-Path $PSScriptRoot "..\compose.yaml"

function Wait-Healthy([string]$Container) {
    for ($i = 0; $i -lt 60; $i++) {
        $status = docker inspect -f "{{.State.Health.Status}}" $Container 2>$null
        if ($status -eq "healthy") { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

docker compose -f $compose --profile core stop console-api-1 | Out-Null
try {
    Start-Sleep -Seconds 8
    $success = 0
    for ($i = 0; $i -lt 12; $i++) {
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:18080/healthz/ready" -TimeoutSec 3
            if ($response.StatusCode -eq 200) { $success += 1 }
        } catch {
        }
    }
    Write-Output "gateway_ready_during_failure=$success/12"
    if ($success -ne 12) { throw "gateway did not remain ready during API instance failure" }
} finally {
    docker compose -f $compose --profile core start console-api-1 | Out-Null
}

if (-not (Wait-Healthy "highwall-lab-console-api-1")) {
    throw "recovered API instance did not become healthy"
}

$ready = (Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:18080/healthz/ready" -TimeoutSec 5).StatusCode
if ($ready -ne 200) { throw "gateway did not recover" }
Write-Output "api_failover_drill=passed recovered_instance=healthy gateway=$ready"
