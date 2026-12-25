param(
    [string]$Root = "D:\highwall-runtime\platform-lab"
)

$ErrorActionPreference = "Stop"
$env:HIGHWALL_LAB_ROOT = $Root.Replace("\", "/")
$compose = Join-Path $PSScriptRoot "..\compose.yaml"
$failures = [System.Collections.Generic.List[string]]::new()

function Check([string]$Name, [scriptblock]$Test) {
    try {
        if (& $Test) {
            Write-Output "PASS $Name"
        } else {
            $failures.Add($Name)
            Write-Output "FAIL $Name"
        }
    } catch {
        $failures.Add($Name)
        Write-Output "FAIL $Name :: $($_.Exception.Message)"
    }
}

Check "D storage root" {
    Test-Path -LiteralPath $Root -PathType Container
}

Check "compose services healthy" {
    $rows = docker compose -f $compose --profile core --profile observability ps --format json | ConvertFrom-Json
    $expected = @(
        "console-api-1", "console-api-2", "postgres-primary", "postgres-replica",
        "clickhouse", "gateway", "prometheus", "alertmanager"
    )
    $byService = @{}
    foreach ($row in @($rows)) { $byService[[string]$row.Service] = [string]$row.Status }
    $missing = @($expected | Where-Object { -not $byService.ContainsKey($_) -or $byService[$_] -notmatch "Up" })
    $missing.Count -eq 0
}

Check "gateway liveness" {
    (Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:18080/healthz/live" -TimeoutSec 5).StatusCode -eq 200
}

Check "gateway readiness" {
    (Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:18080/healthz/ready" -TimeoutSec 5).StatusCode -eq 200
}

Check "live session contract" {
    $response = Invoke-RestMethod -Uri "http://127.0.0.1:18080/api/v1/session" -TimeoutSec 5
    $response.data.mode -eq "live" -and $response.data.role -eq "admin" -and $response.data.tenants[0] -eq "tenant-demo"
}

Check "Prometheus scrape targets" {
    $targets = (Invoke-RestMethod -Uri "http://127.0.0.1:19090/api/v1/targets" -TimeoutSec 5).data.activeTargets
    @($targets).Count -ge 3 -and @($targets | Where-Object { $_.health -ne "up" }).Count -eq 0
}

Check "Alertmanager ready" {
    (Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:19093/-/ready" -TimeoutSec 5).StatusCode -eq 200
}

Check "PostgreSQL streaming replica" {
    $rows = docker exec highwall-lab-postgres-primary psql -U highwall -d highwall -Atc "SELECT state FROM pg_stat_replication" 2>$null
    @($rows) -contains "streaming"
}

if ($failures.Count -gt 0) {
    Write-Error "Platform lab verification failed: $($failures -join ', ')"
    exit 1
}

Write-Output "Platform lab verification passed."
