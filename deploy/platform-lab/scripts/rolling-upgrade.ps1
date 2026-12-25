param(
    [ValidateSet("Rebuild", "Rollback")][string]$Mode = "Rebuild",
    [string]$Root = "D:\highwall-runtime\platform-lab"
)

$ErrorActionPreference = "Stop"
$env:HIGHWALL_LAB_ROOT = $Root.Replace("\", "/")
$compose = Join-Path $PSScriptRoot "..\compose.yaml"
$stateDirectory = Join-Path $Root "releases"
$stateFile = Join-Path $stateDirectory "previous-images.json"
$services = @("console-api-1", "console-api-2")

function Image-Name([string]$Service) {
    return "highwall-platform-lab-$Service`:latest"
}

function Wait-Healthy([string]$Service) {
    $container = "highwall-lab-$Service"
    for ($i = 0; $i -lt 90; $i++) {
        $status = docker inspect -f "{{.State.Health.Status}}" $container 2>$null
        if ($status -eq "healthy") { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Apply-Image([string]$Service, [string]$ImageId) {
    docker tag $ImageId (Image-Name $Service)
    if ($LASTEXITCODE -ne 0) { throw "could not tag rollback image for $Service" }
    docker compose -f $compose --profile core up -d --no-deps --no-build --force-recreate $Service
    if ($LASTEXITCODE -ne 0 -or -not (Wait-Healthy $Service)) {
        throw "could not restore image for $Service"
    }
}

New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null

if ($Mode -eq "Rollback") {
    if (-not (Test-Path -LiteralPath $stateFile -PathType Leaf)) {
        throw "rollback state file does not exist: $stateFile"
    }
    $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
    foreach ($service in $services) {
        Apply-Image $service ([string]$state.$service)
    }
    Write-Output "rolling_rollback=passed"
    exit 0
}

$previous = @{}
foreach ($service in $services) {
    $previous[$service] = (docker image inspect (Image-Name $service) --format "{{.Id}}").Trim()
}
$previous | ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding utf8

try {
    foreach ($service in $services) {
        Write-Output "upgrading $service"
        docker compose -f $compose --profile core up -d --no-deps --build $service
        if ($LASTEXITCODE -ne 0 -or -not (Wait-Healthy $service)) {
            throw "upgrade failed for $service"
        }
        $ready = (Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:18080/healthz/ready" -TimeoutSec 5).StatusCode
        if ($ready -ne 200) { throw "gateway readiness failed after upgrading $service" }
    }
} catch {
    Write-Output "upgrade failed; rolling back"
    foreach ($service in $services) {
        Apply-Image $service ([string]$previous[$service])
    }
    throw
}

Write-Output "rolling_upgrade=passed"
