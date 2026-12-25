param(
    [int]$DurationMinutes = 480,
    [int]$IntervalMilliseconds = 1000,
    [string]$BaseUrl = "http://127.0.0.1:18080",
    [string]$Output = "",
    [int]$RequestTimeoutSeconds = 5
)

$ErrorActionPreference = "Stop"
if ($DurationMinutes -lt 1) {
    throw "DurationMinutes must be positive"
}
if ($IntervalMilliseconds -lt 100) {
    throw "IntervalMilliseconds must be at least 100"
}
if (-not $Output) {
    $root = "D:\highwall-runtime\platform-lab\drills"
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $Output = Join-Path $root ("gateway-soak-{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
}
if (Test-Path -LiteralPath $Output) {
    throw "soak output already exists: $Output"
}
$outputParent = Split-Path -Parent $Output
if ($outputParent) {
    New-Item -ItemType Directory -Path $outputParent -Force | Out-Null
}

$paths = @(
    "/healthz/ready",
    "/api/v1/health",
    "/api/v1/session",
    "/api/v1/cases?limit=25"
)
$startedAt = (Get-Date).ToUniversalTime()
$deadline = [DateTime]::UtcNow.AddMinutes($DurationMinutes)
$durations = [System.Collections.Generic.List[double]]::new()
$errorSamples = [System.Collections.Generic.List[object]]::new()
$requests = 0
$errors = 0
$requestIndex = 0

Write-Output ("soak_started at={0:o} duration_minutes={1} interval_ms={2}" -f $startedAt, $DurationMinutes, $IntervalMilliseconds)
while ([DateTime]::UtcNow -lt $deadline) {
    $path = $paths[$requestIndex % $paths.Count]
    $requestIndex += 1
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $status = 0
    $failure = ""
    try {
        $response = Invoke-WebRequest -UseBasicParsing `
            -Uri ($BaseUrl.TrimEnd("/") + $path) `
            -TimeoutSec $RequestTimeoutSeconds
        $status = [int]$response.StatusCode
        if ($status -lt 200 -or $status -ge 400) {
            $failure = "unexpected_status_$status"
        }
    } catch {
        $failure = $_.Exception.Message
        if ($_.Exception.Response) {
            try {
                $status = [int]$_.Exception.Response.StatusCode
            } catch {
                $status = 0
            }
        }
    } finally {
        $watch.Stop()
    }
    $requests += 1
    $duration = $watch.Elapsed.TotalMilliseconds
    $durations.Add($duration)
    if ($failure) {
        $errors += 1
        if ($errorSamples.Count -lt 50) {
            $errorSamples.Add([PSCustomObject]@{
                at = (Get-Date).ToUniversalTime().ToString("o")
                path = $path
                status = $status
                duration_ms = [Math]::Round($duration, 3)
                error = $failure
            })
        }
    }
    if ($requests % 300 -eq 0) {
        Write-Output ("soak_progress requests={0} errors={1}" -f $requests, $errors)
    }
    $remaining = $IntervalMilliseconds - [int]$duration
    if ($remaining -gt 0) {
        Start-Sleep -Milliseconds $remaining
    }
}

$sorted = @($durations | Sort-Object)
function Get-Percentile([double[]]$Values, [double]$Percentile) {
    if ($Values.Count -eq 0) {
        return 0
    }
    $index = [Math]::Min(
        $Values.Count - 1,
        [Math]::Max(0, [Math]::Ceiling($Percentile * $Values.Count) - 1)
    )
    return [Math]::Round($Values[$index], 3)
}

$finishedAt = (Get-Date).ToUniversalTime()
$summary = [PSCustomObject]@{
    started_at = $startedAt.ToString("o")
    finished_at = $finishedAt.ToString("o")
    duration_minutes = $DurationMinutes
    interval_milliseconds = $IntervalMilliseconds
    base_url = $BaseUrl
    requests = $requests
    errors = $errors
    success_rate = if ($requests -gt 0) { [Math]::Round(1 - ($errors / $requests), 6) } else { 0 }
    latency_ms = [PSCustomObject]@{
        average = if ($requests -gt 0) { [Math]::Round(($durations | Measure-Object -Average).Average, 3) } else { 0 }
        p95 = Get-Percentile $sorted 0.95
        p99 = Get-Percentile $sorted 0.99
        maximum = if ($sorted.Count -gt 0) { [Math]::Round($sorted[-1], 3) } else { 0 }
    }
    error_samples = @($errorSamples)
}
$summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Output -Encoding utf8
Write-Output ("soak_finished output={0} requests={1} errors={2} success_rate={3}" -f $Output, $requests, $errors, $summary.success_rate)
