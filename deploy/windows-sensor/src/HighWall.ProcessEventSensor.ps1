<#
.SYNOPSIS
Streams Windows process-start events, including short-lived processes.

.DESCRIPTION
This optional privileged adapter subscribes to Win32_ProcessStartTrace and writes
canonical EDR JSONL records. It requires an administrator or a specifically
delegated WMI event identity. It never attempts to elevate itself.

.NOTES
The output contract is documented in docs/OUTPUT-CONTRACT.md and
schema/process-event.schema.json.
#>
param(
    [string]$Output = "",
    [int]$MaxEvents = 1000000,
    [long]$MaxOutputBytes = 52428800,
    [int]$MaxWaitSeconds = 0,
    [string]$ReadyFile = ""
)

$ErrorActionPreference = "Stop"
$defaultDataRoot = [IO.Path]::Combine(
    [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData),
    "HighWall",
    "WindowsProcessSensor"
)
if ([string]::IsNullOrWhiteSpace($Output)) {
    $Output = [IO.Path]::Combine($defaultDataRoot, "windows-edr.jsonl")
}
if ($MaxEvents -lt 1 -or $MaxEvents -gt 10000000) {
    throw "MaxEvents must be between 1 and 10000000"
}
if ($MaxOutputBytes -lt 1048576 -or $MaxOutputBytes -gt 1073741824) {
    throw "MaxOutputBytes must be between 1 MiB and 1 GiB"
}
if ($MaxWaitSeconds -lt 0 -or $MaxWaitSeconds -gt 86400) {
    throw "MaxWaitSeconds must be between 0 and 86400"
}
$outputParent = Split-Path -Parent $Output
New-Item -ItemType Directory -Path $outputParent -Force | Out-Null

function Get-Sha256Hex([string]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
        return (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") }) -join "")
    } finally {
        $sha.Dispose()
    }
}

function ConvertTo-CanonicalProcessName([string]$Name) {
    if (-not $Name) {
        return ""
    }
    $base = $Name.Replace("\", "/").Split("/")[-1].ToLowerInvariant()
    $safe = [regex]::Replace($base, "[^a-z0-9._+-]", "_")
    if (-not $safe) {
        return ""
    }
    return $safe.Substring(0, [Math]::Min(256, $safe.Length))
}

function Get-EventUtcTime($Event) {
    if ($Event.PSObject.Properties.Name -contains "TIME_CREATED" -and $Event.TIME_CREATED) {
        $raw = [uint64]$Event.TIME_CREATED
        if ($raw -gt 116444736000000000) {
            return [DateTime]::FromFileTimeUtc([int64]$raw)
        }
    }
    return [DateTime]::UtcNow
}

$deviceHash = Get-Sha256Hex($env:COMPUTERNAME.ToLowerInvariant())
$deviceId = "win-" + $deviceHash.Substring(0, 16)
$assetId = "asset-windows-" + $deviceHash.Substring(0, 12)
$sourceIdentifier = "HighWall-ProcessStart-" + [Guid]::NewGuid().ToString("N")
$subscribed = $false
$started = [Diagnostics.Stopwatch]::StartNew()
$emitted = 0
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$seenOrder = [System.Collections.Generic.Queue[string]]::new()
$knownNames = @{}
$knownGenerations = @{}
$knownOrder = [System.Collections.Generic.Queue[object]]::new()
$generationCounter = [int64]0

try {
    Register-CimIndicationEvent `
        -Namespace "root/cimv2" `
        -Query "SELECT * FROM Win32_ProcessStartTrace" `
        -SourceIdentifier $sourceIdentifier `
        -ErrorAction Stop | Out-Null
    $subscribed = $true
    if (-not [string]::IsNullOrWhiteSpace($ReadyFile)) {
        $readyParent = Split-Path -Parent $ReadyFile
        if ($readyParent) {
            New-Item -ItemType Directory -Path $readyParent -Force | Out-Null
        }
        [IO.File]::WriteAllText(
            $ReadyFile,
            "pid=$PID`r`nready_at=$((Get-Date).ToUniversalTime().ToString('o'))`r`n",
            [Text.Encoding]::ASCII
        )
    }

    while ($emitted -lt $MaxEvents) {
        if ($MaxWaitSeconds -gt 0 -and $started.Elapsed.TotalSeconds -ge $MaxWaitSeconds) {
            break
        }
        $event = Wait-Event -SourceIdentifier $sourceIdentifier -Timeout 1
        if (-not $event) {
            continue
        }
        try {
            $native = $event.SourceEventArgs.NewEvent
            $processId = [int]$native.ProcessID
            if ($processId -le 0) {
                continue
            }
            $processName = ConvertTo-CanonicalProcessName ([string]$native.ProcessName)
            $parentId = 0
            if ($native.PSObject.Properties.Name -contains "ParentProcessID") {
                $parentId = [int]$native.ParentProcessID
            }
            $parentName = ""
            if ($parentId -gt 0 -and $knownNames.ContainsKey($parentId)) {
                $parentName = [string]$knownNames[$parentId]
            }
            $observed = Get-EventUtcTime $native
            $sourceEventId = "winproc-$($deviceHash.Substring(0, 12))-$processId-" +
                $observed.ToString("yyyyMMddHHmmssfff")
            if ($seen.Contains($sourceEventId)) {
                continue
            }
            [void]$seen.Add($sourceEventId)
            $seenOrder.Enqueue($sourceEventId)
            while ($seenOrder.Count -gt 4096) {
                $expiredId = $seenOrder.Dequeue()
                [void]$seen.Remove($expiredId)
            }
            $generationCounter++
            $knownNames[$processId] = $processName
            $knownGenerations[$processId] = $generationCounter
            $knownOrder.Enqueue([PSCustomObject]@{
                ProcessId = $processId
                Generation = $generationCounter
            })
            while ($knownOrder.Count -gt 8192) {
                $expired = $knownOrder.Dequeue()
                if (
                    $knownGenerations.ContainsKey($expired.ProcessId) -and
                    $knownGenerations[$expired.ProcessId] -eq $expired.Generation
                ) {
                    [void]$knownNames.Remove($expired.ProcessId)
                    [void]$knownGenerations.Remove($expired.ProcessId)
                }
            }
            $record = [ordered]@{
                source_event_id = $sourceEventId
                observed_at = $observed.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
                event_type = "process_activity"
                asset_id = $assetId
                device_id = $deviceId
                user_id = ""
                parent_name = $parentName
                process_name = $processName
                command_line_hash = ""
                technique_candidates = @()
            }
            $line = ($record | ConvertTo-Json -Compress -Depth 4) + "`n"
            $existingBytes = if (Test-Path -LiteralPath $Output -PathType Leaf) {
                (Get-Item -LiteralPath $Output).Length
            } else {
                0
            }
            $newBytes = [Text.UTF8Encoding]::new($false).GetByteCount($line)
            if (($existingBytes + $newBytes) -gt $MaxOutputBytes) {
                throw "output would exceed MaxOutputBytes; consume and rotate $Output before continuing"
            }
            [IO.File]::AppendAllText(
                $Output,
                $line,
                [Text.UTF8Encoding]::new($false)
            )
            $emitted++
        } finally {
            Remove-Event -EventIdentifier $event.EventIdentifier -ErrorAction SilentlyContinue
        }
    }
    Write-Output "windows_process_event emitted=$emitted max_wait_reached=$($MaxWaitSeconds -gt 0 -and $started.Elapsed.TotalSeconds -ge $MaxWaitSeconds)"
} finally {
    if ($subscribed) {
        Unregister-Event -SourceIdentifier $sourceIdentifier -ErrorAction SilentlyContinue
    }
}
