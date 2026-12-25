param(
    [string]$Output = "D:\highwall-runtime\platform-lab\sources\windows-edr.jsonl",
    [string]$StateFile = "D:\highwall-runtime\platform-lab\sources\windows-process-state.json",
    [int]$MaxEvents = 100,
    [long]$MaxOutputBytes = 52428800,
    [switch]$IncludeExisting
)

$ErrorActionPreference = "Stop"
if ($MaxEvents -lt 1 -or $MaxEvents -gt 1000) {
    throw "MaxEvents must be between 1 and 1000"
}
if ($MaxOutputBytes -lt 1048576 -or $MaxOutputBytes -gt 1073741824) {
    throw "MaxOutputBytes must be between 1 MiB and 1 GiB"
}
$outputParent = Split-Path -Parent $Output
$stateParent = Split-Path -Parent $StateFile
New-Item -ItemType Directory -Path $outputParent -Force | Out-Null
New-Item -ItemType Directory -Path $stateParent -Force | Out-Null

function Get-Sha256Hex([string]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
        return (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") }) -join "")
    } finally {
        $sha.Dispose()
    }
}

function Get-ProcessKey($Process) {
    $created = ([DateTime]$Process.CreationDate).ToUniversalTime().ToString("o")
    return "$($Process.ProcessId)|$created"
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

$deviceHash = Get-Sha256Hex($env:COMPUTERNAME.ToLowerInvariant())
$deviceId = "win-" + $deviceHash.Substring(0, 16)
$assetId = "asset-windows-" + $deviceHash.Substring(0, 12)
$previous = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$hasState = Test-Path -LiteralPath $StateFile -PathType Leaf
if ($hasState) {
    $saved = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
    foreach ($key in @($saved)) {
        if ($key -is [string] -and $key) {
            [void]$previous.Add($key)
        }
    }
}

$processes = @(
    Get-CimInstance Win32_Process |
        Where-Object { $_.CreationDate -and $_.ProcessId -gt 0 }
)
$byPid = @{}
$newProcesses = [System.Collections.Generic.List[object]]::new()
foreach ($process in $processes) {
    $byPid[[int]$process.ProcessId] = $process
    $key = Get-ProcessKey $process
    if (-not $previous.Contains($key)) {
        $newProcesses.Add($process)
    }
}

$baselineOnly = (-not $hasState) -and (-not $IncludeExisting)
if ($baselineOnly) {
    $selected = @()
} elseif ($IncludeExisting -and -not $hasState) {
    $selected = @(
        $newProcesses |
            Sort-Object CreationDate -Descending |
            Select-Object -First $MaxEvents
    )
} else {
    $selected = @(
        $newProcesses |
            Sort-Object CreationDate |
            Select-Object -First $MaxEvents
    )
}

$records = [System.Collections.Generic.List[string]]::new()
foreach ($process in $selected) {
    $created = ([DateTime]$process.CreationDate).ToUniversalTime()
    $parentName = ""
    if ($byPid.ContainsKey([int]$process.ParentProcessId)) {
        $parentName = ConvertTo-CanonicalProcessName ([string]$byPid[[int]$process.ParentProcessId].Name)
    }
    $userHash = ""
    try {
        $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwner -ErrorAction Stop
        if ($owner.ReturnValue -eq 0 -and $owner.User) {
            $identity = "$($owner.Domain)\$($owner.User)"
            $identityHash = Get-Sha256Hex -Value $identity
            $userHash = "user-" + $identityHash.Substring(0, 16)
        }
    } catch {
        $userHash = ""
    }
    $commandLineHash = ""
    if ($process.CommandLine) {
        $commandLineHash = Get-Sha256Hex([string]$process.CommandLine)
    }
    $record = [ordered]@{
        source_event_id = "winproc-$($deviceHash.Substring(0, 12))-$($process.ProcessId)-$($created.ToString('yyyyMMddHHmmssfff'))"
        observed_at = $created.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        event_type = "process_activity"
        asset_id = $assetId
        device_id = $deviceId
        user_id = $userHash
        parent_name = $parentName
        process_name = ConvertTo-CanonicalProcessName ([string]$process.Name)
        command_line_hash = $commandLineHash
        technique_candidates = @()
    }
    $records.Add(($record | ConvertTo-Json -Compress -Depth 4))
}

if ($records.Count -gt 0) {
    $text = ($records -join "`n") + "`n"
    $existingBytes = if (Test-Path -LiteralPath $Output -PathType Leaf) {
        (Get-Item -LiteralPath $Output).Length
    } else {
        0
    }
    $newBytes = [Text.UTF8Encoding]::new($false).GetByteCount($text)
    if (($existingBytes + $newBytes) -gt $MaxOutputBytes) {
        throw "output would exceed MaxOutputBytes; consume and rotate $Output before continuing"
    }
    [System.IO.File]::AppendAllText(
        $Output,
        $text,
        [System.Text.UTF8Encoding]::new($false)
    )
}

$nextState = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$selectedKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($process in $selected) {
    [void]$selectedKeys.Add((Get-ProcessKey $process))
}
foreach ($process in $processes) {
    $key = Get-ProcessKey $process
    if ($previous.Contains($key) -or $selectedKeys.Contains($key) -or $baselineOnly) {
        [void]$nextState.Add($key)
    }
}
$stateLines = @($nextState | Sort-Object)
$temporary = "$StateFile.tmp.$PID"
[System.IO.File]::WriteAllText(
    $temporary,
    (ConvertTo-Json -InputObject $stateLines -Depth 3),
    [System.Text.UTF8Encoding]::new($false)
)
Move-Item -LiteralPath $temporary -Destination $StateFile -Force

$remaining = if ($baselineOnly) { 0 } else { [Math]::Max(0, $newProcesses.Count - $records.Count) }
Write-Output "windows_process_poll emitted=$($records.Count) remaining_new=$remaining state_keys=$($nextState.Count)"
