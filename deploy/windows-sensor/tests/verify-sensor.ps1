param(
    [switch]$KeepTemporaryFiles
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
$entrypoint = [IO.Path]::Combine($projectRoot, "poll-processes.ps1")
$sourcePath = [IO.Path]::Combine($projectRoot, "src", "HighWall.ProcessSensor.ps1")
$adapterPath = [IO.Path]::Combine(
    $projectRoot, "src", "adapters", "Win32Process.psm1"
)
$schemaPath = [IO.Path]::Combine($projectRoot, "schema", "process-event.schema.json")
$buildScript = [IO.Path]::Combine($projectRoot, "scripts", "build-release.ps1")
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryRoot = [IO.Path]::Combine(
    $temporaryBase,
    "highwall-windows-sensor-test-" + [Guid]::NewGuid().ToString("N")
)
$temporaryPrefix = [IO.Path]::GetFullPath($temporaryRoot)

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Invoke-Sensor(
    [string]$Output,
    [string]$StateFile,
    [int]$MaxEvents = 20,
    [long]$MaxOutputBytes = 1048576,
    [switch]$IncludeExisting,
    [string]$Entrypoint = $releaseEntrypoint
) {
    $arguments = @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $Entrypoint,
        "-Output", $Output, "-StateFile", $StateFile,
        "-MaxEvents", [string]$MaxEvents,
        "-MaxOutputBytes", [string]$MaxOutputBytes
    )
    if ($IncludeExisting) {
        $arguments += "-IncludeExisting"
    }
    $process = Start-Process -FilePath "powershell.exe" -ArgumentList $arguments `
        -WindowStyle Hidden -PassThru -Wait
    return $process.ExitCode
}

function Start-MarkerChild([string]$Marker) {
    $scriptPath = [IO.Path]::Combine($temporaryRoot, "$Marker.ps1")
    [IO.File]::WriteAllText(
        $scriptPath,
        "Start-Sleep -Seconds 300",
        [Text.Encoding]::ASCII
    )
    return Start-Process -FilePath "powershell.exe" `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`"" `
        -WindowStyle Hidden -PassThru
}

function Stop-MarkerChild($Process) {
    if ($Process -and -not $Process.HasExited) {
        $Process.Kill()
    }
}

try {
    foreach ($path in @($entrypoint, $sourcePath, $adapterPath, $buildScript)) {
        $tokens = $null
        $parseErrors = $null
        [void][Management.Automation.Language.Parser]::ParseFile(
            $path, [ref]$tokens, [ref]$parseErrors
        )
        Assert-Condition ($parseErrors.Count -eq 0) "PowerShell parse failed: $path"
    }

    $schema = Get-Content -LiteralPath $schemaPath -Raw | ConvertFrom-Json
    $requiredFields = @($schema.required)
    Assert-Condition ($requiredFields.Count -eq 10) "Output schema field count changed"

    $releaseDirectory = [IO.Path]::Combine($temporaryRoot, "release")
    & $buildScript -OutputDirectory $releaseDirectory | Out-Null
    $releaseEntrypoint = [IO.Path]::Combine(
        $releaseDirectory, "HighWall.ProcessSensor.ps1"
    )
    $eventRelease = [IO.Path]::Combine(
        $releaseDirectory, "HighWall.ProcessEventSensor.ps1"
    )
    Assert-Condition (
        Test-Path -LiteralPath $releaseEntrypoint -PathType Leaf
    ) "Release build did not produce the single-file artifact"
    Assert-Condition (
        Test-Path -LiteralPath $eventRelease -PathType Leaf
    ) "Release build did not produce the event-mode artifact"
    $checksumPath = [IO.Path]::Combine($releaseDirectory, "SHA256SUMS")
    Assert-Condition (
        Test-Path -LiteralPath $checksumPath -PathType Leaf
    ) "Release build did not produce SHA256SUMS"
    $expectedReleaseHash = (
        (Get-Content -LiteralPath $checksumPath -Raw).Trim() -split '\s+'
    )[0].ToLowerInvariant()
    $actualReleaseHash = (
        Get-FileHash -LiteralPath $releaseEntrypoint -Algorithm SHA256
    ).Hash.ToLowerInvariant()
    Assert-Condition (
        $expectedReleaseHash -eq $actualReleaseHash
    ) "SHA256SUMS does not match the release artifact"
    $expectedEventHash = (
        (Get-Content -LiteralPath $checksumPath | Select-Object -Last 1).Trim() -split '\s+'
    )[0].ToLowerInvariant()
    $actualEventHash = (
        Get-FileHash -LiteralPath $eventRelease -Algorithm SHA256
    ).Hash.ToLowerInvariant()
    Assert-Condition (
        $expectedEventHash -eq $actualEventHash
    ) "SHA256SUMS does not match the event artifact"
    $tokens = $null
    $parseErrors = $null
    [void][Management.Automation.Language.Parser]::ParseFile(
        $releaseEntrypoint, [ref]$tokens, [ref]$parseErrors
    )
    Assert-Condition ($parseErrors.Count -eq 0) "Release bundle failed parsing"

    Import-Module -Name $adapterPath -Force
    $snapshot = @(Get-HighWallWindowsProcessSnapshot)
    Assert-Condition ($snapshot.Count -gt 0) "Adapter returned an empty process snapshot"
    foreach ($required in @(
        "ProcessId", "CreationDate", "Name", "ParentProcessId",
        "ParentName", "UserIdentity", "CommandLine", "NativeProcess"
    )) {
        Assert-Condition (
            $snapshot[0].PSObject.Properties.Name -contains $required
        ) "Adapter field missing: $required"
    }
    Assert-Condition (
        [bool](Get-Command -Name Get-HighWallWindowsProcessOwner -ErrorAction SilentlyContinue)
    ) "Adapter owner resolver is missing"

    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
    $baselineOutput = [IO.Path]::Combine($temporaryRoot, "baseline.jsonl")
    $baselineState = [IO.Path]::Combine($temporaryRoot, "baseline-state.json")
    Assert-Condition (
        (Invoke-Sensor -Output $baselineOutput -StateFile $baselineState `
            -Entrypoint $entrypoint) -eq 0
    ) "Baseline run failed"
    Assert-Condition (
        -not (Test-Path -LiteralPath $baselineOutput) -or
        (Get-Item -LiteralPath $baselineOutput).Length -eq 0
    ) "Baseline emitted pre-existing processes"
    Assert-Condition (
        Test-Path -LiteralPath $baselineState -PathType Leaf
    ) "Baseline state was not created"

    $marker = "hw-private-marker-" + [Guid]::NewGuid().ToString("N")
    $child = Start-MarkerChild $marker
    try {
        Start-Sleep -Milliseconds 500
        $output = [IO.Path]::Combine($temporaryRoot, "events.jsonl")
        Assert-Condition (
            (Invoke-Sensor -Output $output -StateFile $baselineState -MaxEvents 20) -eq 0
        ) "Incremental run failed"
        $lines = @(Get-Content -LiteralPath $output | Where-Object { $_ })
        Assert-Condition ($lines.Count -gt 0 -and $lines.Count -le 20) `
            "Unexpected event count: $($lines.Count)"
        $raw = $lines -join "`n"
        Assert-Condition (-not $raw.Contains($marker)) `
            "Raw command line leaked into sensor output"

        $events = @($lines | ForEach-Object { $_ | ConvertFrom-Json })
        $expectedProperties = @($requiredFields | Sort-Object)
        foreach ($event in $events) {
            $actualProperties = @($event.PSObject.Properties.Name | Sort-Object)
            Assert-Condition (
                @(Compare-Object $expectedProperties $actualProperties).Count -eq 0
            ) "Event fields do not match the published schema"
            Assert-Condition (
                $event.source_event_id -match '^winproc-[0-9a-f]{12}-[0-9]+-[0-9]{17}$'
            ) "Invalid source_event_id"
            Assert-Condition (
                $event.command_line_hash -match '^(?:[0-9a-f]{64})?$'
            ) "Invalid command_line_hash"
        }
        $expectedId = "^winproc-[0-9a-f]{12}-$($child.Id)-[0-9]{17}$"
        Assert-Condition (
            @($events | Where-Object { $_.source_event_id -match $expectedId }).Count -eq 1
        ) "Created child process was not observed"
    } finally {
        Stop-MarkerChild $child
    }

    $limitedOutput = [IO.Path]::Combine($temporaryRoot, "limited.jsonl")
    $limitedState = [IO.Path]::Combine($temporaryRoot, "limited-state.json")
    Assert-Condition (
        (Invoke-Sensor -Output $limitedOutput -StateFile $limitedState) -eq 0
    ) "Limited baseline run failed"
    $limitedChild = Start-MarkerChild ("hw-limit-" + [Guid]::NewGuid().ToString("N"))
    try {
        Start-Sleep -Milliseconds 500
        Assert-Condition (
            (Invoke-Sensor -Output $limitedOutput -StateFile $limitedState `
                -MaxEvents 1) -eq 0
        ) "Limited incremental run failed"
        $limitedLines = @(Get-Content -LiteralPath $limitedOutput | Where-Object { $_ })
        Assert-Condition ($limitedLines.Count -eq 1) `
            "MaxEvents=1 was not enforced"
    } finally {
        Stop-MarkerChild $limitedChild
    }

    $capOutput = [IO.Path]::Combine($temporaryRoot, "cap.jsonl")
    $capState = [IO.Path]::Combine($temporaryRoot, "cap-state.json")
    Assert-Condition (
        (Invoke-Sensor -Output $capOutput -StateFile $capState) -eq 0
    ) "Cap baseline run failed"
    [IO.File]::WriteAllBytes($capOutput, (New-Object byte[] 1048576))
    $stateHashBefore = (Get-FileHash -LiteralPath $capState -Algorithm SHA256).Hash
    $capChild = Start-MarkerChild ("hw-cap-" + [Guid]::NewGuid().ToString("N"))
    try {
        Start-Sleep -Milliseconds 500
        Assert-Condition (
            (Invoke-Sensor -Output $capOutput -StateFile $capState `
                -MaxOutputBytes 1048576) -ne 0
        ) "Output cap did not fail closed"
    } finally {
        Stop-MarkerChild $capChild
    }
    Assert-Condition (
        (Get-Item -LiteralPath $capOutput).Length -eq 1048576
    ) "Output cap changed the protected file"
    Assert-Condition (
        (Get-FileHash -LiteralPath $capState -Algorithm SHA256).Hash -eq $stateHashBefore
    ) "Output cap advanced process state"

    Write-Output "Windows process sensor verification passed: events=$($events.Count) schema=ok privacy=ok limits=ok"
} finally {
    if (-not $KeepTemporaryFiles -and (Test-Path -LiteralPath $temporaryPrefix)) {
        $leaf = Split-Path -Leaf $temporaryPrefix
        if (
            $temporaryPrefix.StartsWith(
                $temporaryBase, [StringComparison]::OrdinalIgnoreCase
            ) -and $leaf.StartsWith("highwall-windows-sensor-test-")
        ) {
            Remove-Item -LiteralPath $temporaryPrefix -Recurse -Force
        }
    }
}
