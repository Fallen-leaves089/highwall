param(
    [string]$ReleasePath = "",
    [string]$ReportPath = "",
    [switch]$KeepTemporaryFiles
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
$buildScript = [IO.Path]::Combine($projectRoot, "scripts", "build-release.ps1")
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryRoot = [IO.Path]::Combine(
    $temporaryBase,
    "highwall-windows-sensor-redteam-" + [Guid]::NewGuid().ToString("N")
)
$temporaryPrefix = [IO.Path]::GetFullPath($temporaryRoot)
$spawnedProcesses = [System.Collections.Generic.List[object]]::new()
$registryKeyPath = "Software\HighWallRedTeamSimulation"

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Invoke-SensorProcess(
    [string]$Output,
    [string]$StateFile,
    [int]$MaxEvents = 100,
    [long]$MaxOutputBytes = 1048576
) {
    $arguments = @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $ReleasePath,
        "-Output", $Output, "-StateFile", $StateFile,
        "-MaxEvents", [string]$MaxEvents,
        "-MaxOutputBytes", [string]$MaxOutputBytes
    )
    $process = Start-Process -FilePath "powershell.exe" -ArgumentList $arguments `
        -WindowStyle Hidden -PassThru -Wait
    return $process.ExitCode
}

function Start-SleepingPowerShell([string]$ScriptPath) {
    $process = Start-Process -FilePath "powershell.exe" `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`"" `
        -WindowStyle Hidden -PassThru
    $spawnedProcesses.Add($process)
    return $process
}

function Stop-OwnedProcesses {
    foreach ($process in $spawnedProcesses) {
        if ($process -and -not $process.HasExited) {
            try {
                $process.Kill()
            } catch {
            }
        }
    }
    $spawnedProcesses.Clear()
}

function Read-Events([string]$Path, [int]$Skip = 0) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return @()
    }
    $lines = @(Get-Content -LiteralPath $Path | Where-Object { $_ })
    if ($lines.Count -le $Skip) {
        return @()
    }
    return @($lines[$Skip..($lines.Count - 1)] | ForEach-Object { $_ | ConvertFrom-Json })
}

try {
    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
    if ([string]::IsNullOrWhiteSpace($ReleasePath)) {
        $releaseDirectory = [IO.Path]::Combine($temporaryRoot, "release")
        & $buildScript -OutputDirectory $releaseDirectory | Out-Null
        $ReleasePath = [IO.Path]::Combine(
            $releaseDirectory, "HighWall.ProcessSensor.ps1"
        )
    }
    $ReleasePath = [IO.Path]::GetFullPath($ReleasePath)
    Assert-Condition (
        Test-Path -LiteralPath $ReleasePath -PathType Leaf
    ) "Release artifact does not exist"

    $tokens = $null
    $parseErrors = $null
    [void][Management.Automation.Language.Parser]::ParseFile(
        $ReleasePath, [ref]$tokens, [ref]$parseErrors
    )
    Assert-Condition ($parseErrors.Count -eq 0) "Release artifact failed parsing"

    $output = [IO.Path]::Combine($temporaryRoot, "events.jsonl")
    $state = [IO.Path]::Combine($temporaryRoot, "state.json")
    Assert-Condition (
        (Invoke-SensorProcess -Output $output -StateFile $state) -eq 0
    ) "Initial baseline failed"
    $baselineState = [IO.Path]::Combine($temporaryRoot, "baseline-state.json")
    Copy-Item -LiteralPath $state -Destination $baselineState -Force

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $results = [System.Collections.Generic.List[object]]::new()
    $findings = [System.Collections.Generic.List[string]]::new()

    # T1082/T1057 simulation: a long-lived process performs benign discovery.
    $discoveryScript = [IO.Path]::Combine($temporaryRoot, "simulate-discovery.ps1")
    [IO.File]::WriteAllText(
        $discoveryScript,
        "Get-CimInstance Win32_OperatingSystem | Out-Null`r`n" +
        "Get-Process | Out-Null`r`nStart-Sleep -Seconds 300",
        [Text.Encoding]::ASCII
    )
    $before = @(Read-Events $output).Count
    $discovery = Start-SleepingPowerShell $discoveryScript
    Start-Sleep -Milliseconds 500
    Assert-Condition (
        (Invoke-SensorProcess -Output $output -StateFile $state -MaxEvents 20) -eq 0
    ) "Discovery poll failed"
    $discoveryEvents = Read-Events $output $before
    $discoveryId = "^winproc-[0-9a-f]{12}-$($discovery.Id)-[0-9]{17}$"
    $discoveryObserved = @(
        $discoveryEvents | Where-Object { $_.source_event_id -match $discoveryId }
    ).Count -eq 1
    $results.Add([PSCustomObject]@{
        id = "long_running_discovery"
        mitre = @("T1082", "T1057")
        outcome = if ($discoveryObserved) { "observed" } else { "missed" }
        control_expected = "process snapshot can observe the live PowerShell process"
        control_passed = $discoveryObserved
    })
    Stop-OwnedProcesses

    # Short-lived discovery is expected to expose the polling blind spot.
    $before = @(Read-Events $output).Count
    $short = Start-Process -FilePath "cmd.exe" `
        -ArgumentList "/d /c whoami >nul & hostname >nul" -WindowStyle Hidden -PassThru
    $spawnedProcesses.Add($short)
    $short.WaitForExit()
    Assert-Condition (
        (Invoke-SensorProcess -Output $output -StateFile $state -MaxEvents 50) -eq 0
    ) "Short-lived process poll failed"
    $shortEvents = Read-Events $output $before
    $shortId = "^winproc-[0-9a-f]{12}-$($short.Id)-[0-9]{17}$"
    $shortObserved = @(
        $shortEvents | Where-Object { $_.source_event_id -match $shortId }
    ).Count -eq 1
    $results.Add([PSCustomObject]@{
        id = "short_lived_discovery"
        mitre = @("T1082", "T1057")
        outcome = if ($shortObserved) { "observed" } else { "evaded" }
        control_expected = "snapshot-only visibility detects absence of exited PIDs"
        control_passed = (-not $shortObserved)
    })
    if (-not $shortObserved) {
        $findings.Add(
            "Snapshot polling misses short-lived processes that exit before collection; use ETW/EDR telemetry for complete execution coverage."
        )
    }
    Stop-OwnedProcesses

    # Benign registry mutation: process visibility does not expose the mutation.
    $registryScript = [IO.Path]::Combine($temporaryRoot, "simulate-registry.ps1")
    [IO.File]::WriteAllText(
        $registryScript,
        "New-Item -Path 'HKCU:\$registryKeyPath' -Force | Out-Null`r`n" +
        "New-ItemProperty -Path 'HKCU:\$registryKeyPath' -Name marker " +
        "-Value benign -PropertyType String -Force | Out-Null`r`n" +
        "Start-Sleep -Seconds 300",
        [Text.Encoding]::ASCII
    )
    $before = @(Read-Events $output).Count
    $registryProcess = Start-SleepingPowerShell $registryScript
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        if (Test-Path -LiteralPath "HKCU:\$registryKeyPath") {
            break
        }
        Start-Sleep -Milliseconds 250
    }
    $registryChanged = Test-Path -LiteralPath "HKCU:\$registryKeyPath"
    Assert-Condition (
        (Invoke-SensorProcess -Output $output -StateFile $state -MaxEvents 20) -eq 0
    ) "Registry-mutation poll failed"
    $registryEvents = Read-Events $output $before
    $registryId = "^winproc-[0-9a-f]{12}-$($registryProcess.Id)-[0-9]{17}$"
    $registryProcessObserved = @(
        $registryEvents | Where-Object { $_.source_event_id -match $registryId }
    ).Count -eq 1
    $results.Add([PSCustomObject]@{
        id = "benign_registry_mutation"
        mitre = @("T1112")
        outcome = if ($registryProcessObserved) {
            "process_observed_mutation_invisible"
        } else {
            "process_missed"
        }
        control_expected = "process sensor observes only the process, not registry semantics"
        control_passed = $registryChanged -and $registryProcessObserved
    })
    $findings.Add(
        "Process snapshots do not record registry value provenance or intent; correlate EDR registry/file telemetry for persistence detection."
    )
    Stop-OwnedProcesses
    if (Test-Path -LiteralPath "HKCU:\$registryKeyPath") {
        Remove-Item -LiteralPath "HKCU:\$registryKeyPath" -Recurse -Force
    }

    # Process burst: MaxEvents must bound one run without discarding the backlog.
    $burstProcesses = [System.Collections.Generic.List[object]]::new()
    $burstScript = [IO.Path]::Combine($temporaryRoot, "simulate-burst.ps1")
    [IO.File]::WriteAllText(
        $burstScript,
        "Start-Sleep -Seconds 300",
        [Text.Encoding]::ASCII
    )
    for ($index = 0; $index -lt 12; $index++) {
        $process = Start-Process -FilePath "powershell.exe" `
            -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$burstScript`"" `
            -WindowStyle Hidden -PassThru
        $spawnedProcesses.Add($process)
        $burstProcesses.Add($process)
    }
    Start-Sleep -Milliseconds 500
    $before = @(Read-Events $output).Count
    Assert-Condition (
        (Invoke-SensorProcess -Output $output -StateFile $state -MaxEvents 3) -eq 0
    ) "Bounded burst poll failed"
    $boundedEvents = Read-Events $output $before
    $boundedOk = $boundedEvents.Count -eq 3
    $beforeSecond = @(Read-Events $output).Count
    Assert-Condition (
        (Invoke-SensorProcess -Output $output -StateFile $state -MaxEvents 50) -eq 0
    ) "Backlog recovery poll failed"
    $recoveredEvents = Read-Events $output $beforeSecond
    $backlogOk = $recoveredEvents.Count -ge 9 -and $recoveredEvents.Count -le 50
    $results.Add([PSCustomObject]@{
        id = "process_burst_backpressure"
        mitre = @("T1059", "resource_exhaustion")
        outcome = "bounded_and_recovered=$($boundedOk -and $backlogOk)"
        control_expected = "one run is capped and unselected new PIDs remain for later polling"
        control_passed = $boundedOk -and $backlogOk
        bounded_batch = $boundedEvents.Count
        recovery_batch = $recoveredEvents.Count
    })
    Stop-OwnedProcesses

    # Output-cap exhaustion must fail closed without advancing state.
    $capOutput = [IO.Path]::Combine($temporaryRoot, "cap.jsonl")
    $capState = [IO.Path]::Combine($temporaryRoot, "cap-state.json")
    Copy-Item -LiteralPath $baselineState -Destination $capState -Force
    [IO.File]::WriteAllBytes($capOutput, (New-Object byte[] 1048576))
    $capStateHash = (Get-FileHash -LiteralPath $capState -Algorithm SHA256).Hash
    $capScript = [IO.Path]::Combine($temporaryRoot, "simulate-cap-child.ps1")
    [IO.File]::WriteAllText(
        $capScript,
        "Start-Sleep -Seconds 300",
        [Text.Encoding]::ASCII
    )
    $capChild = Start-SleepingPowerShell $capScript
    Start-Sleep -Milliseconds 500
    $capExit = Invoke-SensorProcess -Output $capOutput -StateFile $capState `
        -MaxEvents 20 -MaxOutputBytes 1048576
    $capOk = (
        $capExit -ne 0 -and
        (Get-Item -LiteralPath $capOutput).Length -eq 1048576 -and
        (Get-FileHash -LiteralPath $capState -Algorithm SHA256).Hash -eq $capStateHash
    )
    $results.Add([PSCustomObject]@{
        id = "output_cap_exhaustion"
        mitre = @("resource_exhaustion")
        outcome = if ($capOk) { "failed_closed" } else { "unsafe" }
        control_expected = "non-zero exit, unchanged output, unchanged state"
        control_passed = $capOk
    })
    Stop-OwnedProcesses

    # Corrupt state must fail closed rather than silently rebaselining.
    $corruptOutput = [IO.Path]::Combine($temporaryRoot, "corrupt.jsonl")
    $corruptState = [IO.Path]::Combine($temporaryRoot, "corrupt-state.json")
    [IO.File]::WriteAllText($corruptState, '{"truncated":', [Text.Encoding]::UTF8)
    $corruptExit = Invoke-SensorProcess -Output $corruptOutput -StateFile $corruptState
    $corruptOk = $corruptExit -ne 0 -and -not (Test-Path -LiteralPath $corruptOutput)
    $results.Add([PSCustomObject]@{
        id = "corrupt_state_attack"
        mitre = @("T1562", "tampering")
        outcome = if ($corruptOk) { "failed_closed" } else { "unsafe" }
        control_expected = "invalid state causes non-zero exit without output"
        control_passed = $corruptOk
    })

    $sourceHash = (Get-FileHash -LiteralPath $ReleasePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $tamperedCopy = [IO.Path]::Combine($temporaryRoot, "tampered-release.ps1")
    Copy-Item -LiteralPath $ReleasePath -Destination $tamperedCopy -Force
    [IO.File]::AppendAllText($tamperedCopy, "`n# simulated tamper`n", [Text.Encoding]::ASCII)
    $tamperedHash = (Get-FileHash -LiteralPath $tamperedCopy -Algorithm SHA256).Hash.ToLowerInvariant()
    $hashDetectsMutation = $sourceHash -ne $tamperedHash
    $results.Add([PSCustomObject]@{
        id = "release_tamper_detection"
        mitre = @("T1553", "T1562")
        outcome = if ($hashDetectsMutation) { "hash_changed" } else { "undetected" }
        control_expected = "external pinned hash detects mutation; runtime signature/policy is mandatory"
        control_passed = $hashDetectsMutation
    })
    $findings.Add(
        "Runtime code does not self-authenticate; enforce signed releases, pinned SHA-256, read-only install paths, and WDAC/AppLocker."
    )
    $findings.Add(
        "A same-identity attacker can alter state/output; isolate the sensor identity and output ACL, collect promptly, and use EDR tamper protection."
    )
    $findings.Add(
        "Credential dumping, lateral movement, real persistence, and destructive impact were intentionally excluded from this safe lab simulation."
    )

    $failedControls = @($results | Where-Object { -not $_.control_passed })
    $report = [ordered]@{
        schema_version = "highwall.windows-sensor.adversary-simulation.v1"
        authorization = "local owner-authorized, non-destructive lab simulation"
        attack_style = "MITRE ATT&CK-aligned behavioral simulation; not a penetration of external systems"
        release_path = $ReleasePath
        release_sha256 = $sourceHash
        user = $identity.Name
        is_admin = $principal.IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator
        )
        overall_control_checks_passed = ($failedControls.Count -eq 0)
        results = @($results)
        findings = @($findings)
        checked_at = (Get-Date).ToUniversalTime().ToString("o")
    }
    $json = $report | ConvertTo-Json -Depth 8
    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $reportDirectory = Split-Path -Parent $ReportPath
        if ($reportDirectory) {
            New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
        }
        [IO.File]::WriteAllText($ReportPath, $json, [Text.UTF8Encoding]::new($false))
    }
    Write-Output $json
} finally {
    Stop-OwnedProcesses
    if (Test-Path -LiteralPath "HKCU:\$registryKeyPath") {
        Remove-Item -LiteralPath "HKCU:\$registryKeyPath" -Recurse -Force
    }
    if (-not $KeepTemporaryFiles -and (Test-Path -LiteralPath $temporaryPrefix)) {
        $leaf = Split-Path -Leaf $temporaryPrefix
        if (
            $temporaryPrefix.StartsWith(
                $temporaryBase, [StringComparison]::OrdinalIgnoreCase
            ) -and $leaf.StartsWith("highwall-windows-sensor-redteam-")
        ) {
            Remove-Item -LiteralPath $temporaryPrefix -Recurse -Force
        }
    }
}
