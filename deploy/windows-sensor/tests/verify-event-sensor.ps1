param(
    [string]$ReleasePath = "",
    [switch]$KeepTemporaryFiles
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "event-mode verification requires an administrator or delegated WMI event identity"
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$buildScript = [IO.Path]::Combine($projectRoot, "scripts", "build-release.ps1")
$schemaPath = [IO.Path]::Combine($projectRoot, "schema", "process-event.schema.json")
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryRoot = [IO.Path]::Combine(
    $temporaryBase,
    "highwall-windows-event-sensor-test-" + [Guid]::NewGuid().ToString("N")
)
$temporaryPrefix = [IO.Path]::GetFullPath($temporaryRoot)
$sensorProcess = $null
$capSensor = $null

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Wait-Path([string]$Path, [int]$Seconds = 10) {
    for ($attempt = 0; $attempt -lt ($Seconds * 10); $attempt++) {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            return $true
        }
        Start-Sleep -Milliseconds 100
    }
    return $false
}

try {
    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
    if ([string]::IsNullOrWhiteSpace($ReleasePath)) {
        $releaseDirectory = [IO.Path]::Combine($temporaryRoot, "release")
        & $buildScript -OutputDirectory $releaseDirectory | Out-Null
        $ReleasePath = [IO.Path]::Combine(
            $releaseDirectory, "HighWall.ProcessEventSensor.ps1"
        )
    }
    $ReleasePath = [IO.Path]::GetFullPath($ReleasePath)
    Assert-Condition (
        Test-Path -LiteralPath $ReleasePath -PathType Leaf
    ) "Event sensor release does not exist"

    $tokens = $null
    $parseErrors = $null
    [void][Management.Automation.Language.Parser]::ParseFile(
        $ReleasePath, [ref]$tokens, [ref]$parseErrors
    )
    Assert-Condition ($parseErrors.Count -eq 0) "Event sensor release failed parsing"

    $schema = Get-Content -LiteralPath $schemaPath -Raw | ConvertFrom-Json
    $requiredFields = @($schema.required | Sort-Object)
    $output = [IO.Path]::Combine($temporaryRoot, "events.jsonl")
    $ready = [IO.Path]::Combine($temporaryRoot, "ready.txt")
    $sensorProcess = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $ReleasePath,
        "-Output", $output, "-MaxEvents", "100", "-MaxWaitSeconds", "8",
        "-ReadyFile", $ready
    ) -WindowStyle Hidden -PassThru
    Assert-Condition (Wait-Path $ready 10) "Event subscription did not become ready"

    $probeName = "hw-event-probe-" + [Guid]::NewGuid().ToString("N") + ".exe"
    $probePath = [IO.Path]::Combine($temporaryRoot, $probeName)
    Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination $probePath -Force
    $probe = Start-Process -FilePath $probePath -ArgumentList "/d /c exit" `
        -WindowStyle Hidden -PassThru
    $probe.WaitForExit()

    Assert-Condition ($sensorProcess.WaitForExit(15000)) "Event sensor did not finish"
    $events = if (Test-Path -LiteralPath $output) {
        @(Get-Content -LiteralPath $output | Where-Object { $_ } |
            ForEach-Object { $_ | ConvertFrom-Json })
    } else {
        @()
    }
    Assert-Condition ($events.Count -gt 0) "Event sensor emitted no events"
    foreach ($event in $events) {
        $actualFields = @($event.PSObject.Properties.Name | Sort-Object)
        Assert-Condition (
            @(Compare-Object $requiredFields $actualFields).Count -eq 0
        ) "Event fields do not match the published schema"
        Assert-Condition (
            $event.source_event_id -match '^winproc-[0-9a-f]{12}-[0-9]+-[0-9]{17}$'
        ) "Invalid event source_event_id"
    }
    $probeObserved = @(
        $events | Where-Object { $_.process_name -eq $probeName.ToLowerInvariant() }
    ).Count -eq 1
    Assert-Condition $probeObserved "Short-lived unique process was not captured"

    $capOutput = [IO.Path]::Combine($temporaryRoot, "cap.jsonl")
    $capReady = [IO.Path]::Combine($temporaryRoot, "cap-ready.txt")
    [IO.File]::WriteAllBytes($capOutput, (New-Object byte[] 1048576))
    $capSensor = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $ReleasePath,
        "-Output", $capOutput, "-MaxEvents", "10", "-MaxWaitSeconds", "8",
        "-MaxOutputBytes", "1048576", "-ReadyFile", $capReady
    ) -WindowStyle Hidden -PassThru
    Assert-Condition (Wait-Path $capReady 10) "Cap event subscription did not become ready"
    $probe2Name = "hw-cap-probe-" + [Guid]::NewGuid().ToString("N") + ".exe"
    $probe2Path = [IO.Path]::Combine($temporaryRoot, $probe2Name)
    Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination $probe2Path -Force
    $probe2 = Start-Process -FilePath $probe2Path -ArgumentList "/d /c exit" `
        -WindowStyle Hidden -PassThru
    $probe2.WaitForExit()
    Assert-Condition ($capSensor.WaitForExit(15000)) "Cap event sensor did not finish"
    Assert-Condition ($capSensor.ExitCode -ne 0) "Event sensor did not fail at output cap"
    Assert-Condition (
        (Get-Item -LiteralPath $capOutput).Length -eq 1048576
    ) "Cap event sensor changed the protected output"

    Write-Output "Windows process event sensor verification passed: events=$($events.Count) short_lived=observed schema=ok cap=fail_closed"
} finally {
    if ($sensorProcess -and -not $sensorProcess.HasExited) {
        $sensorProcess.Kill()
    }
    if ($capSensor -and -not $capSensor.HasExited) {
        $capSensor.Kill()
    }
    if (-not $KeepTemporaryFiles -and [IO.Directory]::Exists($temporaryPrefix)) {
        $leaf = [IO.Path]::GetFileName($temporaryPrefix)
        if (
            $temporaryPrefix.StartsWith(
                $temporaryBase, [StringComparison]::OrdinalIgnoreCase
            ) -and $leaf.StartsWith("highwall-windows-event-sensor-test-")
        ) {
            [IO.Directory]::Delete($temporaryPrefix, $true)
        }
    }
}
