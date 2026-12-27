param(
    [string]$OutputDirectory = ""
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = [IO.Path]::Combine($projectRoot, "dist")
}
$resolvedOutput = [IO.Path]::GetFullPath($OutputDirectory)
$sourcePath = [IO.Path]::Combine(
    $projectRoot, "src", "HighWall.ProcessSensor.ps1"
)
$adapterPath = [IO.Path]::Combine(
    $projectRoot, "src", "adapters", "Win32Process.psm1"
)
$releasePath = [IO.Path]::Combine($resolvedOutput, "HighWall.ProcessSensor.ps1")
$eventSourcePath = [IO.Path]::Combine(
    $projectRoot, "src", "HighWall.ProcessEventSensor.ps1"
)
$eventReleasePath = [IO.Path]::Combine(
    $resolvedOutput, "HighWall.ProcessEventSensor.ps1"
)
$checksumPath = [IO.Path]::Combine($resolvedOutput, "SHA256SUMS")

function Convert-ToLf([string]$Text) {
    return $Text.Replace("`r`n", "`n").Replace("`r", "`n")
}

$core = Convert-ToLf (Get-Content -LiteralPath $sourcePath -Raw)
$adapter = Convert-ToLf (Get-Content -LiteralPath $adapterPath -Raw)
$adapter = [regex]::Replace(
    $adapter,
    '(?ms)^Export-ModuleMember\s+-Function\s+@\(\s*"Get-HighWallWindowsProcessSnapshot",\s*"Get-HighWallWindowsProcessOwner"\s*\)\s*$',
    ''
).Trim()
$importBlock = @'
$adapterPath = [IO.Path]::Combine($PSScriptRoot, "adapters", "Win32Process.psm1")
Import-Module -Name $adapterPath -Force
'@
$importBlock = Convert-ToLf $importBlock
if (-not $core.Contains($importBlock)) {
    throw "sensor source import block does not match the release builder"
}
$bundle = $core.Replace($importBlock, $adapter)

$tokens = $null
$parseErrors = $null
[void][Management.Automation.Language.Parser]::ParseInput(
    $bundle, [ref]$tokens, [ref]$parseErrors
)
if ($parseErrors.Count -ne 0) {
    throw "release bundle failed PowerShell parsing"
}

New-Item -ItemType Directory -Path $resolvedOutput -Force | Out-Null
[IO.File]::WriteAllText(
    $releasePath,
    $bundle,
    [Text.UTF8Encoding]::new($false)
)
Copy-Item -LiteralPath $eventSourcePath -Destination $eventReleasePath -Force
$file = Get-Item -LiteralPath $releasePath
$eventFile = Get-Item -LiteralPath $eventReleasePath
$hash = (Get-FileHash -LiteralPath $releasePath -Algorithm SHA256).Hash.ToLowerInvariant()
$eventHash = (
    Get-FileHash -LiteralPath $eventReleasePath -Algorithm SHA256
).Hash.ToLowerInvariant()
[IO.File]::WriteAllText(
    $checksumPath,
    "$hash  HighWall.ProcessSensor.ps1`n" +
    "$eventHash  HighWall.ProcessEventSensor.ps1`n",
    [Text.Encoding]::ASCII
)
Write-Output "release_built path=$releasePath bytes=$($file.Length) sha256=$hash event_path=$eventReleasePath event_bytes=$($eventFile.Length) event_sha256=$eventHash checksums=$checksumPath"
