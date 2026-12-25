param(
    [Parameter(Mandatory = $true)]
    [string]$PhoneAddress,
    [string]$RuntimeRoot = "D:\highwall-runtime\android",
    [string]$LabDirectory = ""
)

$ErrorActionPreference = "Stop"
$parsed = $null
if (-not [System.Net.IPAddress]::TryParse($PhoneAddress, [ref]$parsed) -or
    $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
    [System.Net.IPAddress]::IsLoopback($parsed) -or
    $parsed.Equals([System.Net.IPAddress]::Any)) {
    throw "PhoneAddress must be a non-loopback IPv4 address"
}
$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run this script from an elevated PowerShell so the firewall rule can be updated"
}
if (-not $LabDirectory) {
    $LabDirectory = Join-Path $PSScriptRoot "..\platform-lab"
}
$LabDirectory = (Resolve-Path -LiteralPath $LabDirectory).Path
$configFile = Join-Path $RuntimeRoot "phone-probe.json"
if (-not (Test-Path -LiteralPath $configFile -PathType Leaf)) {
    throw "phone runtime config does not exist: $configFile"
}

$config = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
$config.PhoneAddress = $PhoneAddress
$configText = $config | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText(
    $configFile,
    $configText + "`n",
    [System.Text.UTF8Encoding]::new($false)
)

$envFile = Join-Path $LabDirectory ".env"
$lines = @()
if (Test-Path -LiteralPath $envFile -PathType Leaf) {
    $lines = @(Get-Content -LiteralPath $envFile | Where-Object {
        $_ -notmatch "^\s*HIGHWALL_PHONE_ADDRESS\s*="
    })
}
$lines += "HIGHWALL_PHONE_ADDRESS=$PhoneAddress"
[System.IO.File]::WriteAllLines(
    $envFile,
    $lines,
    [System.Text.UTF8Encoding]::new($false)
)

& (Join-Path $PSScriptRoot "configure-pc-firewall.ps1") `
    -PhoneAddress $PhoneAddress `
    -RuntimeRoot $RuntimeRoot `
    -ConfigFile $configFile
& (Join-Path $PSScriptRoot "stop-pc-probe.ps1") -RuntimeRoot $RuntimeRoot
& (Join-Path $PSScriptRoot "start-pc-probe.ps1") `
    -RuntimeRoot $RuntimeRoot `
    -ConfigFile $configFile
$compose = Join-Path $LabDirectory "compose.yaml"
docker compose -f $compose --profile observability up -d --no-deps --no-build `
    --force-recreate alertmanager
if ($LASTEXITCODE -ne 0) {
    throw "Alertmanager did not accept the updated phone address"
}
Write-Output "phone_address_updated=$PhoneAddress"
