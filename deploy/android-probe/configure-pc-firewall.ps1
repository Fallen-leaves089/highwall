param(
    [string]$BindAddress = "192.168.2.11",
    [int]$Port = 18081,
    [string]$PhoneAddress = "192.168.2.9",
    [string]$ProgramPath = "",
    [string]$RuntimeRoot = "D:\highwall-runtime\android",
    [string]$ConfigFile = ""
)

$ErrorActionPreference = "Stop"
$ruleName = "HighWall Phone Probe"
if (-not $ConfigFile) {
    $ConfigFile = Join-Path $RuntimeRoot "phone-probe.json"
}
if (Test-Path -LiteralPath $ConfigFile -PathType Leaf) {
    $config = Get-Content -LiteralPath $ConfigFile -Raw | ConvertFrom-Json
    if (-not $PSBoundParameters.ContainsKey("BindAddress") -and $config.BindAddress) {
        $BindAddress = [string]$config.BindAddress
    }
    if (-not $PSBoundParameters.ContainsKey("Port") -and $config.Port) {
        $Port = [int]$config.Port
    }
    if (-not $PSBoundParameters.ContainsKey("PhoneAddress") -and $config.PhoneAddress) {
        $PhoneAddress = [string]$config.PhoneAddress
    }
}
if (-not $ProgramPath) {
    $ProgramPath = Join-Path $RuntimeRoot "bin\node.exe"
}

if (-not (Test-Path -LiteralPath $ProgramPath -PathType Leaf)) {
    throw "probe executable does not exist: $ProgramPath"
}

Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule

New-NetFirewallRule `
    -DisplayName $ruleName `
    -Description "Allow only the configured phone to read HighWall readiness." `
    -Direction Inbound `
    -Action Allow `
    -Enabled True `
    -Profile Any `
    -Protocol TCP `
    -LocalAddress $BindAddress `
    -LocalPort $Port `
    -RemoteAddress $PhoneAddress `
    -Program $ProgramPath | Out-Null

Write-Output "firewall_rule=installed local=$BindAddress`:$Port remote=$PhoneAddress program=$ProgramPath"
