param(
    [string]$BindAddress = "192.168.2.11",
    [int]$Port = 18081,
    [string]$PhoneAddress = "192.168.2.9",
    [string]$Upstream = "http://127.0.0.1:18080/healthz/ready",
    [string]$RuntimeRoot = "D:\highwall-runtime\android",
    [string]$NodePath = "",
    [string]$ConfigFile = "",
    [int]$BindWaitSeconds = 120
)

$ErrorActionPreference = "Stop"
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
    if (-not $PSBoundParameters.ContainsKey("Upstream") -and $config.Upstream) {
        $Upstream = [string]$config.Upstream
    }
}

$scriptPath = Join-Path $PSScriptRoot "pc-probe-gateway.mjs"
$pidFile = Join-Path $RuntimeRoot "probe-gateway.pid"
$stdoutLog = Join-Path $RuntimeRoot "probe-gateway.stdout.log"
$stderrLog = Join-Path $RuntimeRoot "probe-gateway.stderr.log"
$statusFile = Join-Path $RuntimeRoot "probe-gateway-status.json"

if (-not $NodePath) {
    $runtimeNode = Join-Path $RuntimeRoot "bin\node.exe"
    if (Test-Path -LiteralPath $runtimeNode -PathType Leaf) {
        $NodePath = $runtimeNode
    } else {
        $NodePath = (Get-Command node -ErrorAction Stop).Source
    }
}
if (-not (Test-Path -LiteralPath $NodePath -PathType Leaf)) {
    throw "Node executable does not exist: $NodePath"
}
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    throw "probe gateway script does not exist: $scriptPath"
}

New-Item -ItemType Directory -Path $RuntimeRoot -Force | Out-Null

$parsedBind = $null
if ([System.Net.IPAddress]::TryParse($BindAddress, [ref]$parsedBind)) {
    $addressReady = $false
    for ($attempt = 0; $attempt -le $BindWaitSeconds; $attempt++) {
        if (Get-NetIPAddress -AddressFamily IPv4 -IPAddress $BindAddress -ErrorAction SilentlyContinue) {
            $addressReady = $true
            break
        }
        if ($attempt -eq $BindWaitSeconds) {
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $addressReady) {
        throw "bind address is not assigned after ${BindWaitSeconds}s: $BindAddress"
    }
}

if (Test-Path -LiteralPath $pidFile -PathType Leaf) {
    $existingPid = [int](Get-Content -LiteralPath $pidFile -Raw)
    $existing = Get-CimInstance Win32_Process -Filter "ProcessId=$existingPid" -ErrorAction SilentlyContinue
    if ($existing -and $existing.CommandLine -like "*pc-probe-gateway.mjs*") {
        Write-Output "phone_probe_gateway=running pid=$existingPid"
        exit 0
    }
    Remove-Item -LiteralPath $pidFile -Force
}

$arguments = @(
    "`"$scriptPath`"",
    "--host", $BindAddress,
    "--port", [string]$Port,
    "--upstream", $Upstream,
    "--allow-remote", "$PhoneAddress,$BindAddress",
    "--status-file", $statusFile
)
$process = Start-Process -FilePath $NodePath -ArgumentList $arguments `
    -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog
Set-Content -LiteralPath $pidFile -Value $process.Id -Encoding ascii

$probeUrl = "http://${BindAddress}:$Port/healthz/ready"
$ready = $false
for ($attempt = 0; $attempt -lt 20; $attempt++) {
    try {
        $response = Invoke-WebRequest -UseBasicParsing -Uri $probeUrl -TimeoutSec 1
        if ($response.StatusCode -eq 200) {
            $ready = $true
            break
        }
    } catch {
    }
    Start-Sleep -Milliseconds 250
}
if (-not $ready) {
    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
    throw "phone probe gateway did not become ready: $probeUrl"
}

Write-Output "phone_probe_gateway=started pid=$($process.Id) url=$probeUrl"
