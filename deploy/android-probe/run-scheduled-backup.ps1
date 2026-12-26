param(
    [string]$RuntimeRoot = "D:\highwall-runtime\android"
)

$ErrorActionPreference = "Stop"
$secretFile = Join-Path $RuntimeRoot "backup-secret.dpapi"
$dsnFile = Join-Path $RuntimeRoot "backup-dsn.dpapi"
$logFile = Join-Path $RuntimeRoot "backup-scheduled.log"

if (-not (Test-Path -LiteralPath $secretFile -PathType Leaf) -or
    -not (Test-Path -LiteralPath $dsnFile -PathType Leaf)) {
    Write-Error "scheduled backup credentials are not initialized"
    exit 2
}
try {
    $secretEncrypted = (Get-Content -LiteralPath $secretFile -Raw).Trim()
    $dsnEncrypted = (Get-Content -LiteralPath $dsnFile -Raw).Trim()
    $passphrase = ConvertTo-SecureString $secretEncrypted
    $dsn = ConvertTo-SecureString $dsnEncrypted
    $dsnPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($dsn)
    try {
        $dsnText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($dsnPointer)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($dsnPointer)
    }
    $output = & (Join-Path $PSScriptRoot "push-control-backup.ps1") `
        -RuntimeRoot $RuntimeRoot `
        -PostgresDsn $dsnText `
        -LocalOnly `
        -Passphrase $passphrase 2>&1
    $timestamp = (Get-Date).ToUniversalTime().ToString("o")
    Add-Content -LiteralPath $logFile -Value "$timestamp result=success $($output -join ' ')" -Encoding utf8
    Write-Output ($output -join "`n")
} catch {
    $timestamp = (Get-Date).ToUniversalTime().ToString("o")
    Add-Content -LiteralPath $logFile -Value "$timestamp result=failed error=$($_.Exception.Message)" -Encoding utf8
    Write-Error $_.Exception.Message
    exit 1
}
