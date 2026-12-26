param(
    [string]$RuntimeRoot = "D:\highwall-runtime\android",
    [string]$PostgresDsn = "",
    [string]$TaskName = "HighWallPhoneBackup",
    [string]$DailyAt = "03:00",
    [System.Security.SecureString]$Passphrase
)

$ErrorActionPreference = "Stop"
if (-not $PostgresDsn) {
    $PostgresDsn = $env:WORKBENCH_POSTGRES_DSN
}
if (-not $PostgresDsn) {
    throw "set WORKBENCH_POSTGRES_DSN or pass -PostgresDsn before initializing the task"
}
New-Item -ItemType Directory -Path $RuntimeRoot -Force | Out-Null

if ($Passphrase) {
    $firstSecure = $Passphrase
    $secondSecure = $Passphrase
} else {
    $firstSecure = Read-Host "Backup passphrase (at least 12 characters)" -AsSecureString
    $secondSecure = Read-Host "Repeat backup passphrase" -AsSecureString
}
$firstPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($firstSecure)
$secondPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secondSecure)
try {
    $firstText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($firstPointer)
    $secondText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secondPointer)
    if ($firstText -cne $secondText) {
        throw "backup passphrases do not match"
    }
    if ($firstText.Length -lt 12) {
        throw "backup passphrase must contain at least 12 characters"
    }
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($firstPointer)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secondPointer)
}

$secretFile = Join-Path $RuntimeRoot "backup-secret.dpapi"
$dsnFile = Join-Path $RuntimeRoot "backup-dsn.dpapi"
$dsnSecure = ConvertTo-SecureString $PostgresDsn -AsPlainText -Force
$secretEncrypted = ConvertFrom-SecureString $firstSecure
$dsnEncrypted = ConvertFrom-SecureString $dsnSecure
Set-Content -LiteralPath $secretFile -Value $secretEncrypted -Encoding ascii
Set-Content -LiteralPath $dsnFile -Value $dsnEncrypted -Encoding ascii
& icacls.exe $secretFile /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
& icacls.exe $dsnFile /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null

$runner = Join-Path $PSScriptRoot "run-scheduled-backup.ps1"
$arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$runner`" -RuntimeRoot `"$RuntimeRoot`""
$repositoryRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument $arguments `
    -WorkingDirectory $repositoryRoot
$trigger = New-ScheduledTaskTrigger -Daily -At $DailyAt
$principal = New-ScheduledTaskPrincipal `
    -UserId "$env:USERDOMAIN\$env:USERNAME" `
    -LogonType Interactive `
    -RunLevel Limited
Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Description "Create a local encrypted HighWall backup; phone sync runs separately." `
    -Force | Out-Null

& $runner -RuntimeRoot $RuntimeRoot
if ($LASTEXITCODE -ne 0) {
    throw "initial scheduled backup failed"
}
Write-Output "scheduled_backup_initialized task=$TaskName daily_at=$DailyAt"
