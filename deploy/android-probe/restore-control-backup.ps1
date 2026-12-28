param(
    [Parameter(Mandatory = $true)]
    [string]$BackupName,
    [string]$RuntimeRoot = "D:\highwall-runtime\android",
    [string]$PostgresDsn = "",
    [string]$ConfigFile = "",
    [string]$PhoneUser = "u0_a514",
    [int]$PhonePort = 8022,
    [string]$NodePath = "",
    [string]$PythonPath = "",
    [System.Security.SecureString]$BackupPassphrase,
    [switch]$ReplaceExisting
)

$ErrorActionPreference = "Stop"
if (
    $BackupName -notmatch "^[A-Za-z0-9][A-Za-z0-9._-]*\.hwbackup$" -or
    $BackupName.Contains("..")
) {
    throw "BackupName contains unsupported characters"
}
if (-not $ConfigFile) {
    $ConfigFile = Join-Path $RuntimeRoot "phone-probe.json"
}
if (-not $PostgresDsn) {
    $PostgresDsn = $env:WORKBENCH_POSTGRES_DSN
}
if (-not $PostgresDsn) {
    throw "set WORKBENCH_POSTGRES_DSN or pass -PostgresDsn"
}
if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) {
    throw "phone runtime config does not exist: $ConfigFile"
}

$config = Get-Content -LiteralPath $ConfigFile -Raw | ConvertFrom-Json
$phoneAddress = [string]$config.PhoneAddress
if (-not $phoneAddress) {
    throw "PhoneAddress is missing from $ConfigFile"
}
if (-not $NodePath) {
    $runtimeNode = Join-Path $RuntimeRoot "bin\node.exe"
    if (Test-Path -LiteralPath $runtimeNode -PathType Leaf) {
        $NodePath = $runtimeNode
    } else {
        $NodePath = (Get-Command node -ErrorAction Stop).Source
    }
}
if (-not $PythonPath) {
    $PythonPath = (Get-Command python -ErrorAction Stop).Source
}

$keyPath = Join-Path $RuntimeRoot "ssh\highwall_phone_ed25519"
$knownHosts = Join-Path $RuntimeRoot "ssh\known_hosts"
$restoreDirectory = Join-Path $RuntimeRoot "restore"
$cryptoScript = Join-Path $PSScriptRoot "backup-crypto.mjs"
$consoleApiDirectory = Join-Path $PSScriptRoot "..\..\subprojects\platform\console-api"
New-Item -ItemType Directory -Path $restoreDirectory -Force | Out-Null

$encryptedPath = Join-Path $restoreDirectory $BackupName
$plainPath = Join-Path $restoreDirectory ("verify-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".json.gz")
$plainSidecar = "$plainPath.sha256"
$sshOptions = @(
    "-i", $keyPath,
    "-p", [string]$PhonePort,
    "-o", "BatchMode=yes",
    "-o", "IdentitiesOnly=yes",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "UserKnownHostsFile=$knownHosts",
    "-o", "ConnectTimeout=5"
)

try {
    & scp -i $keyPath -P $PhonePort -o BatchMode=yes -o IdentitiesOnly=yes `
        -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$knownHosts" `
        "${PhoneUser}@${phoneAddress}:highwall-backups/$BackupName" $encryptedPath
    if ($LASTEXITCODE -ne 0) {
        throw "remote backup download failed"
    }

    if ($BackupPassphrase) {
        $securePassphrase = $BackupPassphrase
    } else {
        $securePassphrase = Read-Host "Backup passphrase" -AsSecureString
    }
    $passphrasePointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassphrase)
    try {
        $passphrase = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passphrasePointer)
        $decryptInfo = [System.Diagnostics.ProcessStartInfo]::new()
        $decryptInfo.FileName = $NodePath
        $decryptInfo.Arguments = "`"$cryptoScript`" decrypt `"$encryptedPath`" `"$plainPath`""
        $decryptInfo.UseShellExecute = $false
        $decryptInfo.RedirectStandardInput = $true
        $decryptInfo.RedirectStandardOutput = $true
        $decryptInfo.RedirectStandardError = $true
        $decryptProcess = [System.Diagnostics.Process]::Start($decryptInfo)
        $decryptProcess.StandardInput.WriteLine($passphrase)
        $decryptProcess.StandardInput.Close()
        $decryptStderr = $decryptProcess.StandardError.ReadToEnd()
        $decryptProcess.WaitForExit()
        if ($decryptProcess.ExitCode -ne 0) {
            throw "backup decryption failed: $decryptStderr"
        }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passphrasePointer)
    }

    $plainDigest = (Get-FileHash -LiteralPath $plainPath -Algorithm SHA256).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText(
        $plainSidecar,
        "$plainDigest  $(Split-Path -Leaf $plainPath)`n",
        [System.Text.Encoding]::ASCII
    )

    $restoreArguments = @(
        "-m", "highwall_console_api",
        "--restore-postgres", $plainPath,
        "--confirm-restore"
    )
    if ($ReplaceExisting) {
        $restoreArguments += "--replace-existing"
    }
    $previousDsn = $env:WORKBENCH_POSTGRES_DSN
    $env:WORKBENCH_POSTGRES_DSN = $PostgresDsn
    try {
        Push-Location $consoleApiDirectory
        try {
            & $PythonPath @restoreArguments
            if ($LASTEXITCODE -ne 0) {
                throw "control-plane restore command failed"
            }
        } finally {
            Pop-Location
        }
    } finally {
        $env:WORKBENCH_POSTGRES_DSN = $previousDsn
    }
    Write-Output "control_restore=passed backup=$BackupName replace_existing=$($ReplaceExisting.IsPresent)"
} finally {
    if ($plainPath -and (Test-Path -LiteralPath $plainPath -PathType Leaf)) {
        Remove-Item -LiteralPath $plainPath -Force
    }
    if ($plainSidecar -and (Test-Path -LiteralPath $plainSidecar -PathType Leaf)) {
        Remove-Item -LiteralPath $plainSidecar -Force
    }
    if ($encryptedPath -and (Test-Path -LiteralPath $encryptedPath -PathType Leaf)) {
        Remove-Item -LiteralPath $encryptedPath -Force
    }
}
