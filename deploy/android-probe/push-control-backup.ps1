param(
    [string]$RuntimeRoot = "D:\highwall-runtime\android",
    [string]$PostgresDsn = "",
    [string]$ConfigFile = "",
    [string]$PhoneUser = "u0_a514",
    [int]$PhonePort = 8022,
    [string]$NodePath = "",
    [string]$PythonPath = "",
    [ValidateRange(1, 365)]
    [int]$KeepCount = 14,
    [switch]$LocalOnly,
    [System.Security.SecureString]$Passphrase
)

$ErrorActionPreference = "Stop"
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
$backupDirectory = Join-Path $RuntimeRoot "backups"
$cryptoScript = Join-Path $PSScriptRoot "backup-crypto.mjs"
$consoleApiDirectory = Join-Path $PSScriptRoot "..\..\subprojects\platform\console-api"

foreach ($path in @($keyPath, $NodePath, $PythonPath, $cryptoScript, $consoleApiDirectory)) {
    if (-not (Test-Path -LiteralPath $path)) {
        throw "required backup path is missing: $path"
    }
}
New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null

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
    $firstPassphrase = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($firstPointer)
    $secondPassphrase = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secondPointer)
    if ($firstPassphrase -cne $secondPassphrase) {
        throw "backup passphrases do not match"
    }
    if ($firstPassphrase.Length -lt 12) {
        throw "backup passphrase must contain at least 12 characters"
    }

    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $plainPath = Join-Path $backupDirectory "control-$stamp.json.gz"
    $plainSidecar = "$plainPath.sha256"
    $encryptedPath = Join-Path $backupDirectory "control-$stamp.hwbackup"
    $remoteName = Split-Path -Leaf $encryptedPath
    $remoteTarget = "${PhoneUser}@${phoneAddress}:highwall-backups/$remoteName"

    $previousDsn = $env:WORKBENCH_POSTGRES_DSN
    $env:WORKBENCH_POSTGRES_DSN = $PostgresDsn
    try {
        Push-Location $consoleApiDirectory
        try {
            & $PythonPath -m highwall_console_api --backup-postgres $plainPath
            if ($LASTEXITCODE -ne 0) {
                throw "control-plane backup command failed"
            }
        } finally {
            Pop-Location
        }
    } finally {
        $env:WORKBENCH_POSTGRES_DSN = $previousDsn
    }
    if (-not (Test-Path -LiteralPath $plainSidecar -PathType Leaf)) {
        throw "control-plane backup checksum file is missing"
    }
    $expectedPlainDigest = (Get-Content -LiteralPath $plainSidecar -Raw).Trim().Split(" ")[0].ToLowerInvariant()
    $actualPlainDigest = (Get-FileHash -LiteralPath $plainPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expectedPlainDigest -cne $actualPlainDigest) {
        throw "control-plane backup checksum mismatch before encryption"
    }

    $encryptInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $encryptInfo.FileName = $NodePath
    $encryptInfo.Arguments = "`"$cryptoScript`" encrypt `"$plainPath`" `"$encryptedPath`""
    $encryptInfo.UseShellExecute = $false
    $encryptInfo.RedirectStandardInput = $true
    $encryptInfo.RedirectStandardOutput = $true
    $encryptInfo.RedirectStandardError = $true
    $encryptProcess = [System.Diagnostics.Process]::Start($encryptInfo)
    $encryptProcess.StandardInput.WriteLine($firstPassphrase)
    $encryptProcess.StandardInput.Close()
    $encryptStderr = $encryptProcess.StandardError.ReadToEnd()
    $encryptProcess.WaitForExit()
    if ($encryptProcess.ExitCode -ne 0) {
        throw "backup encryption failed: $encryptStderr"
    }

    $localDigest = (Get-FileHash -LiteralPath $encryptedPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $backupRoot = [System.IO.Path]::GetFullPath($backupDirectory).TrimEnd("\") + "\"
    $localBackups = @(
        Get-ChildItem -LiteralPath $backupDirectory -Filter "control-*.hwbackup" -File |
            Sort-Object LastWriteTimeUtc -Descending
    )
    foreach ($oldBackup in @($localBackups | Select-Object -Skip $KeepCount)) {
        $oldPath = [System.IO.Path]::GetFullPath($oldBackup.FullName)
        if (-not $oldPath.StartsWith($backupRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "refusing to remove unexpected local backup path: $oldPath"
        }
        [System.IO.File]::Delete($oldPath)
    }

    if (-not $LocalOnly) {
        $sshOptions = @(
            "-i", $keyPath,
            "-p", [string]$PhonePort,
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=$knownHosts",
            "-o", "ConnectTimeout=5"
        )
        & ssh @sshOptions "${PhoneUser}@${phoneAddress}" "mkdir -p highwall-backups && chmod 700 highwall-backups"
        if ($LASTEXITCODE -ne 0) {
            throw "cannot prepare remote backup directory"
        }
        & scp -i $keyPath -P $PhonePort -o BatchMode=yes -o IdentitiesOnly=yes `
            -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$knownHosts" `
            $encryptedPath $remoteTarget
        if ($LASTEXITCODE -ne 0) {
            throw "encrypted backup transfer failed"
        }
        $remoteDigestLine = & ssh @sshOptions "${PhoneUser}@${phoneAddress}" `
            "chmod 600 highwall-backups/$remoteName && sha256sum highwall-backups/$remoteName"
        if ($LASTEXITCODE -ne 0) {
            throw "cannot verify remote backup checksum"
        }
        $remoteDigest = (($remoteDigestLine -join " ") -split "\s+")[0].ToLowerInvariant()
        if ($remoteDigest -cne $localDigest) {
            throw "remote backup checksum mismatch"
        }
        $remoteCleanup = "ls -1t highwall-backups/control-*.hwbackup 2>/dev/null | " +
            "tail -n +$($KeepCount + 1) | while IFS= read -r path; do " +
            'if [ -n "$path" ]; then rm -f -- "$path"; fi; done'
        & ssh @sshOptions "${PhoneUser}@${phoneAddress}" $remoteCleanup
        if ($LASTEXITCODE -ne 0) {
            throw "remote backup retention cleanup failed"
        }
    }

    Write-Output "control_backup=passed file=$remoteName sha256=$localDigest local_only=$($LocalOnly.IsPresent)"
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($firstPointer)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secondPointer)
    if ($plainPath -and (Test-Path -LiteralPath $plainPath -PathType Leaf)) {
        Remove-Item -LiteralPath $plainPath -Force
    }
    if ($plainSidecar -and (Test-Path -LiteralPath $plainSidecar -PathType Leaf)) {
        Remove-Item -LiteralPath $plainSidecar -Force
    }
}
