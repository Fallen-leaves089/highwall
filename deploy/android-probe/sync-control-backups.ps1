param(
    [string]$RuntimeRoot = "D:\highwall-runtime\android",
    [string]$ConfigFile = "",
    [string]$PhoneUser = "u0_a514",
    [int]$PhonePort = 8022,
    [ValidateRange(1, 365)]
    [int]$KeepCount = 14
)

$ErrorActionPreference = "Stop"
if (-not $ConfigFile) {
    $ConfigFile = Join-Path $RuntimeRoot "phone-probe.json"
}
if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) {
    throw "phone runtime config does not exist: $ConfigFile"
}
$config = Get-Content -LiteralPath $ConfigFile -Raw | ConvertFrom-Json
$phoneAddress = [string]$config.PhoneAddress
if (-not $phoneAddress) {
    throw "PhoneAddress is missing from $ConfigFile"
}
$keyPath = Join-Path $RuntimeRoot "ssh\highwall_phone_ed25519"
$knownHosts = Join-Path $RuntimeRoot "ssh\known_hosts"
$backupDirectory = Join-Path $RuntimeRoot "backups"
$backups = @(
    Get-ChildItem -LiteralPath $backupDirectory -Filter "control-*.hwbackup" -File |
        Sort-Object LastWriteTimeUtc -Descending |
        Select-Object -First $KeepCount
)
if ($backups.Count -eq 0) {
    throw "no encrypted local backups are available to sync"
}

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
    & ssh @sshOptions "${PhoneUser}@${phoneAddress}" "mkdir -p highwall-backups && chmod 700 highwall-backups"
} catch {
    throw "phone SSH may be unavailable; local backups remain intact"
}
if ($LASTEXITCODE -ne 0) {
    throw "phone SSH is unavailable; local backups remain intact"
}

foreach ($backup in $backups) {
    $remoteName = $backup.Name
    $remoteTarget = "${PhoneUser}@${phoneAddress}:highwall-backups/$remoteName"
    & scp -i $keyPath -P $PhonePort -o BatchMode=yes -o IdentitiesOnly=yes `
        -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$knownHosts" `
        $backup.FullName $remoteTarget
    if ($LASTEXITCODE -ne 0) {
        throw "encrypted backup transfer failed: $remoteName"
    }
    $localDigest = (Get-FileHash -LiteralPath $backup.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $remoteDigestLine = & ssh @sshOptions "${PhoneUser}@${phoneAddress}" `
        "chmod 600 highwall-backups/$remoteName && sha256sum highwall-backups/$remoteName"
    if ($LASTEXITCODE -ne 0) {
        throw "cannot verify remote backup checksum: $remoteName"
    }
    $remoteDigest = (($remoteDigestLine -join " ") -split "\s+")[0].ToLowerInvariant()
    if ($remoteDigest -cne $localDigest) {
        throw "remote backup checksum mismatch: $remoteName"
    }
}

$remoteCleanup = "ls -1t highwall-backups/control-*.hwbackup 2>/dev/null | " +
    "tail -n +$($KeepCount + 1) | while IFS= read -r path; do " +
    'if [ -n "$path" ]; then rm -f -- "$path"; fi; done'
& ssh @sshOptions "${PhoneUser}@${phoneAddress}" $remoteCleanup
if ($LASTEXITCODE -ne 0) {
    throw "remote backup retention cleanup failed"
}
Write-Output "phone_backup_sync=passed files=$($backups.Count)"
