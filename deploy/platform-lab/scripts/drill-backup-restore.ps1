param(
    [string]$Root = "D:\highwall-runtime\platform-lab"
)

$ErrorActionPreference = "Stop"
$env:HIGHWALL_LAB_ROOT = $Root.Replace("\", "/")
$drillDirectory = Join-Path $Root "backups\postgres\drills"
New-Item -ItemType Directory -Path $drillDirectory -Force | Out-Null
$drillStamp = Get-Date -Format "yyyyMMddHHmmssfff"
$backupName = "drill-$drillStamp.json.gz"
$backupContainerPath = "/backups/drills/$backupName"
$drillDatabase = "highwall_restore_drill_$drillStamp"
$drillDsn = "postgresql://highwall:highwall-lab-only@postgres-primary:5432/$drillDatabase"

function Table-Counts([string]$Database) {
    $sql = @"
SELECT concat_ws(',',
  'migrations=' || (SELECT count(*) FROM workbench_schema_migrations),
  'cases=' || (SELECT count(*) FROM workbench_cases),
  'approvals=' || (SELECT count(*) FROM workbench_approvals),
  'queries=' || (SELECT count(*) FROM workbench_saved_queries),
  'executions=' || (SELECT count(*) FROM workbench_response_executions),
  'audit=' || (SELECT count(*) FROM workbench_audit_log)
)
"@
    return (docker exec highwall-lab-postgres-primary psql -U highwall -d $Database -Atc $sql).Trim()
}

docker exec highwall-lab-console-api-1 highwall-console-api --backup-postgres $backupContainerPath
if ($LASTEXITCODE -ne 0) { throw "backup command failed" }

try {
    docker exec highwall-lab-postgres-primary psql -U highwall -d postgres -v ON_ERROR_STOP=1 `
        -c "CREATE DATABASE $drillDatabase" | Out-Null
    docker exec -e "WORKBENCH_POSTGRES_DSN=$drillDsn" highwall-lab-console-api-1 `
        highwall-console-api --restore-postgres $backupContainerPath --confirm-restore
    if ($LASTEXITCODE -ne 0) { throw "restore command failed" }

    $sourceCounts = Table-Counts "highwall"
    $restoredCounts = Table-Counts $drillDatabase
    Write-Output "source=$sourceCounts"
    Write-Output "restored=$restoredCounts"
    if ($sourceCounts -ne $restoredCounts) {
        throw "restored row counts do not match the source"
    }
} finally {
    docker exec highwall-lab-postgres-primary psql -U highwall -d postgres `
        -c "DROP DATABASE IF EXISTS $drillDatabase WITH (FORCE)" 2>$null | Out-Null
}

Write-Output "backup_restore_drill=passed backup=$backupName"
