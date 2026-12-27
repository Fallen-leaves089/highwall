function Get-HighWallWindowsProcessSnapshot {
    <#
    .SYNOPSIS
    Returns the Windows process inventory consumed by the sensor core.

    .DESCRIPTION
    Vendors may replace this adapter to use an approved EDR, WMI, or
    event-subscription source. The core still owns normalization, hashing,
    bounded output, and state transitions.
    #>
    [CmdletBinding()]
    param()

    $processes = @(
        Get-CimInstance Win32_Process |
            Where-Object { $_.CreationDate -and $_.ProcessId -gt 0 }
    )
    $byPid = @{}
    foreach ($process in $processes) {
        $byPid[[int]$process.ProcessId] = $process
    }

    foreach ($process in $processes) {
        $parentName = ""
        if ($byPid.ContainsKey([int]$process.ParentProcessId)) {
            $parentName = [string]$byPid[[int]$process.ParentProcessId].Name
        }

        $userIdentity = ""
        try {
            $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwner -ErrorAction Stop
            if ($owner.ReturnValue -eq 0 -and $owner.User) {
                $userIdentity = "$($owner.Domain)\$($owner.User)"
            }
        } catch {
            $userIdentity = ""
        }

        [PSCustomObject]@{
            ProcessId = [int]$process.ProcessId
            CreationDate = [DateTime]$process.CreationDate
            Name = [string]$process.Name
            ParentProcessId = [int]$process.ParentProcessId
            ParentName = $parentName
            UserIdentity = $userIdentity
            CommandLine = [string]$process.CommandLine
        }
    }
}

Export-ModuleMember -Function Get-HighWallWindowsProcessSnapshot
