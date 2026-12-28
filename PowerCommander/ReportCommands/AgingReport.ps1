#requires -Version 5.1

function Get-KeeperAgingReport {
    <# .SYNOPSIS Run a password aging report. #>
    [CmdletBinding()]
    param(
        [ValidateSet('table', 'json', 'csv')][string]$Format = 'table',
        [string]$Output,
        [string]$Period,
        [string]$CutoffDate,
        [string]$Username,
        [switch]$ExcludeDeleted,
        [switch]$InSharedFolder,
        [Alias('s')][ValidateSet('owner', 'title', 'last_changed', 'shared')][string]$Sort = 'last_changed',
        [Alias('r')][switch]$Rebuild,
        [switch]$NoRebuild,
        [Alias('nc')][switch]$NoCache,
        [switch]$Delete
    )

    try {
        [Enterprise]$enterprise = getEnterprise
        $request = [KeeperSecurity.Vault.AgingReportRequest]::new()
        $request.RoleData = $enterprise.roleData
        $request.Period = $Period
        $request.CutoffDate = $CutoffDate
        $request.Username = $Username
        $request.ExcludeDeleted = $ExcludeDeleted.IsPresent
        $request.InSharedFolder = $InSharedFolder.IsPresent
        $request.Sort = $Sort
        $request.Rebuild = $Rebuild.IsPresent
        $request.NoRebuild = $NoRebuild.IsPresent
        $request.NoCache = $NoCache.IsPresent
        $request.Delete = $Delete.IsPresent
        $storage = $null
        if (-not $NoCache) {
            $sqlStorage = Get-KeeperComplianceSqliteStorage -Enterprise $enterprise -Auth $enterprise.loader.Auth
            if ($sqlStorage) {
                $storage = [KeeperSecurity.Enterprise.ReportingPlugin.SqliteReportingStorage]::new($sqlStorage)
            }
        }
        $result = [KeeperSecurity.Vault.AgingReportExtensions]::GenerateAgingReportAsync(
            $enterprise.loader, $enterprise.enterpriseData, $request, $storage
        ).GetAwaiter().GetResult()
    }
    catch {
        $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message (Get-KeeperReportFailureMessage -Exception $_.Exception)))
        return
    }
    if ($result.CacheDeleted) {
        Write-Host 'Local compliance cache has been deleted.'
        return
    }
    $rows = @($result.Rows | ForEach-Object {
        $row = [ordered]@{
            owner = $_.Owner
            title = $_.Title
            password_changed = $_.PasswordChanged
            shared = $_.Shared
        }
        if ($InSharedFolder) { $row['shared_folder_uid'] = $_.SharedFolderUid }
        $row['record_url'] = $_.RecordUrl
        [PSCustomObject]$row
    })
    if ($Format -eq 'table') {
        Write-Host "Aging Report: Records With Passwords Last Modified Before $($result.CutoffDate.ToString('yyyy/MM/dd HH:mm:ss'))"
    }
    $columns = @('owner', 'title', 'password_changed', 'shared')
    if ($InSharedFolder) { $columns += 'shared_folder_uid' }
    $columns += 'record_url'
    Write-KeeperReportOutput -Rows $rows -DisplayRows $rows -Format $Format -Output $Output -TableColumns $columns
}
New-Alias -Name aging-report -Value Get-KeeperAgingReport

