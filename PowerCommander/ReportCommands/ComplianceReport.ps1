#requires -Version 5.1

function Invoke-KeeperSdkComplianceReport {
    param(
        [Parameter(Mandatory=$true)][ValidateSet('report','team-report','record-access-report','summary-report','shared-folder-report')][string]$Kind,
        [Parameter(Mandatory=$true)]$Options,
        [ValidateSet('table','csv','json')][string]$Format = 'table',
        [string]$Output
    )
    try {
        [Enterprise]$enterprise = getEnterprise
        $Options.RoleData = $enterprise.roleData
        $storage = $null
        if (-not $Options.NoCache) {
            $sql = Get-KeeperComplianceSqliteStorage -Enterprise $enterprise -Auth $enterprise.loader.Auth
            if ($sql) { $storage = [KeeperSecurity.Enterprise.ReportingPlugin.SqliteReportingStorage]::new($sql) }
        }
        switch ($Kind) {
            'report' {
                $result = [KeeperSecurity.Enterprise.ComplianceReportExtensions]::GenerateComplianceReportRowsAsync(
                    $enterprise.loader, $enterprise.enterpriseData, $Options, $storage).GetAwaiter().GetResult()
            }
            'summary-report' {
                $result = [KeeperSecurity.Enterprise.ComplianceReportExtensions]::GenerateComplianceSummaryReportAsync(
                    $enterprise.loader, $enterprise.enterpriseData, $Options, $storage).GetAwaiter().GetResult()
            }
            'team-report' {
                $result = [KeeperSecurity.Enterprise.ComplianceDetailReportExtensions]::GenerateComplianceTeamReportAsync(
                    $enterprise.loader, $enterprise.enterpriseData, $Options, $storage).GetAwaiter().GetResult()
            }
            'record-access-report' {
                $result = [KeeperSecurity.Enterprise.ComplianceDetailReportExtensions]::GenerateComplianceRecordAccessReportAsync(
                    $enterprise.loader, $enterprise.enterpriseData, $Options, $storage).GetAwaiter().GetResult()
            }
            'shared-folder-report' {
                $result = [KeeperSecurity.Enterprise.ComplianceDetailReportExtensions]::GenerateComplianceSharedFolderReportAsync(
                    $enterprise.loader, $enterprise.enterpriseData, $Options, $storage).GetAwaiter().GetResult()
            }
        }
        $rows = @($result.Rows | ForEach-Object {
            $source = $_
            $row = [ordered]@{}
            foreach ($column in $result.Columns) {
                $value = $source[$column]
                if ($Format -ne 'json' -and $value -is [System.Collections.IEnumerable] -and $value -isnot [string]) {
                    $value = @($value) -join ', '
                }
                $row[$column] = $value
            }
            [PSCustomObject]$row
        })
        Write-KeeperReportOutput -Rows $rows -DisplayRows $rows -Format $Format -Output $Output -TableColumns @($result.Columns)
    }
    catch {
        Write-Error (Get-KeeperReportFailureMessage -Exception $_.Exception)
    }
}

function Get-KeeperComplianceReport {
    <# .SYNOPSIS Run an enterprise compliance report. #>
    [CmdletBinding()]
    param(
        [ValidateSet('table','csv','json')][string]$Format = 'table',
        [string]$Output,
        [Alias('u')][string[]]$Username,
        [string]$Node,
        [Alias('jt')][string[]]$JobTitle,
        [string[]]$Record,
        [string[]]$Team,
        [string[]]$Url,
        [Parameter(ValueFromRemainingArguments=$true)][string[]]$Pattern,
        [switch]$Regex,
        [switch]$PatternMatchAll,
        [switch]$Shared,
        [switch]$DeletedItems,
        [switch]$ActiveItems,
        [Alias('r')][switch]$Rebuild,
        [Alias('nr')][switch]$NoRebuild,
        [Alias('nc')][switch]$NoCache,
        [switch]$Aging
    )
    $options = [KeeperSecurity.Enterprise.ComplianceReportRequestOptions]::new()
    $options.Rebuild = $Rebuild.IsPresent
    $options.NoRebuild = $NoRebuild.IsPresent
    $options.NoCache = $NoCache.IsPresent
    $options.Node = $Node
    $options.Usernames = $Username
    $options.Teams = $Team
    $options.Patterns = $Pattern
    $options.Regex = $Regex.IsPresent
    $options.PatternMatchAll = $PatternMatchAll.IsPresent
    $options.JobTitles = $JobTitle
    $options.Records = $Record
    $options.Urls = $Url
    $options.Shared = $Shared.IsPresent
    $options.DeletedItems = $DeletedItems.IsPresent
    $options.ActiveItems = $ActiveItems.IsPresent
    $options.Aging = $Aging.IsPresent
    Invoke-KeeperSdkComplianceReport -Kind report -Options $options -Format $Format -Output $Output
}
New-Alias -Name compliance-report -Value Get-KeeperComplianceReport
New-Alias -Name cr -Value Get-KeeperComplianceReport
