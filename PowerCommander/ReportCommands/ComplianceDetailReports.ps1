#requires -Version 5.1

function Get-KeeperComplianceTeamReport {
    <# .SYNOPSIS Report enterprise team shared folder access. #>
    [CmdletBinding()]
    param(
        [ValidateSet('table','csv','json')][string]$Format = 'table',
        [string]$Output,
        [string]$Node,
        [Alias('u')][string[]]$Username,
        [string[]]$Team,
        [Parameter(ValueFromRemainingArguments=$true)][string[]]$Pattern,
        [switch]$Regex,
        [Alias('tu')][switch]$ShowTeamUsers,
        [switch]$ResolveTeams,
        [Alias('r')][switch]$Rebuild,
        [Alias('nr')][switch]$NoRebuild,
        [Alias('nc')][switch]$NoCache
    )
    $options = [KeeperSecurity.Enterprise.ComplianceReportRequestOptions]::new()
    $options.Node = $Node
    $options.Usernames = $Username
    $options.Teams = $Team
    $options.Patterns = $Pattern
    $options.Regex = $Regex.IsPresent
    $options.ShowTeamUsers = $ShowTeamUsers.IsPresent
    $options.ResolveTeams = $ResolveTeams.IsPresent
    $options.Rebuild = $Rebuild.IsPresent
    $options.NoRebuild = $NoRebuild.IsPresent
    $options.NoCache = $NoCache.IsPresent
    Invoke-KeeperSdkComplianceReport -Kind team-report -Options $options -Format $Format -Output $Output
}
New-Alias -Name compliance-team-report -Value Get-KeeperComplianceTeamReport

function Get-KeeperComplianceRecordAccessReport {
    <# .SYNOPSIS Report records an enterprise user accessed or can access. #>
    [CmdletBinding()]
    param(
        [Alias('e')][string[]]$Email,
        [ValidateSet('history','vault')][string]$ReportType = 'history',
        [ValidateSet('table','csv','json')][string]$Format = 'table',
        [string]$Output,
        [string]$Node,
        [Alias('u')][string[]]$Username,
        [string[]]$Team,
        [Parameter(ValueFromRemainingArguments=$true)][string[]]$Pattern,
        [string[]]$PatternRegex,
        [switch]$Regex,
        [Alias('r')][switch]$Rebuild,
        [Alias('nr')][switch]$NoRebuild,
        [Alias('nc')][switch]$NoCache,
        [switch]$Aging
    )
    $options = [KeeperSecurity.Enterprise.ComplianceReportRequestOptions]::new()
    $options.Emails = $Email
    $options.ReportType = $ReportType
    $options.Node = $Node
    $options.Usernames = $Username
    $options.Teams = $Team
    $options.Patterns = if ($PatternRegex) { $PatternRegex } else { $Pattern }
    $options.Regex = $Regex.IsPresent -or [bool]$PatternRegex
    $options.Rebuild = $Rebuild.IsPresent
    $options.NoRebuild = $NoRebuild.IsPresent
    $options.NoCache = $NoCache.IsPresent
    $options.Aging = $Aging.IsPresent
    Invoke-KeeperSdkComplianceReport -Kind record-access-report -Options $options -Format $Format -Output $Output
}
New-Alias -Name record-access-report -Value Get-KeeperComplianceRecordAccessReport
New-Alias -Name rar -Value Get-KeeperComplianceRecordAccessReport

function Get-KeeperComplianceSummaryReport {
    <# .SYNOPSIS Run an enterprise compliance summary report. #>
    [CmdletBinding()]
    param(
        [ValidateSet('table','csv','json')][string]$Format = 'table',
        [string]$Output,
        [string]$Node,
        [Alias('u')][string[]]$Username,
        [string[]]$Team,
        [Parameter(ValueFromRemainingArguments=$true)][string[]]$Pattern,
        [switch]$Regex,
        [Alias('r')][switch]$Rebuild,
        [Alias('nr')][switch]$NoRebuild,
        [Alias('nc')][switch]$NoCache
    )
    $options = [KeeperSecurity.Enterprise.ComplianceReportRequestOptions]::new()
    $options.Node = $Node
    $options.Usernames = $Username
    $options.Teams = $Team
    $options.Patterns = $Pattern
    $options.Regex = $Regex.IsPresent
    $options.Rebuild = $Rebuild.IsPresent
    $options.NoRebuild = $NoRebuild.IsPresent
    $options.NoCache = $NoCache.IsPresent
    Invoke-KeeperSdkComplianceReport -Kind summary-report -Options $options -Format $Format -Output $Output
}
New-Alias -Name compliance-summary-report -Value Get-KeeperComplianceSummaryReport

function Get-KeeperComplianceSharedFolderReport {
    <# .SYNOPSIS Run an enterprise shared folder report. #>
    [CmdletBinding()]
    param(
        [ValidateSet('table','csv','json')][string]$Format = 'table',
        [string]$Output,
        [string]$Node,
        [Alias('u')][string[]]$Username,
        [string[]]$Team,
        [Parameter(ValueFromRemainingArguments=$true)][string[]]$Pattern,
        [switch]$Regex,
        [Alias('tu')][switch]$ShowTeamUsers,
        [switch]$ResolveTeams,
        [Alias('r')][switch]$Rebuild,
        [Alias('nr')][switch]$NoRebuild,
        [Alias('nc')][switch]$NoCache
    )
    $options = [KeeperSecurity.Enterprise.ComplianceReportRequestOptions]::new()
    $options.Node = $Node
    $options.Usernames = $Username
    $options.Teams = $Team
    $options.Patterns = $Pattern
    $options.Regex = $Regex.IsPresent
    $options.ShowTeamUsers = $ShowTeamUsers.IsPresent
    $options.ResolveTeams = $ResolveTeams.IsPresent
    $options.Rebuild = $Rebuild.IsPresent
    $options.NoRebuild = $NoRebuild.IsPresent
    $options.NoCache = $NoCache.IsPresent
    Invoke-KeeperSdkComplianceReport -Kind shared-folder-report -Options $options -Format $Format -Output $Output
}
New-Alias -Name compliance-shared-folder-report -Value Get-KeeperComplianceSharedFolderReport
New-Alias -Name sfr -Value Get-KeeperComplianceSharedFolderReport
