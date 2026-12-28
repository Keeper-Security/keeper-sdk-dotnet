function getEnterprise {
    [KeeperSecurity.Authentication.IAuthentication] $auth = $Script:Context.Auth
    if (-not $auth) {
        Write-Error -Message "Not Connected" -ErrorAction Stop
    }
    if (-not $auth.AuthContext.IsEnterpriseAdmin) {
        Write-Error -Message "Not an Enterprise Administrator" -ErrorAction Stop
    }
    $enterprise = $Script:Context.Enterprise
    if ($null -ne $enterprise -and -not ($enterprise -is [Enterprise])) {
        $Script:Context.Enterprise = $null
        $Script:Context.ManagedCompanyId = 0
        $enterprise = $null
    }
    if (-not $enterprise) {
        $enterprise = New-Object Enterprise

        $enterprise.enterpriseData = New-Object KeeperSecurity.Enterprise.EnterpriseData
        $enterprise.roleData = New-Object KeeperSecurity.Enterprise.RoleData
        $enterprise.roleData.AuthorizationData = $enterprise.enterpriseData
        $enterprise.queuedTeamData = New-Object KeeperSecurity.Enterprise.QueuedTeamData
        $enterprise.mspData = New-Object KeeperSecurity.Enterprise.ManagedCompanyData
        $enterprise.deviceApproval = New-Object KeeperSecurity.Enterprise.DeviceApprovalData
        $enterprise.userAliasData = New-Object KeeperSecurity.Enterprise.UserAliasData

        [KeeperSecurity.Enterprise.EnterpriseDataPlugin[]] $plugins = $enterprise.enterpriseData, $enterprise.roleData, $enterprise.queuedTeamData, $enterprise.mspData, $enterprise.deviceApproval, $enterprise.userAliasData

        $enterprise.loader = New-Object KeeperSecurity.Enterprise.EnterpriseLoader($auth, $plugins)
        $enterprise.loader.Load().GetAwaiter().GetResult() | Out-Null

        if ($enterprise.enterpriseData.EnterpriseLicense.licenseStatus.StartsWith("msp")) {
            $enterprise.ManagedCompanies = @{}
        }

        $Script:Context.Enterprise = $enterprise
        $Script:Context.ManagedCompanyId = 0
    }

    if ($Script:Context.ManagedCompanyId -le 0) {
        return $enterprise
    }

    if ($null -eq $enterprise.ManagedCompanies) {
        $Script:Context.ManagedCompanyId = 0
        return $enterprise
    }

    $enterpriseMc = $enterprise.ManagedCompanies[$Script:Context.ManagedCompanyId]
    if ($null -eq $enterpriseMc) {
        $authMc = New-Object KeeperSecurity.Enterprise.ManagedCompanyAuth
        $authMc.LoginToManagedCompany($Script:Context.Enterprise.loader, $Script:Context.ManagedCompanyId).GetAwaiter().GetResult() | Out-Null

        $enterpriseMc = New-Object Enterprise
        $enterpriseMc.enterpriseData = New-Object KeeperSecurity.Enterprise.EnterpriseData
        $enterpriseMc.roleData = New-Object KeeperSecurity.Enterprise.RoleData
        $enterpriseMc.roleData.AuthorizationData = $enterpriseMc.enterpriseData
        $enterpriseMc.queuedTeamData = New-Object KeeperSecurity.Enterprise.QueuedTeamData
        $enterpriseMc.deviceApproval = New-Object KeeperSecurity.Enterprise.DeviceApprovalData
        $enterpriseMc.userAliasData = New-Object KeeperSecurity.Enterprise.UserAliasData

        [KeeperSecurity.Enterprise.EnterpriseDataPlugin[]] $plugins = $enterpriseMc.enterpriseData, $enterpriseMc.roleData, $enterpriseMc.queuedTeamData, $enterpriseMc.deviceApproval, $enterpriseMc.userAliasData

        $enterpriseMc.loader = New-Object KeeperSecurity.Enterprise.EnterpriseLoader($authMc, $plugins)
        $enterpriseMc.loader.Load().GetAwaiter().GetResult() | Out-Null
        $enterprise.ManagedCompanies[$Script:Context.ManagedCompanyId] = $enterpriseMc
    }
    $enterprise = $enterpriseMc

    return $enterprise
}

function Sync-KeeperEnterprise {
    <#
        .Synopsis
        Sync Keeper Enterprise Information
    #>

    [CmdletBinding()]
    [Enterprise]$enterprise = getEnterprise
    $task = $enterprise.loader.Load()
    $task.GetAwaiter().GetResult() | Out-Null
}
New-Alias -Name ked -Value Sync-KeeperEnterprise

function Get-EnterpriseUser {
    <#
        .Synopsis
    	Get a list of enterprise users
    #>
    [CmdletBinding()]

    $enterprise = getEnterprise
    return $enterprise.enterpriseData.Users
}

function Get-KeeperEnterpriseUser {
    <#
        .SYNOPSIS
    	Get a list of enterprise users

        .PARAMETER Email
        User email address or user ID (exact match). Returns the single matching user.

        .PARAMETER Filter
        Search filter applied across all user properties (case-insensitive regex match).

        .PARAMETER Format
        Output format: table (default) or json.

        .PARAMETER Output
        File path to export results when Format is 'json'. Ignored for 'table' format.

        .EXAMPLE
        Get-KeeperEnterpriseUser
        Lists all enterprise users in table format.

        .EXAMPLE
        Get-KeeperEnterpriseUser -Email "user@example.com"
        Returns the enterprise user with the specified email address.

        .EXAMPLE
        Get-KeeperEnterpriseUser -Filter "admin"
        Returns all enterprise users whose properties match "admin".

        .EXAMPLE
        Get-KeeperEnterpriseUser -Format json -Output "users.json"
        Exports all enterprise users to a JSON file.
    #>
    [CmdletBinding()]
    Param (
        [Parameter()][string] $Email,
        [Parameter()][string] $Filter,
        [Parameter()][ValidateSet('table', 'json')][string] $Format = 'table',
        [Parameter()][string] $Output
    )

    if ($Email) { $Email = $Email.Trim() }
    if ($Filter) { $Filter = $Filter.Trim() }

    $users = Get-EnterpriseUser
    if (-not $users) {
        Write-Warning "No enterprise users found."
        return @()
    }

    if ($Email) {
        $users = $users | Where-Object { ($_.Email -eq $Email) -or ($_.Id.ToString() -eq $Email) }
    }

    if ($Filter) {
        $filterLower = $Filter.ToLower()
        $users = $users | Where-Object {
            $text = ($_.PSObject.Properties.Value | ForEach-Object { "$_" }) -join ' '
            $text -match [regex]::Escape($filterLower)
        }
    }

    $result = @($users)
    if ($result.Count -eq 0 -and ($Email -or $Filter)) {
        Write-Host "No matching enterprise users found." -ForegroundColor Yellow
        return @()
    }

    if ($Format -eq 'json') {
        $json = $result | ConvertTo-Json -Depth 5
        if ($Output) {
            Set-Content -Path $Output -Value $json -Encoding utf8
            Write-Host "Results exported to: $Output" -ForegroundColor Green
        } else {
            return $json
        }
    } else {
        return $result
    }
}
New-Alias -Name keu -Value Get-KeeperEnterpriseUser

function Get-EnterpriseTeam {
    <#
        .Synopsis
    	Get a list of enterprise teams
    #>
    [CmdletBinding()]

    $enterprise = getEnterprise
    return $enterprise.enterpriseData.Teams
}

function Get-KeeperEnterpriseTeam {
    <#
        .SYNOPSIS
    	Get a list of enterprise teams

        .PARAMETER Name
        Team name or Team UID (exact match). Returns the single matching team.

        .PARAMETER Filter
        Search filter applied across all team properties (case-insensitive regex match).

        .PARAMETER Format
        Output format: table (default) or json.

        .PARAMETER Output
        File path to export results when Format is 'json'. Ignored for 'table' format.

        .PARAMETER Queued
        Include active team members and users queued for the team.

        .EXAMPLE
        Get-KeeperEnterpriseTeam
        Lists all enterprise teams in table format.

        .EXAMPLE
        Get-KeeperEnterpriseTeam -Name "Engineering"
        Returns the enterprise team named "Engineering".

        .EXAMPLE
        Get-KeeperEnterpriseTeam -Filter "dev"
        Returns all enterprise teams whose properties match "dev".

        .EXAMPLE
        Get-KeeperEnterpriseTeam -Format json -Output "teams.json"
        Exports all enterprise teams to a JSON file.
    #>
    [CmdletBinding()]
    Param (
        [Parameter()][string] $Name,
        [Parameter()][string] $Filter,
        [Parameter()][ValidateSet('table', 'json')][string] $Format = 'table',
        [Parameter()][string] $Output,
        [Parameter()][switch] $Queued
    )

    if ($Name) { $Name = $Name.Trim() }
    if ($Filter) { $Filter = $Filter.Trim() }

    $teams = Get-EnterpriseTeam
    if (-not $teams) {
        Write-Warning "No enterprise teams found."
        return @()
    }

    if ($Name) {
        $teams = $teams | Where-Object { ($_.Name -eq $Name) -or ($_.Uid -eq $Name) }
    }

    if ($Filter) {
        $filterLower = $Filter.ToLower()
        $teams = $teams | Where-Object {
            $text = ($_.PSObject.Properties.Value | ForEach-Object { "$_" }) -join ' '
            $text -match [regex]::Escape($filterLower)
        }
    }

    $result = @($teams)
    if ($result.Count -eq 0 -and ($Name -or $Filter)) {
        Write-Host "No matching enterprise teams found." -ForegroundColor Yellow
        return @()
    }

    if ($Queued.IsPresent) {
        $enterprise = getEnterprise
        $enterpriseData = $enterprise.enterpriseData
        $queuedTeamData = $enterprise.queuedTeamData

        $detailedResult = foreach ($team in $result) {
            $users = [System.Collections.Generic.List[string]]::new()
            if ($enterpriseData) {
                $userIds = @($enterpriseData.GetUsersForTeam($team.Uid))
                foreach ($userId in $userIds) {
                    $user = $null
                    if ($enterpriseData.TryGetUserById($userId, [ref]$user)) {
                        [void]$users.Add($user.Email)
                    }
                }
            }

            $queuedUsers = [System.Collections.Generic.List[string]]::new()
            if ($queuedTeamData) {
                $queuedUserIds = @($queuedTeamData.GetQueuedUsersForTeam($team.Uid))
                foreach ($userId in $queuedUserIds) {
                    $user = $null
                    if ($enterpriseData -and $enterpriseData.TryGetUserById($userId, [ref]$user)) {
                        [void]$queuedUsers.Add($user.Email)
                    }
                }
            }

            $team | Select-Object -Property @(
                    'Name'
                    'Uid'
                    'RestrictSharing'
                    'RestrictEdit'
                    'RestrictView'
                    @{Name = 'Users'; Expression = { @($users | Sort-Object) }}
                    @{Name = 'QueuedUsers'; Expression = { @($queuedUsers | Sort-Object) }}
                    'NodeName'
                )
        }

        if ($Format -eq 'json') {
            $json = @($detailedResult) | ConvertTo-Json -Depth 5
            if ($Output) {
                Set-Content -Path $Output -Value $json -Encoding utf8
                Write-Host "Results exported to: $Output" -ForegroundColor Green
            } else {
                return $json
            }
        } else {
            return @($detailedResult)
        }
    }

    if ($Format -eq 'json') {
        $json = $result | ConvertTo-Json -Depth 5
        if ($Output) {
            Set-Content -Path $Output -Value $json -Encoding utf8
            Write-Host "Results exported to: $Output" -ForegroundColor Green
        } else {
            return $json
        }
    } else {
        return $result
    }
}
New-Alias -Name ket -Value Get-KeeperEnterpriseTeam

function Get-EnterpriseNode {
    <#
        .Synopsis
    	Get a list of enterprise nodes
    #>
    [CmdletBinding()]

    $enterprise = getEnterprise
    return $enterprise.enterpriseData.Nodes
}

function Get-KeeperEnterpriseNode {
    <#
        .SYNOPSIS
    	Get a list of enterprise nodes

        .PARAMETER Name
        Node display name or node ID (exact match). Returns the single matching node.

        .PARAMETER Filter
        Search filter applied across all node properties (case-insensitive regex match).

        .PARAMETER Format
        Output format: table (default) or json.

        .PARAMETER Output
        File path to export results when Format is 'json'. Ignored for 'table' format.

        .EXAMPLE
        Get-KeeperEnterpriseNode
        Lists all enterprise nodes in table format.

        .EXAMPLE
        Get-KeeperEnterpriseNode -Name "Sales"
        Returns the enterprise node named "Sales".

        .EXAMPLE
        Get-KeeperEnterpriseNode -Filter "marketing"
        Returns all enterprise nodes whose properties match "marketing".

        .EXAMPLE
        Get-KeeperEnterpriseNode -Format json -Output "nodes.json"
        Exports all enterprise nodes to a JSON file.
    #>
    [CmdletBinding()]
    Param (
        [Parameter()][string] $Name,
        [Parameter()][string] $Filter,
        [Parameter()][ValidateSet('table', 'json')][string] $Format = 'table',
        [Parameter()][string] $Output
    )

    if ($Name) { $Name = $Name.Trim() }
    if ($Filter) { $Filter = $Filter.Trim() }

    $nodes = Get-EnterpriseNode
    if (-not $nodes) {
        Write-Warning "No enterprise nodes found."
        return @()
    }

    if ($Name) {
        $nodes = $nodes | Where-Object { ($_.DisplayName -eq $Name) -or ($_.Id.ToString() -eq $Name) }
    }

    if ($Filter) {
        $filterLower = $Filter.ToLower()
        $nodes = $nodes | Where-Object {
            $text = ($_.PSObject.Properties.Value | ForEach-Object { "$_" }) -join ' '
            $text -match [regex]::Escape($filterLower)
        }
    }

    $result = @($nodes)
    if ($result.Count -eq 0 -and ($Name -or $Filter)) {
        Write-Host "No matching enterprise nodes found." -ForegroundColor Yellow
        return @()
    }

    if ($Format -eq 'json') {
        $json = $result | ConvertTo-Json -Depth 5
        if ($Output) {
            Set-Content -Path $Output -Value $json -Encoding utf8
            Write-Host "Results exported to: $Output" -ForegroundColor Green
        } else {
            return $json
        }
    } else {
        return $result
    }
}
New-Alias -Name ken -Value Get-KeeperEnterpriseNode

function Test-KeeperEnterpriseReportPrivilege {
    param([Parameter(Mandatory = $true)]$Enterprise, [Parameter(Mandatory = $true)][string]$Privilege)

    $data = $Enterprise.enterpriseData
    $roles = $Enterprise.roleData
    if (-not $data -or -not $roles -or -not $Enterprise.loader -or -not $Enterprise.loader.Auth) {
        return $false
    }
    $username = [string]$Enterprise.loader.Auth.Username
    $user = $null
    if ([string]::IsNullOrWhiteSpace($username) -or
        -not $data.TryGetUserByEmail($username, [ref]$user) -or -not $user) {
        return $false
    }
    $roleIds = @($roles.GetRolesForUser($user.Id))
    foreach ($managedNode in @($roles.GetManagedNodes())) {
        if (-not $managedNode -or $roleIds -notcontains $managedNode.RoleId) { continue }
        foreach ($grant in @($roles.GetPrivilegesForRoleAndNode($managedNode.RoleId, $managedNode.ManagedNodeId))) {
            if ($grant -and [string]::Equals([string]$grant.PrivilegeType, $Privilege,
                [System.StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
    }
    return $false
}

function Assert-KeeperEnterpriseReportPrivilege {
    param([Parameter(Mandatory = $true)]$Enterprise, [Parameter(Mandatory = $true)][string]$Privilege,
        [Parameter()][switch]$RootNode)
    $missingPrivilegeMessage = if ($Privilege -ieq 'RUN_COMPLIANCE_REPORTS') {
        'You do not have the required privilege to run a Compliance Report.'
    } else {
        'You do not have the required privilege to perform this operation.'
    }
    $data = $Enterprise.enterpriseData
    $roles = $Enterprise.roleData
    if (-not $data -or -not $roles -or -not $Enterprise.loader -or -not $Enterprise.loader.Auth) {
        throw $missingPrivilegeMessage
    }
    $username = [string]$Enterprise.loader.Auth.Username
    if ([string]::IsNullOrWhiteSpace($username)) {
        throw $missingPrivilegeMessage
    }
    $user = $null
    if (-not $data.TryGetUserByEmail($username, [ref]$user) -or -not $user) {
        throw $missingPrivilegeMessage
    }
    if (-not (Test-KeeperEnterpriseReportPrivilege -Enterprise $Enterprise -Privilege $Privilege)) {
        throw $missingPrivilegeMessage
    }
    if ($RootNode) {
        if (-not $data.RootNode) {
            throw 'You do not have the required privilege to perform this operation.'
        }
        $rootNodeId = $data.RootNode.Id
        $hasRootGrant = $false
        foreach ($roleId in @($roles.GetRolesForUser($user.Id))) {
            foreach ($grant in @($roles.GetPrivilegesForRoleAndNode($roleId, $rootNodeId))) {
                if ($grant -and [string]::Equals([string]$grant.PrivilegeType, $Privilege,
                    [System.StringComparison]::OrdinalIgnoreCase)) {
                    $hasRootGrant = $true
                    break
                }
            }
            if ($hasRootGrant) { break }
        }
        if (-not $hasRootGrant) {
            throw 'You do not have the required privilege to perform this operation.'
        }
    }
}

function Get-KeeperReportFailureMessage {
    param([Parameter(Mandatory = $true)][System.Exception]$Exception)
    $current = $Exception
    while ($current) {
        if (($current -is [KeeperSecurity.Authentication.KeeperApiException] -and $current.Code -ieq 'access_denied') -or
            $current.Message -match 'You do not have the required privilege to perform this operation') {
            return 'You do not have the required privilege to perform this operation.'
        }
        if (-not $current.InnerException) { return $current.Message }
        $current = $current.InnerException
    }
}

function New-KeeperReportErrorRecord {
    param([Parameter(Mandatory = $true)][string]$Message)
    $isAccessDenied = $Message -match 'required privilege|Access denied'
    $exception = if ($isAccessDenied) {
        [System.UnauthorizedAccessException]::new($Message)
    } else {
        [System.InvalidOperationException]::new($Message)
    }
    $category = if ($isAccessDenied) {
        [System.Management.Automation.ErrorCategory]::PermissionDenied
    } else {
        [System.Management.Automation.ErrorCategory]::InvalidOperation
    }
    return [System.Management.Automation.ErrorRecord]::new($exception, 'KeeperReportError', $category, $null)
}

function Get-KeeperAuditReport {
    <#
    .SYNOPSIS
    Run an enterprise audit trail report.

    .DESCRIPTION
    Retrieves audit event reports from the Keeper enterprise.
    Supports raw events, consolidated reports (span/day/week/month/hour),
    and dimension lookups. Results can be filtered by event type, username,
    date range, record UID, shared folder UID, node, or IP address.
    Raw reports display Created, Audit Event Type, Username, IP Address,
    Keeper Version, Geo Location, and Message by default.

    .PARAMETER ReportType
    Report type: raw (default), span, day, week, month, hour, dim.

    .PARAMETER Limit
    Maximum number of returned events (default 100).

    .PARAMETER Order
    Sort order: desc (default) or asc.

    .PARAMETER Created
    Date filter. Predefined: today, yesterday, last_7_days, last_30_days,
    month_to_date, last_month, year_to_date, last_year.
    Custom: ">2025-01-01", "<2025-06-01", "between 2025-01-01 and 2025-06-01",
    or an exact date like "2025-03-15".

    .PARAMETER EventType
    Filter by one or more audit event type names (e.g. login, logout).

    .PARAMETER Username
    Filter by one or more usernames (event originator).

    .PARAMETER ToUsername
    Filter by target username.

    .PARAMETER RecordUid
    Filter by one or more record UIDs.

    .PARAMETER SharedFolderUid
    Filter by one or more shared folder UIDs.

    .PARAMETER NodeId
    Filter by one or more node names or IDs.

    .PARAMETER IpAddress
    Filter by one or more IP addresses.

    .PARAMETER Aggregate
    Aggregate columns for consolidated reports: occurrences, first_created, last_created.

    .PARAMETER Columns
    Summary group-by columns: audit_event_type, username, ip_address, keeper_version,
    to_username, record_uid, record_title (or record_name), shared_folder_uid, team_uid.
    For raw reports, record_uid and record_title/record_name can be appended to output.
    Record titles/names are resolved locally from the compliance SQLite cache.

    .PARAMETER Format
    Output format: table (default), csv, json.

    .EXAMPLE
    Get-KeeperAuditReport
    Returns the last 100 raw audit events.

    .EXAMPLE
    Get-KeeperAuditReport -EventType login -Username user@company.com -Created last_7_days
    Returns login events for a specific user in the last 7 days.

    .EXAMPLE
    Get-KeeperAuditReport -ReportType span -Columns username,audit_event_type -Aggregate occurrences -Created last_30_days
    Returns a consolidated report of event counts per user per event type over 30 days.

    .EXAMPLE
    Get-KeeperAuditReport -ReportType span -Columns record_title -Created last_30_days
    Groups recent events by record title using the local compliance cache.

    .EXAMPLE
    Get-KeeperAuditReport -ReportType dim
    Lists all available audit event dimensions (event types, versions, IPs, etc.).

    .EXAMPLE
    Get-KeeperAuditReport -Created "between 2025-01-01 and 2025-06-01" -Format csv
    Returns raw events in a date range, formatted as CSV.
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Position=0, ValueFromRemainingArguments=$true)]
        [string[]] $FilterPattern,

        [Parameter()][ValidateSet('raw','span','day','week','month','hour','dim')]
        [string] $ReportType = 'raw',

        [Parameter()][int] $Limit = 100,

        [Parameter()][ValidateSet('asc','desc')]
        [string] $Order,

        [Parameter()][string] $Created,

        [Parameter()][string[]] $EventType,

        [Parameter()][string[]] $Username,

        [Parameter()][string[]] $ToUsername,

        [Parameter()][string[]] $RecordUid,

        [Parameter()][string[]] $SharedFolderUid,

        [Parameter()][string[]] $NodeId,

        [Parameter()][string[]] $IpAddress,

        [Parameter()][string] $GeoLocation,

        [Parameter()][string] $DeviceType,

        [Parameter()][ValidateSet('message','fields')][string] $ReportFormat = 'message',

        [Parameter()][string] $Timezone,

        [Parameter()][switch] $MaxRecordDetails,

        [Parameter()][switch] $Minimal,

        [Parameter()][switch] $SyntaxHelp,

        [Parameter()][string[]] $Aggregate,

        [Parameter()][string[]] $Columns,

        [Parameter()][switch] $MatchAll,

        [Parameter()][switch] $UseRegex,

        [Parameter()][ValidateSet('table','csv','json')]
        [string] $Format = 'table',

        [Parameter()][string] $Output
    )

    if ($SyntaxHelp) {
        Write-Output 'audit-report: --report-type raw|dim|hour|day|week|month|span; --report-format message|fields; --columns; --aggregate; --created; --event-type; --username; --to-username; --geo-location; --ip-address; --device-type; --record-uid; --shared-folder-uid; --limit; --order; --format table|csv|json; --output'
        return
    }
    try {
        $enterprise = getEnterprise
        $auth = $enterprise.loader.Auth
        $request = [KeeperSecurity.Enterprise.AuditReportRequest]::new()
        $request.ReportType = $ReportType
        $request.ReportFormat = $ReportFormat
        $request.Created = $Created
        $request.Order = if ($Order) { $Order } else { 'desc' }
        $request.Timezone = $Timezone
        $request.Limit = $Limit
        $request.EventTypes = $EventType
        $request.Usernames = $Username
        $request.ToUsernames = $ToUsername
        $request.RecordUids = $RecordUid
        $request.SharedFolderUids = $SharedFolderUid
        $request.NodeNames = $NodeId
        $request.IpAddresses = $IpAddress
        $request.GeoLocations = if ($GeoLocation) { [string[]]@($GeoLocation) } else { $null }
        $request.DeviceTypes = if ($DeviceType) { [string[]]@($DeviceType) } else { $null }
        $request.Columns = $Columns
        $request.IncludeRawExtraColumns = $true
        $request.Aggregate = $Aggregate
        $request.FilterPatterns = $FilterPattern
        $request.MatchAll = $MatchAll.IsPresent
        $request.UseRegex = $UseRegex.IsPresent
        $request.MaxRecordDetails = $MaxRecordDetails.IsPresent

        $enterpriseKey = $null
        if ($enterprise.loader.EcPrivateKey -and $enterprise.loader.EcPrivateKey.Length -gt 0) {
            $enterpriseKey = [KeeperSecurity.Utils.CryptoUtils]::LoadEcPrivateKey($enterprise.loader.EcPrivateKey)
        }
        $storage = $null
        if ($ReportFormat -eq 'fields' -or
            ($Columns -and @($Columns | Where-Object { $_ -in @('record_title','record_name') }).Count -gt 0)) {
            $dbPath = Get-KeeperComplianceSqliteDbPath -Enterprise $enterprise -Auth $auth
            $sqlStorage = Get-SqliteComplianceStorageFromHelper -ConnectionString "Data Source=$dbPath;Pooling=True;"
            $storage = [KeeperSecurity.Enterprise.ReportingPlugin.SqliteReportingStorage]::new($sqlStorage, $enterpriseKey)
        }
        $vault = $null
        try { $vault = getVault }
        catch { Write-Verbose "Vault record titles are unavailable: $($_.Exception.Message)" }
        $report = [KeeperSecurity.Enterprise.AuditReportExtensions]::GenerateAuditReportAsync(
            $auth, $request, $enterprise.enterpriseData, $vault, $storage, $enterpriseKey,
            $enterprise.loader, $enterprise.roleData).GetAwaiter().GetResult()
        $results = [System.Collections.Generic.List[object]]::new()
        foreach ($section in $report.Sections) {
            foreach ($values in $section.Rows) {
                $row = [ordered]@{}
                if ($section.Name) { $row['Section'] = $section.Name }
                for ($index = 0; $index -lt $section.Columns.Length; $index++) {
                    $row[$section.Columns[$index]] = $values[$index]
                }
                $results.Add([PSCustomObject]$row)
            }
        }
        if ($results.Count -eq 0) {
            Write-Host 'No audit events found.'
            return
        }
        Write-KeeperReportOutput -Rows @($results) -Format $Format -Output $Output -JsonDepth 5
    }
    catch {
        Write-Error (Get-KeeperReportFailureMessage -Exception $_.Exception) -ErrorAction Stop
    }
}
New-Alias -Name kar -Value Get-KeeperAuditReport
New-Alias -Name ar -Value Get-KeeperAuditReport

function Export-KeeperAuditLog {
    <# .SYNOPSIS Export enterprise audit events to a configured target. #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true)]
        [ValidateSet('json','syslog','splunk','sumo','azure-la','syslog-port')][string] $Target,
        [string] $Record,
        [string] $FilePath,
        [string] $Url,
        [string] $Token,
        [string] $SyslogHost,
        [int] $SyslogPort,
        [ValidateSet('tcp','udp')][string] $SyslogProtocol = 'tcp',
        [switch] $UseSsl,
        [switch] $OctetCounting,
        [string] $WorkspaceId,
        [string] $WorkspaceKey,
        [string[]] $SharedFolderUid,
        [long[]] $NodeId,
        [int] $Days,
        [long] $LastEventTime = 0,
        [switch] $Anonymize,
        [switch] $IgnoreCertificateErrors
    )

    [Enterprise]$enterprise = getEnterprise
    [KeeperSecurity.Vault.VaultOnline]$vault = $null
    try { $vault = getVault } catch {
        if ($Record) { throw "Keeper vault is required for audit export state: $($_.Exception.Message)" }
    }
    $options = [KeeperSecurity.Enterprise.AuditLogDeliveryOptions]::new()
    $options.Target = $Target
    $options.Record = $Record
    $options.FilePath = $FilePath
    $options.Url = $Url
    $options.Token = $Token
    $options.SyslogHost = $SyslogHost
    $options.SyslogPort = $SyslogPort
    $options.SyslogProtocol = $SyslogProtocol
    $options.UseSsl = $UseSsl.IsPresent
    $options.OctetCounting = $OctetCounting.IsPresent
    $options.WorkspaceId = $WorkspaceId
    $options.WorkspaceKey = $WorkspaceKey
    $options.EnterpriseName = $enterprise.loader.EnterpriseName
    $options.Anonymize = $Anonymize.IsPresent
    $options.IgnoreCertificateErrors = $IgnoreCertificateErrors.IsPresent
    if ($PSBoundParameters.ContainsKey('SharedFolderUid')) { $options.SharedFolderUids = $SharedFolderUid }
    if ($PSBoundParameters.ContainsKey('NodeId')) { $options.NodeIds = $NodeId }
    if ($PSBoundParameters.ContainsKey('Days')) { $options.Days = $Days }
    if ($PSBoundParameters.ContainsKey('LastEventTime')) { $options.LastEventTime = $LastEventTime }

    if ($vault) {
        $resolved = [KeeperSecurity.Enterprise.AuditLogDeliveryExtensions]::ResolveAuditLogSettings($vault, $options)
        $options = $resolved.Options
    }
    $needsSettings = switch ($Target) {
        { $_ -in @('json','syslog') } { -not $options.FilePath }
        'splunk' { -not $options.Url -or -not $options.Token }
        'sumo' { -not $options.Url }
        'azure-la' { -not $options.WorkspaceId -or -not $options.WorkspaceKey }
        'syslog-port' { -not $options.SyslogHost -or $options.SyslogPort -le 0 }
    }
    if ($vault -and -not $resolved.RecordFound -and ($Record -or $needsSettings)) {
        $answer = Read-Host 'Create a Keeper record to store audit export settings? [y/n]'
        if ($answer -match '^(?i)y(es)?$') {
            $options.CreateRecord = $true
            $defaultTitle = if ($Record) { $Record } else { $resolved.DefaultRecordTitle }
            $title = Read-Host "Record title [Default: $defaultTitle]"
            $options.RecordTitle = if ($title) { $title } else { $defaultTitle }
            $options.FolderUid = $Script:Context.CurrentFolder
        } elseif ($Record) {
            throw "Audit export state record '$Record' was not found."
        }
    }
    switch ($Target) {
        { $_ -in @('json','syslog') } {
            if (-not $options.FilePath) { $options.FilePath = Read-Host 'Output file path' }
        }
        'splunk' {
            if (-not $options.Url) { $options.Url = Read-Host 'Splunk HEC endpoint' }
            if (-not $options.Token) { $options.Token = Read-Host 'Splunk token' }
        }
        'sumo' {
            if (-not $options.Url) { $options.Url = Read-Host 'Sumo collector HTTPS URL' }
        }
        'azure-la' {
            if (-not $options.WorkspaceId) { $options.WorkspaceId = Read-Host 'Workspace ID' }
            if (-not $options.WorkspaceKey) { $options.WorkspaceKey = Read-Host 'Workspace key' }
        }
        'syslog-port' {
            if (-not $options.SyslogHost) { $options.SyslogHost = Read-Host 'Syslog host' }
            if ($options.SyslogPort -le 0) {
                $portText = Read-Host 'Syslog port'
                $parsedPort = 0
                if (-not [int]::TryParse($portText, [ref]$parsedPort)) { throw 'Syslog port must be an integer.' }
                $options.SyslogPort = $parsedPort
            }
        }
    }
    try {
        $result = [KeeperSecurity.Enterprise.AuditLogDeliveryExtensions]::RunAuditLogExportAsync(
            $enterprise.loader.Auth, $enterprise.enterpriseData, $vault, $options
        ).GetAwaiter().GetResult()
    } catch {
        $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message $_.Exception.Message))
        return
    }
    Write-Host "Exported $($result.ExportedCount) audit event(s)."
    return [PSCustomObject]@{
        ExportedCount = $result.ExportedCount
        LastEventTime = $result.LastEventTime
        Target = $Target
        Success = $true
    }
}
New-Alias -Name kal -Value Export-KeeperAuditLog
New-Alias -Name al -Value Export-KeeperAuditLog

function ConvertTo-KeeperImportObject {
    param(
        [Parameter(Mandatory = $false)]$Value,
        [Parameter(Mandatory = $false)][int]$Depth = 0
    )

    if ($Depth -gt 100) {
        throw 'Template JSON nesting exceeds the maximum supported depth of 100.'
    }

    if ($null -eq $Value -or $Value -is [string] -or $Value -is [ValueType]) {
        return $Value
    }

    if ($Value -is [System.Collections.IDictionary]) {
        $result = New-Object 'System.Collections.Generic.Dictionary[string, object]'
        foreach ($entry in $Value.GetEnumerator()) {
            if ($entry.Key -is [string]) {
                $result[$entry.Key] = ConvertTo-KeeperImportObject -Value $entry.Value -Depth ($Depth + 1)
            }
        }
        return $result
    }

    if ($Value -is [System.Collections.IEnumerable]) {
        $result = @()
        foreach ($item in $Value) {
            $result += ,(ConvertTo-KeeperImportObject -Value $item -Depth ($Depth + 1))
        }
        return $result
    }

    $result = New-Object 'System.Collections.Generic.Dictionary[string, object]'
    foreach ($property in $Value.PSObject.Properties) {
        $result[$property.Name] = ConvertTo-KeeperImportObject -Value $property.Value -Depth ($Depth + 1)
    }
    return $result
}

function Invoke-KeeperEnterprisePush {
    <#
    .SYNOPSIS
    Pushes templated records to enterprise user vaults.

    .DESCRIPTION
    Each target receives independent records. Source UIDs and folder assignments are
    cleared so records are created as new records. The push does not retain a template
    link; use the returned result and normal Keeper audit records to track it.

    .PARAMETER FileName
    JSON template file. The root may be a records array or an object containing records.

    .PARAMETER Email
    One target user email or enterprise user ID.

    .PARAMETER Team
    One target team name or UID. All team members are targeted.

    .PARAMETER Users
    Additional target user emails, enterprise user IDs, or display names. Combined with -Email.

    .PARAMETER Teams
    Additional target team names or UIDs. Combined with -Team.

    .PARAMETER DryRun
    Resolve targets and show planned actions without creating or transferring records.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)] [string] $FileName,
        [Parameter(Mandatory = $false)] [string] $Email,
        [Parameter(Mandatory = $false)] [string] $Team,
        [Parameter(Mandatory = $false)] [string[]] $Users,
        [Parameter(Mandatory = $false)] [string[]] $Teams,
        [Parameter(Mandatory = $false)] [switch] $DryRun
    )

    if (-not (Test-Path -LiteralPath $FileName -PathType Leaf)) {
        Write-Error "Template file '$FileName' was not found."
        return
    }

    try {
        $json = Get-Content -LiteralPath $FileName -Raw | ConvertFrom-Json -ErrorAction Stop
        $hasRecordsProperty = $null -ne $json.PSObject.Properties['records']
        $document = if ($hasRecordsProperty) { $json } else { @{ records = @($json) } }
        $document = ConvertTo-KeeperImportObject $document
        $importJson = [KeeperSecurity.Commands.ImportJsonValue]::FromLegacyObject($document)
        $importFile = [KeeperSecurity.Vault.KeeperImport]::LoadJsonDictionary($importJson)
        $importRecords = if ($null -eq $importFile.Records) { @() } else { @($importFile.Records) }
        foreach ($record in $importRecords) {
            $record.Uid = $null
            $record.Folders = $null
        }
    }
    catch {
        Write-Error "Unable to parse template file: $($_.Exception.Message)"
        return
    }

    if (@($importRecords).Count -eq 0) {
        Write-Error 'Template file contains no records.'
        return
    }

    $userTargets = [System.Collections.Generic.List[string]]::new()
    foreach ($userTarget in @($Users | Where-Object { $_ })) {
        [void]$userTargets.Add($userTarget)
    }
    if ($Email) { [void]$userTargets.Add($Email) }

    $teamTargets = [System.Collections.Generic.List[string]]::new()
    foreach ($teamTarget in @($Teams | Where-Object { $_ })) {
        [void]$teamTargets.Add($teamTarget)
    }
    if ($Team) { [void]$teamTargets.Add($Team) }
    if ($userTargets.Count -eq 0 -and $teamTargets.Count -eq 0) {
        Write-Error 'Specify -Email/-Users or -Team/-Teams.'
        return
    }

    $enterprise = getEnterprise
    $vault = getVault
    $warnings = Get-EnterpriseSdkWarningCallback
    $options = New-Object KeeperSecurity.Enterprise.EnterprisePushOptions
    $options.Users = [string[]]$userTargets
    $options.Teams = [string[]]$teamTargets
    $options.DryRun = $DryRun.IsPresent
    $options.Warnings = $warnings

    $result = $enterprise.enterpriseData.PushEnterpriseRecords($vault, $importRecords, $options).GetAwaiter().GetResult()
    [PSCustomObject]@{
        RecordsCreated = $result.RecordsCreated
        RecordsFailed = $result.RecordsFailed
        TransfersCompleted = $result.TransfersCompleted
        TransfersFailed = $result.TransfersFailed
        Actions = $result.Actions
    }
}
New-Alias -Name kep -Value Invoke-KeeperEnterprisePush

function Invoke-KeeperTeamApprove {
    <#
    .SYNOPSIS
    Approves queued teams and queued team users provisioned by SCIM or Active Directory Bridge.

    .DESCRIPTION
    By default, approves both queued teams and queued team users. Use -TeamsOnly or -UsersOnly
    to limit the operation to one category.

    .PARAMETER TeamsOnly
    Approve queued teams only.

    .PARAMETER UsersOnly
    Approve queued team users only.

    .PARAMETER RestrictEdit
    Disable record edits for approved teams.

    .PARAMETER RestrictShare
    Disable record re-shares for approved teams.

    .PARAMETER RestrictView
    Disable viewing or copying passwords for approved teams.

    .PARAMETER Force
    Refresh enterprise and queued-team data before approving.

    .PARAMETER DryRun
    Report planned approvals without executing them.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)] [switch] $TeamsOnly,
        [Parameter(Mandatory = $false)] [switch] $UsersOnly,
        [Parameter(Mandatory = $false)] [switch] $RestrictEdit,
        [Parameter(Mandatory = $false)] [switch] $RestrictShare,
        [Parameter(Mandatory = $false)] [switch] $RestrictView,
        [Parameter(Mandatory = $false)] [switch] $Force,
        [Parameter(Mandatory = $false)] [switch] $DryRun
    )

    $enterprise = getEnterprise
    if ($Force.IsPresent) {
        if ($null -eq $enterprise.loader) {
            Write-Error 'Enterprise data loader is not available. Connect as an enterprise administrator and try again.'
            return
        }
        try {
            $enterprise.loader.Load().GetAwaiter().GetResult() | Out-Null
        }
        catch {
            Write-Error "Unable to refresh enterprise data: $($_.Exception.Message)"
            return
        }
    }
    if ($null -eq $enterprise.enterpriseData) {
        Write-Error 'Enterprise data is not available. Connect as an enterprise administrator and try again.'
        return
    }
    if ($null -eq $enterprise.queuedTeamData) {
        Write-Error 'Queued team data is not available. Connect as an enterprise administrator and try again.'
        return
    }
    if ($TeamsOnly.IsPresent -and $UsersOnly.IsPresent) {
        Write-Error 'Specify only one of -TeamsOnly or -UsersOnly.'
        return
    }

    $approveTeams = -not $UsersOnly.IsPresent
    $approveUsers = -not $TeamsOnly.IsPresent

    $warnings = Get-EnterpriseSdkWarningCallback
    $options = New-Object KeeperSecurity.Enterprise.TeamApproveOptions
    $options.ApproveTeams = $approveTeams
    $options.ApproveUsers = $approveUsers
    $options.RestrictEdit = $RestrictEdit.IsPresent
    $options.RestrictShare = $RestrictShare.IsPresent
    $options.RestrictView = $RestrictView.IsPresent
    $options.DryRun = $DryRun.IsPresent
    $options.Warnings = $warnings

    try {
        $result = $enterprise.enterpriseData.ApproveQueuedTeams($enterprise.queuedTeamData, $options).GetAwaiter().GetResult()
    }
    catch [KeeperSecurity.Authentication.KeeperApiException] {
        Write-Error "Team approval failed: $($_.Exception.Message)"
        return
    }
    catch {
        Write-Error "Unexpected team approval error: $($_.Exception.Message)"
        return
    }

    [PSCustomObject]@{
        TeamsApproved = $result.TeamsApproved
        TeamsFailed = $result.TeamsFailed
        UsersApproved = $result.UsersApproved
        UsersFailed = $result.UsersFailed
        Actions = if ($null -eq $result.Actions) { @() } else { @($result.Actions) }
    }
}
New-Alias -Name kta -Value Invoke-KeeperTeamApprove
