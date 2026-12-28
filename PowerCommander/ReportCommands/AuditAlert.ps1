#requires -Version 5.1

$script:AuditAlertEventTypes = $null

function Stop-KeeperAuditAlert {
    <#
    .SYNOPSIS
    Stop execution with a formatted error message.
    #>
    param([Parameter(Mandatory)][string] $Message)
    Write-Error -Message $Message -ErrorAction Stop
}

function Get-KeeperAuditAlertSettingsInternal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][KeeperSecurity.Authentication.IAuthentication] $Auth,
        [Parameter()][KeeperSecurity.Enterprise.EnterpriseData] $EnterpriseData,
        [switch] $Reload
    )
    $dimensions = [KeeperSecurity.Enterprise.AuditReportQueryExtensions]::GetAuditReportDimensionsAsync(
        $Auth, @('audit_event_type')).GetAwaiter().GetResult()
    $eventMap = @{}
    foreach ($eventType in @($dimensions.AuditEventTypes)) {
        if ($eventType.Name) { $eventMap[$eventType.Name.ToLowerInvariant()] = $eventType.Id }
    }
    $script:AuditAlertEventTypes = $eventMap
    return [KeeperSecurity.Enterprise.AuditAlertExtensions]::GetAuditAlertSettingsAsync($Auth).GetAwaiter().GetResult()
}

function Get-KeeperAuditAlertContext {
    param([Parameter(Mandatory)] $Settings, [Parameter(Mandatory)][int] $AlertId)
    if (-not $Settings -or -not $Settings.AuditAlertContext) { return $null }
    foreach ($ctx in $Settings.AuditAlertContext) {
        if ($ctx.Id -eq $AlertId) { return $ctx }
    }
    return $null
}

function Get-KeeperAuditAlertEventReverseMap {
    $revMap = @{}
    if ($null -eq $script:AuditAlertEventTypes) { return $revMap }
    foreach ($kvp in $script:AuditAlertEventTypes.GetEnumerator()) {
        $revMap[$kvp.Value] = $kvp.Key
    }
    return $revMap
}

function Get-KeeperAuditAlertUserEmailForId {
    param(
        [Parameter(Mandatory)][KeeperSecurity.Enterprise.EnterpriseData] $EnterpriseData,
        [Parameter(Mandatory)][long] $UserId
    )
    $u = $null
    if ($EnterpriseData.TryGetUserById($UserId, [ref]$u)) { return $u.Email }
    return "$UserId"
}

function ConvertTo-KeeperAuditAlertFrequencyDisplay {
    param($Freq)
    return [KeeperSecurity.Enterprise.AuditAlertExtensions]::FormatAuditAlertFrequency($Freq)
}

function Resolve-KeeperAuditAlertConfiguration {
    param([Parameter(Mandatory)] $Settings, [Parameter(Mandatory)][string] $Target)
    return [KeeperSecurity.Enterprise.AuditAlertExtensions]::ResolveAuditAlert(
        $Settings.AuditAlertFilter, $Target)
}

function Write-AuditAlertTable {
    param($Objects, [string] $Format, [string] $OutputPath)
    if ($Format -eq 'pdf') {
        Write-Warning 'PDF format is not supported; using table.'
        $Format = 'table'
    }
    Write-KeeperReportOutput -Rows @($Objects) -Format $Format -Output $OutputPath -JsonDepth 8
}

function New-AuditAlertDefinitionOptions {
    param([Parameter(Mandatory)][hashtable] $CallerParams)
    $options = [KeeperSecurity.Enterprise.AuditAlertDefinitionOptions]::new()
    if ($CallerParams.ContainsKey('Name')) { $options.Name = $CallerParams['Name'] }
    if ($CallerParams.ContainsKey('Frequency')) { $options.Frequency = $CallerParams['Frequency'] }
    if ($CallerParams.ContainsKey('AuditEvent')) { $options.AuditEvents = [string[]]$CallerParams['AuditEvent'] }
    if ($CallerParams.ContainsKey('User')) { $options.Users = [string[]]$CallerParams['User'] }
    if ($CallerParams.ContainsKey('RecordUid')) { $options.RecordUids = [string[]]$CallerParams['RecordUid'] }
    if ($CallerParams.ContainsKey('SharedFolderUid')) { $options.SharedFolderUids = [string[]]$CallerParams['SharedFolderUid'] }
    if ($CallerParams.ContainsKey('Active')) { $options.Active = $CallerParams['Active'] -eq 'on' }
    return $options
}

function New-AuditAlertRecipientOptions {
    param([Parameter(Mandatory)][hashtable] $CallerParams)
    $options = [KeeperSecurity.Enterprise.AuditAlertRecipientOptions]::new()
    if ($CallerParams.ContainsKey('RecipientName')) { $options.Name = $CallerParams['RecipientName'] }
    if ($CallerParams.ContainsKey('Email')) { $options.Email = $CallerParams['Email'] }
    if ($CallerParams.ContainsKey('Phone')) { $options.Phone = $CallerParams['Phone'] }
    if ($CallerParams.ContainsKey('Webhook')) { $options.Webhook = $CallerParams['Webhook'] }
    if ($CallerParams.ContainsKey('HttpBody')) { $options.HttpBody = $CallerParams['HttpBody'] }
    if ($CallerParams.ContainsKey('CertErrors')) { $options.CertErrors = $CallerParams['CertErrors'] }
    if ($CallerParams.ContainsKey('GenerateToken')) { $options.GenerateToken = [bool]$CallerParams['GenerateToken'] }
    return $options
}

function Invoke-AuditAlertList {
    param($Settings, [string] $Format, [string] $Output)

    if (-not $Settings -or -not $Settings.AuditAlertFilter -or $Settings.AuditAlertFilter.Length -eq 0) {
        Write-Host "No alerts found."
        return
    }
    $revMap = Get-KeeperAuditAlertEventReverseMap

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($alert in $Settings.AuditAlertFilter) {
        $ctx = Get-KeeperAuditAlertContext -Settings $Settings -AlertId $alert.Id
        $lastSent = $null
        $occCount = $null
        $sentCount = $null
        $disabled = $false
        if ($ctx) {
            $lastSent = $ctx.LastSent
            $occCount = $ctx.Counter
            $sentCount = $ctx.SentCounter
            $disabled = [bool]$ctx.Disabled
        }

        $evText = ''
        if ($alert.Filter -and $alert.Filter.Events -and $alert.Filter.Events.Length -gt 0) {
            $names = foreach ($eid in $alert.Filter.Events) {
                if ($revMap.ContainsKey($eid)) { $revMap[$eid] } else { "$eid" }
            }
            $names = @($names)
            if ($Format -eq 'json') {
                $evText = $names
            } elseif ($Format -eq 'csv') {
                $evText = $names -join ', '
            } else {
                if ($names.Length -eq 1) { $evText = $names[0] }
                elseif ($names.Length -le 3) { $evText = ($names -join ', ') }
                else { $evText = "$($names[0]), $($names[1]) +$($names.Length - 2) more" }
            }
        }

        $freq = ConvertTo-KeeperAuditAlertFrequencyDisplay $alert.Frequency
        if ($lastSent) {
            $dto = [DateTimeOffset]::MinValue
            if ([DateTimeOffset]::TryParse($lastSent, $null, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) {
                $lastSent = $dto.LocalDateTime.ToString('g')
            }
        }

        $rows.Add([PSCustomObject]@{
            Id           = $alert.Id
            Name         = $alert.Name
            Events       = $evText
            Frequency    = $freq
            Occurrences  = $occCount
            AlertsSent   = $sentCount
            LastSent     = $lastSent
            Active       = (-not $disabled)
        })
    }
    $out = $rows | Sort-Object Id
    Write-AuditAlertTable $out $Format $Output
}

function Invoke-AuditAlertView {
    param(
        $Settings,
        [KeeperSecurity.Enterprise.EnterpriseData] $EnterpriseData,
        [string] $Target,
        [switch] $All,
        [string] $Format,
        [string] $Output
    )
    $revMap = Get-KeeperAuditAlertEventReverseMap

    if ($All.IsPresent -or [string]::IsNullOrWhiteSpace($Target)) {
        if (-not $Settings -or -not $Settings.AuditAlertFilter) { Write-Host 'No alerts found.'; return }
        $rows = foreach ($alert in $Settings.AuditAlertFilter) {
            $ctx = Get-KeeperAuditAlertContext -Settings $Settings -AlertId $alert.Id
            $ctxDisabled = if ($ctx) { [bool]$ctx.Disabled } else { $false }
            $ls = if ($ctx) { $ctx.LastSent } else { $null }
            $oc = if ($ctx) { $ctx.Counter } else { $null }
            $sc = if ($ctx) { $ctx.SentCounter } else { $null }
            $fd = $alert.Filter
            $evNames = @()
            if ($fd -and $fd.Events) {
                foreach ($eid in $fd.Events) {
                    if ($revMap.ContainsKey($eid)) { $evNames += $revMap[$eid] } else { $evNames += "$eid" }
                }
            }
            $users = @()
            if ($fd -and $fd.UserIds) {
                foreach ($uid in $fd.UserIds) {
                    $users += Get-KeeperAuditAlertUserEmailForId -EnterpriseData $EnterpriseData -UserId ([long]$uid)
                }
            }
            $sf = @()
            if ($fd -and $fd.SharedFolderUids) { $sf = @($fd.SharedFolderUids | ForEach-Object { $_.Id }) }
            $rec = @()
            if ($fd -and $fd.RecordUids) { $rec = @($fd.RecordUids | ForEach-Object { $_.Id }) }
            $sep = if ($Format -eq 'csv') { ', ' } elseif ($Format -eq 'json') { $null } else { "`n" }
            $evDisplay  = if ($null -eq $sep) { $evNames } else { $evNames -join $sep }
            $usDisplay  = if ($null -eq $sep) { $users }   else { $users -join $sep }
            $sfDisplay  = if ($null -eq $sep) { $sf }      else { $sf -join $sep }
            $recDisplay = if ($null -eq $sep) { $rec }     else { $rec -join $sep }
            $recipDisplay = if ($Format -eq 'json') {
                @{ SendToOriginator = $alert.SendToOriginator; Recipients = $alert.Recipients }
            } else {
                (@{ SendToOriginator = $alert.SendToOriginator; Recipients = $alert.Recipients } | ConvertTo-Json -Depth 6 -Compress)
            }

            [PSCustomObject]@{
                AlertId       = $alert.Id
                AlertName     = $alert.Name
                Status        = if ($ctxDisabled) { 'Disabled' } else { 'Enabled' }
                Frequency     = (ConvertTo-KeeperAuditAlertFrequencyDisplay $alert.Frequency)
                Occurrences   = $oc
                SentCounter   = $sc
                LastSent      = $ls
                EventTypes    = $evDisplay
                Users         = $usDisplay
                SharedFolders = $sfDisplay
                Records       = $recDisplay
                Recipients    = $recipDisplay
            }
        }
        Write-AuditAlertTable @($rows) $Format $Output
        return
    }

    $alert = Resolve-KeeperAuditAlertConfiguration -Settings $Settings -Target $Target
    $ctx = Get-KeeperAuditAlertContext -Settings $Settings -AlertId $alert.Id
    $lines = [System.Collections.Generic.List[object]]::new()
    $lines.Add([PSCustomObject]@{ Name = 'Alert ID'; Value = $alert.Id })
    $lines.Add([PSCustomObject]@{ Name = 'Alert name'; Value = $alert.Name })
    $lines.Add([PSCustomObject]@{ Name = 'Status'; Value = $(if ($ctx -and $ctx.Disabled) { 'Disabled' } else { 'Enabled' }) })
    $ls = if ($ctx) { $ctx.LastSent } else { $null }
    if ($ls) {
        $dto = [DateTimeOffset]::MinValue
        if ([DateTimeOffset]::TryParse($ls, $null, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) {
            $ls = $dto.LocalDateTime.ToString('o')
        }
    }
    $lines.Add([PSCustomObject]@{ Name = 'Frequency'; Value = (ConvertTo-KeeperAuditAlertFrequencyDisplay $alert.Frequency) })
    $lines.Add([PSCustomObject]@{ Name = 'Occurrences'; Value = $(if ($ctx) { $ctx.Counter } else { $null }) })
    $lines.Add([PSCustomObject]@{ Name = 'Sent Counter'; Value = $(if ($ctx) { $ctx.SentCounter } else { $null }) })
    $lines.Add([PSCustomObject]@{ Name = 'Last Sent'; Value = $ls })

    $fd = $alert.Filter
    if ($fd) {
        if ($fd.Events -and $fd.Events.Length -gt 0) {
            $evNames = foreach ($eid in $fd.Events) { if ($revMap.ContainsKey($eid)) { $revMap[$eid] } else { "$eid" } }
            $lines.Add([PSCustomObject]@{ Name = 'Event Types'; Value = ($evNames -join ', ') })
        }
        if ($fd.UserIds -and $fd.UserIds.Length -gt 0) {
            $un = foreach ($uid in $fd.UserIds) {
                Get-KeeperAuditAlertUserEmailForId -EnterpriseData $EnterpriseData -UserId ([long]$uid)
            }
            $lines.Add([PSCustomObject]@{ Name = 'User'; Value = ($un -join ', ') })
        }
        if ($fd.SharedFolderUids -and $fd.SharedFolderUids.Length -gt 0) {
            $lines.Add([PSCustomObject]@{ Name = 'Shared Folder'; Value = (($fd.SharedFolderUids | ForEach-Object { $_.Id }) -join ', ') })
        }
        if ($fd.RecordUids -and $fd.RecordUids.Length -gt 0) {
            $lines.Add([PSCustomObject]@{ Name = 'Record'; Value = (($fd.RecordUids | ForEach-Object { $_.Id }) -join ', ') })
        }
    }

    $lines.Add([PSCustomObject]@{ Name = 'Send To Originator (*)'; Value = $alert.SendToOriginator })
    if ($alert.Recipients) {
        foreach ($r in $alert.Recipients) {
            $lines.Add([PSCustomObject]@{ Name = '--- Recipient'; Value = $r.Id })
            $lines.Add([PSCustomObject]@{ Name = 'Name'; Value = $r.Name })
            $lines.Add([PSCustomObject]@{ Name = 'Status'; Value = $(if ($r.Disabled) { 'Disabled' } else { 'Enabled' }) })
            if ($r.Webhook) {
                $lines.Add([PSCustomObject]@{ Name = 'Webhook URL'; Value = $r.Webhook.Url })
                if ($r.Webhook.Template) { $lines.Add([PSCustomObject]@{ Name = 'HTTP Body'; Value = $r.Webhook.Template }) }
                if ($r.Webhook.Token) { $lines.Add([PSCustomObject]@{ Name = 'Webhook Token'; Value = $r.Webhook.Token }) }
                $lines.Add([PSCustomObject]@{ Name = 'Certificate Errors'; Value = $(if ($r.Webhook.AllowUnverifiedCertificate) { 'Ignore' } else { 'Enforce' }) })
            }
            if ($r.Email) { $lines.Add([PSCustomObject]@{ Name = 'Email To'; Value = $r.Email }) }
            if ($r.Phone) {
                $pd = if ($r.PhoneCountry) { "(+$($r.PhoneCountry)) $($r.Phone)" } else { $r.Phone }
                $lines.Add([PSCustomObject]@{ Name = 'Text To'; Value = $pd })
            }
        }
    }

    Write-AuditAlertTable @($lines) $Format $Output
}

function Invoke-AuditAlertHistory {
    param(
        [KeeperSecurity.Authentication.IAuthentication] $Auth,
        $Settings,
        [string] $Target,
        [string] $Format,
        [string] $Output
    )
    if ([string]::IsNullOrWhiteSpace($Target)) {
        Stop-KeeperAuditAlert 'history requires -Target (alert ID or name).'
    }
    $alert = Resolve-KeeperAuditAlertConfiguration -Settings $Settings -Target $Target
    try {
        $history = [KeeperSecurity.Enterprise.AuditAlertExtensions]::GetAuditAlertHistoryAsync(
            $Auth, [int]$alert.AlertUid
        ).GetAwaiter().GetResult()
    } catch {
        Write-Error "Failed to load alert history (get_audit_event_reports): $($_.Exception.Message)" -ErrorAction Stop
    }
    if (-not $history -or $history.Count -eq 0) {
        Write-Host 'No alert history events found.'
        return
    }
    $table = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $history) {
        $created = ''
        $epoch = 0L
        if ([long]::TryParse([string]$item.AlertSentAt, [ref]$epoch)) {
            $created = [DateTimeOffset]::FromUnixTimeSeconds($epoch).LocalDateTime.ToString('g')
        } elseif ($null -ne $item.AlertSentAt) { $created = [string]$item.AlertSentAt }
        $table.Add([PSCustomObject]@{ AlertSentAt = $created; Occurrences = $item.Occurrences })
    }
    Write-AuditAlertTable @($table) $Format $Output
}

function Invoke-AuditAlertDelete {
    param(
        [KeeperSecurity.Authentication.IAuthentication] $Auth, $Settings, [string] $Target,
        [switch] $All, [int] $From, [int] $To, [switch] $Force,
        [hashtable] $CallerParams, [string] $Format, [string] $Output
    )
    $fromId = if ($CallerParams.ContainsKey('From')) { [Nullable[int]]$From } else { $null }
    $toId = if ($CallerParams.ContainsKey('To')) { [Nullable[int]]$To } else { $null }
    $selected = [KeeperSecurity.Enterprise.AuditAlertExtensions]::SelectAuditAlerts(
        $Settings.AuditAlertFilter, $Target, $All.IsPresent, $fromId, $toId)
    if ($selected.Count -eq 0) { Write-Host 'No alerts found.'; return }
    if (-not $Force.IsPresent) {
        Write-Host "The following $($selected.Count) alert(s) will be deleted:"
        foreach ($alert in $selected) { Write-Host "  ID: $($alert.Id) | Name: $($alert.Name)" }
        $answer = Read-Host "Are you sure you want to delete $($selected.Count) alert(s)? (y/n)"
        if ($answer -notin 'y', 'yes') { Write-Host 'Deletion cancelled.'; return }
    }
    [KeeperSecurity.Enterprise.AuditAlertExtensions]::DeleteAuditAlertsAsync($Auth, $selected).GetAwaiter().GetResult() | Out-Null
    Get-KeeperAuditAlert -Action list -Reload -Format $Format -Output $Output
}

function Invoke-AuditAlertAdd {
    param(
        [KeeperSecurity.Authentication.IAuthentication] $Auth,
        [KeeperSecurity.Enterprise.EnterpriseData] $EnterpriseData,
        [hashtable] $CallerParams, [string] $Format, [string] $Output
    )
    $options = New-AuditAlertDefinitionOptions -CallerParams $CallerParams
    $vault = if ($options.RecordUids -or $options.SharedFolderUids) { getVault } else { $null }
    $alert = [KeeperSecurity.Enterprise.AuditAlertExtensions]::CreateAuditAlertAsync(
        $Auth, $EnterpriseData, $options, $vault).GetAwaiter().GetResult()
    Get-KeeperAuditAlert -Action view -Target "$($alert.Id)" -Format $Format -Output $Output
}

function Invoke-AuditAlertEdit {
    param(
        [KeeperSecurity.Authentication.IAuthentication] $Auth, $Settings,
        [KeeperSecurity.Enterprise.EnterpriseData] $EnterpriseData, [string] $Target,
        [hashtable] $CallerParams, [string] $Format, [string] $Output
    )
    $options = New-AuditAlertDefinitionOptions -CallerParams $CallerParams
    $vault = if ($options.RecordUids -or $options.SharedFolderUids) { getVault } else { $null }
    $alert = [KeeperSecurity.Enterprise.AuditAlertExtensions]::EditAuditAlertAsync(
        $Auth, $EnterpriseData, $Target, $options, $vault).GetAwaiter().GetResult()
    Get-KeeperAuditAlert -Action view -Target "$($alert.Id)" -Format $Format -Output $Output
}

function Invoke-AuditAlertResetCounts {
    param(
        [KeeperSecurity.Authentication.IAuthentication] $Auth,
        $Settings,
        [string] $Target
    )
    if ([string]::IsNullOrWhiteSpace($Target)) { Stop-KeeperAuditAlert 'reset-counts requires -Target.' }
    $alert = Resolve-KeeperAuditAlertConfiguration -Settings $Settings -Target $Target
    [KeeperSecurity.Enterprise.AuditAlertExtensions]::ResetAuditAlertCountsAsync($Auth, [int]$alert.Id).GetAwaiter().GetResult()
    Write-Host 'Alert counts reset to zero.'
}

function Invoke-AuditAlertEnableDisable {
    param(
        [KeeperSecurity.Authentication.IAuthentication] $Auth, $Settings,
        [string] $Target, [switch] $All, [bool] $Disabled,
        [string] $ActionLabel, [string] $Format, [string] $Output
    )
    $selected = [KeeperSecurity.Enterprise.AuditAlertExtensions]::SelectAuditAlerts(
        $Settings.AuditAlertFilter, $Target, $All.IsPresent)
    $count = [KeeperSecurity.Enterprise.AuditAlertExtensions]::SetAuditAlertsEnabledAsync(
        $Auth, $selected, -not $Disabled).GetAwaiter().GetResult()
    Write-Host "$ActionLabel $count alert(s)."
    if ($All.IsPresent) { Get-KeeperAuditAlert -Action list -Reload -Format $Format -Output $Output }
    else { Get-KeeperAuditAlert -Action view -Target $Target -Format $Format -Output $Output }
}

function Invoke-AuditAlertRecipient {
    param(
        [KeeperSecurity.Authentication.IAuthentication] $Auth, $Settings,
        [KeeperSecurity.Enterprise.EnterpriseData] $EnterpriseData, [string] $Target,
        [string] $RecipientAction, [string] $Recipient, [hashtable] $CallerParams,
        [string] $Format, [string] $Output
    )
    $alert = [KeeperSecurity.Enterprise.AuditAlertExtensions]::ResolveAuditAlert(
        $Settings.AuditAlertFilter, $Target)
    $options = New-AuditAlertRecipientOptions -CallerParams $CallerParams
    [KeeperSecurity.Enterprise.AuditAlertExtensions]::ApplyAuditAlertRecipientActionAsync(
        $Auth, $alert, $RecipientAction, $Recipient, $options).GetAwaiter().GetResult()
    Get-KeeperAuditAlert -Action view -Target $Target -Format $Format -Output $Output
}

function Get-KeeperAuditAlert {
    <#
    .SYNOPSIS
    Configure and inspect enterprise audit alert rules.

    .DESCRIPTION
    List, view, add, edit, delete, enable/disable audit alert rules and their recipients.
    Requires enterprise admin privileges.

    .PARAMETER Action
    list | view | history | delete | add | edit | reset-counts | enable | disable | recipient

    .EXAMPLE
    Get-KeeperAuditAlert -Action list

    .EXAMPLE
    Get-KeeperAuditAlert -Action view -Target 'My Alert'

    .EXAMPLE
    Get-KeeperAuditAlert -Action add -Name 'Logins' -AuditEvent login -Frequency event
    #>
    [CmdletBinding(DefaultParameterSetName = 'list')]
    param(
        [Parameter(Position = 0)]
        [ValidateSet('list', 'l', 'view', 'v', 'history', 'h', 'delete', 'd', 'add', 'a', 'edit', 'e', 'reset-counts', 'enable', 'disable', 'recipient', 'r')]
        [string] $Action = 'list',

        [Parameter()][string] $Target,
        [Parameter()][switch] $Reload,
        [Parameter()][switch] $All,
        [Parameter()][int] $From,
        [Parameter()][int] $To,
        [Parameter()][switch] $Force,

        [Parameter()][ValidateSet('table', 'csv', 'json', 'pdf')]
        [string] $Format = 'table',

        [Parameter()][string] $Output,

        [Parameter()][string] $Name,
        [Parameter()][string] $Frequency,
        [Parameter()][string[]] $AuditEvent,
        [Parameter()][string[]] $User,
        [Parameter()][string[]] $RecordUid,
        [Parameter()][string[]] $SharedFolderUid,
        [Parameter()][ValidateSet('on', 'off')][string] $Active,

        [Parameter()][ValidateSet('enable', 'disable', 'delete', 'add', 'edit')]
        [string] $RecipientAction,

        [Parameter()][string] $Recipient,
        [Parameter()][string] $RecipientName,
        [Parameter()][string] $Email,
        [Parameter()][string] $Phone,
        [Parameter()][string] $Webhook,
        [Parameter()][string] $HttpBody,
        [Parameter()][ValidateSet('ignore', 'enforce')][string] $CertErrors,
        [Parameter()][switch] $GenerateToken
    )

    try {
        [Enterprise]$enterprise = getEnterprise
        $auth = $enterprise.loader.Auth
        $edata = $enterprise.enterpriseData
        $settings = Get-KeeperAuditAlertSettingsInternal -Auth $auth -EnterpriseData $edata -Reload:$Reload

        $resolvedAction = switch ($Action) {
            'l' { 'list' } 'v' { 'view' } 'h' { 'history' } 'd' { 'delete' }
            'a' { 'add' } 'e' { 'edit' } 'r' { 'recipient' } default { $Action }
        }
        switch ($resolvedAction) {
            'list'         { Invoke-AuditAlertList -Settings $settings -Format $Format -Output $Output }
            'view'         { Invoke-AuditAlertView -Settings $settings -EnterpriseData $edata -Target $Target -All:$All -Format $Format -Output $Output }
            'history'      { Invoke-AuditAlertHistory -Auth $auth -Settings $settings -Target $Target -Format $Format -Output $Output }
            'delete'       { Invoke-AuditAlertDelete -Auth $auth -Settings $settings -Target $Target -All:$All -From $From -To $To -Force:$Force -CallerParams $PSBoundParameters -Format $Format -Output $Output }
            'add'          { Invoke-AuditAlertAdd -Auth $auth -EnterpriseData $edata -CallerParams $PSBoundParameters -Format $Format -Output $Output }
            'edit'         { Invoke-AuditAlertEdit -Auth $auth -Settings $settings -EnterpriseData $edata -Target $Target -CallerParams $PSBoundParameters -Format $Format -Output $Output }
            'reset-counts' { Invoke-AuditAlertResetCounts -Auth $auth -Settings $settings -Target $Target }
            'enable'       { Invoke-AuditAlertEnableDisable -Auth $auth -Settings $settings -Target $Target -All:$All -Disabled $false -ActionLabel 'enable' -Format $Format -Output $Output }
            'disable'      { Invoke-AuditAlertEnableDisable -Auth $auth -Settings $settings -Target $Target -All:$All -Disabled $true -ActionLabel 'disable' -Format $Format -Output $Output }
            'recipient'    { Invoke-AuditAlertRecipient -Auth $auth -Settings $settings -EnterpriseData $edata -Target $Target -RecipientAction $RecipientAction -Recipient $Recipient -CallerParams $PSBoundParameters -Format $Format -Output $Output }
        }
    } catch {
        $apiError = $_.Exception
        while ($apiError -and $apiError -isnot [KeeperSecurity.Authentication.KeeperApiException]) {
            $apiError = $apiError.InnerException
        }
        $failureMessage = Get-KeeperReportFailureMessage -Exception $_.Exception
        if ($apiError -is [KeeperSecurity.Authentication.KeeperApiException]) {
            if ($apiError.Code -ine 'access_denied') {
                Write-Error "Keeper API [$($apiError.Code)]: $($apiError.Message)" -ErrorAction Stop
            }
        } elseif ($failureMessage -notmatch '\[access_denied\]|required privilege to perform this operation') {
            throw
        }
        $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message 'You do not have the required privilege to perform this operation.'))
        return
    }
}
New-Alias -Name audit-alert -Value Get-KeeperAuditAlert
New-Alias -Name aa -Value Get-KeeperAuditAlert
