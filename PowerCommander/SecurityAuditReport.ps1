function Script:Show-KeeperSecurityAuditSyntaxHelp {
    Write-Host @"
Security Audit Report Command Syntax Description:

Column Name       Description
  email             e-mail address
  name              user display name
  sync_pending      whether security data sync is pending
  weak              number of records whose password strength is in the weak category
  fair              number of records whose password strength is in the fair category
  medium            number of records whose password strength is in the medium category
  strong            number of records whose password strength is in the strong category
  reused            number of reused passwords
  unique            number of unique passwords
  securityScore     security score (0-100)
  twoFactorChannel  2FA - On/Off
  node              enterprise node path

BreachWatch Columns (with -BreachWatch):
  at_risk           number of at-risk records
  passed            number of passed records
  ignored           number of ignored records

Switches:
  -Format <table|json|csv>        format of the report
  -Output <FILENAME>              output to the given filename
  -SyntaxHelp                     display description of each column in the report
  -Node <name|UID>                name(s) or UID(s) of node(s) to filter results by
  -BreachWatch                    display a BreachWatch security report
  -ShowUpdated                    calculate current security audit scores locally
  -Save                           push updated scores to Keeper
  -ScoreType <type>               strong_passwords or default
  -AttemptFix                     reset invalid security-data for affected users
  -Force                          skip confirmation prompts
"@
}

function Script:Confirm-KeeperSecurityAuditAction {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Prompt,

        [Parameter()]
        [switch] $Force
    )

    if ($Force) {
        return $true
    }

    $answer = Read-Host $Prompt
    return ($answer -match '^(?i)y(es)?$')
}

function Script:Test-KeeperRunReportsPrivilege {
    param(
        [Parameter(Mandatory = $true)]
        [Enterprise] $Enterprise
    )

    if ($null -eq $Enterprise.enterpriseData -or $null -eq $Enterprise.roleData -or
        $null -eq $Enterprise.loader -or $null -eq $Enterprise.loader.Auth) {
        return $false
    }
    return Test-KeeperEnterpriseReportPrivilege -Enterprise $Enterprise -Privilege 'RUN_REPORTS'
}

function Script:Test-KeeperEnterpriseAddonEnabled {
    param(
        [Parameter(Mandatory = $true)]
        [Enterprise] $Enterprise,

        [Parameter(Mandatory = $true)]
        [string] $AddonName
    )

    $license = $Enterprise.enterpriseData.EnterpriseLicense
    if ($null -eq $license) {
        return $false
    }

    if ([string]::Equals($license.LicenseStatus, 'business_trial', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }

    foreach ($addon in @($license.AddOns)) {
        if (-not [string]::Equals($addon.Name, $AddonName, [System.StringComparison]::OrdinalIgnoreCase)) {
            continue
        }

        if ($addon.Enabled -or $addon.IncludedInProduct) {
            return $true
        }
    }

    return $false
}

function Script:Write-KeeperSecurityAuditOutput {
    param(
        [Parameter(Mandatory = $true)]
        [object[]] $Rows,

        [Parameter(Mandatory = $true)]
        [bool] $ShowBreachWatch,

        [Parameter(Mandatory = $true)]
        [ValidateSet('table', 'json', 'csv')]
        [string] $Format,

        [Parameter()]
        [string] $Output
    )

    $title = if ($ShowBreachWatch) { 'Security Audit Report (BreachWatch)' } else { 'Security Audit Report' }
    $internalFields = if ($ShowBreachWatch) {
        @('email', 'name', 'sync_pending', 'at_risk', 'passed', 'ignored')
    } else {
        @('email', 'name', 'sync_pending', 'weak', 'fair', 'medium', 'strong', 'reused', 'unique', 'securityScore', 'twoFactorChannel', 'node')
    }

    $displayRows = if ($ShowBreachWatch) {
        $Rows | Select-Object @{Name='Email';Expression={$_.email}},
            @{Name='Name';Expression={$_.name}},
            @{Name='Sync Pending';Expression={$_.sync_pending}},
            @{Name='At Risk';Expression={$_.at_risk}},
            @{Name='Passed';Expression={$_.passed}},
            @{Name='Ignored';Expression={$_.ignored}}
    } else {
        $Rows | Select-Object @{Name='Email';Expression={$_.email}},
            @{Name='Name';Expression={$_.name}},
            @{Name='Sync Pending';Expression={$_.sync_pending}},
            @{Name='Weak';Expression={$_.weak}},
            @{Name='Fair';Expression={$_.fair}},
            @{Name='Medium';Expression={$_.medium}},
            @{Name='Strong';Expression={$_.strong}},
            @{Name='Reused';Expression={$_.reused}},
            @{Name='Unique';Expression={$_.unique}},
            @{Name='Security Score';Expression={$_.securityScore}},
            @{Name='2FA';Expression={$_.twoFactorChannel}},
            @{Name='Node';Expression={$_.node}}
    }

    switch ($Format) {
        'json' {
            $jsonRows = foreach ($row in $Rows) {
                $jsonRow = [ordered]@{}
                foreach ($field in $internalFields) {
                    $jsonRow[$field] = $row.$field
                }
                [PSCustomObject]$jsonRow
            }
            $jsonText = $jsonRows | ConvertTo-Json -Depth 5
            if ($Output) {
                Set-Content -Path $Output -Value $jsonText -Encoding utf8
                Write-Host "Output written to $Output"
                return
            }
            return $jsonText
        }
        'csv' {
            $csvText = ($displayRows | ConvertTo-Csv -NoTypeInformation)
            if ($Output) {
                Set-Content -Path $Output -Value $csvText -Encoding utf8
                Write-Host "Output written to $Output"
                return
            }
            return $csvText
        }
        default {
            if ($Output) {
                $tableText = @($displayRows | Format-Table -Property * -AutoSize | Out-String -Width 8192)
                Set-Content -Path $Output -Value @($title, '', $tableText) -Encoding utf8
                Write-Host "Output written to $Output"
                return
            }

            Write-Host ""
            Write-Host $title
            $displayRows | Format-Table -Property * -AutoSize | Out-String -Width 8192
        }
    }
}

function Get-KeeperSecurityAuditReport {
    <# .SYNOPSIS Run an enterprise security audit report. #>
    [CmdletBinding()]
    param(
        [ValidateSet('table', 'json', 'csv')][string] $Format = 'table',
        [Alias('o')][string] $Output,
        [switch] $SyntaxHelp,
        [Alias('n')][string[]] $Node,
        [Alias('b')][switch] $BreachWatch,
        [Alias('su')][switch] $ShowUpdated,
        [Alias('s')][switch] $Save,
        [Alias('st')][ValidateSet('strong_passwords', 'default')][string] $ScoreType = 'default',
        [switch] $RecordDetails,
        [switch] $AttemptFix,
        [Alias('f')][switch] $Force
    )
    if ($SyntaxHelp) { Show-KeeperSecurityAuditSyntaxHelp; return }
    [Enterprise]$enterprise = getEnterprise
    if (-not (Test-KeeperRunReportsPrivilege -Enterprise $enterprise)) {
        $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message 'You do not have the required privilege to perform this operation.'))
        return
    }
    $request = [KeeperSecurity.Enterprise.SecurityAuditReportRequest]::new()
    $request.Nodes = [string[]]@($Node)
    $request.ShowUpdated = $ShowUpdated.IsPresent -or $Save.IsPresent
    $request.Save = $Save.IsPresent
    $request.AttemptFix = $AttemptFix.IsPresent
    $request.ScoreType = $ScoreType
    $request.RecordDetails = $RecordDetails.IsPresent
    $request.Debug = $PSBoundParameters.ContainsKey('Debug')
    try {
        $report = [KeeperSecurity.Enterprise.SecurityAuditReportExtensions]::GetSecurityAuditReportAsync(
            $enterprise.loader, $enterprise.enterpriseData, $request
        ).GetAwaiter().GetResult()
    } catch {
        $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message $_.Exception.Message))
        return
    }
    foreach ($errorRow in $report.DecryptionErrors) {
        Write-Warning "Unable to decrypt security report for $($errorRow.Email): $($errorRow.Reason)"
    }
    if ($AttemptFix -and $report.InvalidUserIds.Count -gt 0 -and
        (Confirm-KeeperSecurityAuditAction -Prompt 'Do you want to reset their security data? (y/n)' -Force:$Force.IsPresent)) {
        [KeeperSecurity.Enterprise.SecurityAuditReportExtensions]::ClearSecurityDataAsync(
            $enterprise.loader, $report.InvalidUserIds,
            [Enterprise.ClearSecurityDataType]::ForceClientResendSecurityData
        ).GetAwaiter().GetResult()
    }
    if ($Save -and (Confirm-KeeperSecurityAuditAction -Prompt 'Push updated security scores to Keeper? (y/n)' -Force:$Force.IsPresent)) {
        try {
            [KeeperSecurity.Enterprise.SecurityAuditReportExtensions]::SyncSecurityDataAsync(
                $enterprise.loader, $report
            ).GetAwaiter().GetResult()
        } catch {
            $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message "Error saving security reports: $($_.Exception.Message)"))
            return
        }
    }
    if ($PSBoundParameters.ContainsKey('Debug')) {
        $debugRows = @($report.DebugRows | ForEach-Object {
            [PSCustomObject][ordered]@{
                vault_owner = $_.VaultOwner
                old_incremental_data = $_.OldIncrementalData
                current_incremental_data = $_.CurrentIncrementalData
            }
        })
        Write-KeeperReportOutput -Rows $debugRows -Format $Format -Output $Output
        return
    }
    if ($RecordDetails) {
        $detailRows = @($report.RecordDetails | ForEach-Object {
            [PSCustomObject][ordered]@{
                email = $_.Email; name = $_.Name; record_uid = $_.RecordUid
                strength = $_.Strength; strength_category = $_.StrengthCategory; node = $_.Node
            }
        })
        Write-KeeperReportOutput -Rows $detailRows -Format $Format -Output $Output
        return
    }
    $rows = @($report.Rows | Sort-Object Email | ForEach-Object {
        [PSCustomObject]@{
            email = $_.Email; name = $_.Name; sync_pending = $_.SyncPending
            weak = $_.Weak; fair = $_.Fair; medium = $_.Medium; strong = $_.Strong
            reused = $_.Reused; unique = $_.Unique; securityScore = $_.SecurityScore
            twoFactorChannel = $_.TwoFactorChannel; node = $_.Node
            at_risk = $_.AtRisk; passed = $_.Passed; ignored = $_.Ignored
        }
    })
    Write-KeeperSecurityAuditOutput -Rows $rows -ShowBreachWatch:$BreachWatch.IsPresent -Format $Format -Output $Output
}

function Sync-KeeperSecurityAuditReport {
    <# .SYNOPSIS Request a security audit data sync for enterprise vault owners. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true, Position=0)][string[]]$Email,
        [switch]$Soft,
        [switch]$Medium,
        [switch]$Hard,
        [switch]$Force,
        [ValidateSet('table','csv','json')][string]$Format = 'table',
        [string]$Output
    )
    if (([int]$Soft.IsPresent + [int]$Medium.IsPresent + [int]$Hard.IsPresent) -gt 1) {
        Write-Error '-Soft, -Medium, and -Hard are mutually exclusive.' -ErrorAction Stop
    }
    [Enterprise]$enterprise = getEnterprise
    if (-not (Test-KeeperRunReportsPrivilege -Enterprise $enterprise)) {
        Write-Error 'RUN_REPORTS privilege is required.' -ErrorAction Stop
    }
    $type = if ($Hard) { [Enterprise.ClearSecurityDataType]::ForceClientResendSecurityData }
        elseif ($Medium) { [Enterprise.ClearSecurityDataType]::ForceClientCheckForMissingData }
        else { [Enterprise.ClearSecurityDataType]::RecalculateSummaryReport }
    if (-not (Confirm-KeeperSecurityAuditAction -Prompt 'Sync security audit data? (y/n)' -Force:$Force)) { return }
    try {
        $count = [KeeperSecurity.Enterprise.SecurityAuditReportExtensions]::RunSecurityAuditSyncAsync(
            $enterprise.loader, $enterprise.enterpriseData, [string[]]$Email, $type
        ).GetAwaiter().GetResult()
        Write-Host "Requested security audit sync for $count user(s)."
        if ($PSBoundParameters.ContainsKey('Verbose')) {
            Get-KeeperSecurityAuditReport -Format $Format -Output $Output -Force:$Force
        }
    }
    catch { Write-Error $_.Exception.Message }
}
New-Alias -Name sar -Value Get-KeeperSecurityAuditReport
New-Alias -Name sas -Value Sync-KeeperSecurityAuditReport

function Get-KeeperBreachWatchReport {
    <# .SYNOPSIS Run the enterprise BreachWatch report. #>
    [CmdletBinding()]
    param(
        [ValidateSet('table', 'json', 'csv')][string] $Format = 'table',
        [Alias('o')][string] $Output
    )
    [Enterprise]$enterprise = getEnterprise
    if (-not (Test-KeeperRunReportsPrivilege -Enterprise $enterprise)) {
        $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message 'You do not have the required privilege to run a BreachWatch report'))
        return
    }
    if (-not (Test-KeeperEnterpriseAddonEnabled -Enterprise $enterprise -AddonName 'enterprise_breach_watch')) {
        throw 'BreachWatch is not enabled for this enterprise.'
    }
    try {
        $options = [KeeperSecurity.Enterprise.BreachWatchReportOptions]::new()
        $options.Save = $true
        $report = [KeeperSecurity.Enterprise.BreachWatchReportExtensions]::GenerateBreachWatchReportAsync(
            $enterprise.loader, $enterprise.enterpriseData,
            $options
        ).GetAwaiter().GetResult()
    } catch {
        $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message $_.Exception.Message))
        return
    }
    $rows = @($report.Rows | Sort-Object Email | ForEach-Object {
        [PSCustomObject]@{
            email = $_.Email; name = $_.Name; sync_pending = $_.SyncPending
            at_risk = $_.AtRisk; passed = $_.Passed; ignored = $_.Ignored
        }
    })
    Write-KeeperSecurityAuditOutput -Rows $rows -ShowBreachWatch:$true -Format $Format -Output $Output
}

Set-Alias -Name bw-report -Value Get-KeeperBreachWatchReport
