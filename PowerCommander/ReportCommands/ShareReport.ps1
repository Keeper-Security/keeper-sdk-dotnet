function Script:Write-ShareReportOutput {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]] $Rows,

        [Parameter()]
        [string] $Title,

        [Parameter(Mandatory = $true)]
        [ValidateSet('table', 'json', 'csv')]
        [string] $Format,

        [Parameter()]
        [string] $Output,

        [Parameter()]
        [string[]] $EmptyColumns
    )

    $Output = Resolve-KeeperReportOutputPath -Output $Output -Format $Format

    if (-not $Rows -or $Rows.Count -eq 0) {
        if ($EmptyColumns -and $EmptyColumns.Count -gt 0) {
            switch ($Format) {
                'json' { $emptyText = '[]' }
                'csv' {
                    $emptyText = (@($EmptyColumns | ForEach-Object { '"' + $_.Replace('"', '""') + '"' }) -join ',')
                }
                default {
                    $emptyText = ($EmptyColumns -join '    ') + [Environment]::NewLine +
                        ((@($EmptyColumns | ForEach-Object { '-' * $_.Length })) -join '    ')
                }
            }
            if ($Output) {
                Set-Content -Path $Output -Value $emptyText -Encoding utf8
                Write-Host "Output written to $Output"
            }
            else {
                Write-Output $emptyText
            }
            return
        }
        Write-Warning 'No data to display.'
        return
    }

    switch ($Format) {
        'json' {
            $jsonText = $Rows | ConvertTo-Json -Depth 5
            if ($Output) {
                Set-Content -Path $Output -Value $jsonText -Encoding utf8
                Write-Host "Output written to $Output"
                return
            }
            return $jsonText
        }
        'csv' {
            $csvText = $Rows | ConvertTo-Csv -NoTypeInformation
            if ($Output) {
                Set-Content -Path $Output -Value $csvText -Encoding utf8
                Write-Host "Output written to $Output"
                return
            }
            return $csvText
        }
        default {
            if ($Output) {
                $tableText = @($Rows | Format-Table -Property * -AutoSize | Out-String -Width 8192)
                $content = @()
                if ($Title) { $content += $Title; $content += '' }
                $content += $tableText
                Set-Content -Path $Output -Value $content -Encoding utf8
                Write-Host "Output written to $Output"
                return
            }

            if ($Title) {
                Write-Host ''
                Write-Host $Title
            }
            $Rows | Format-Table -Property * -AutoSize | Out-String -Width 8192
        }
    }
}

function Get-KeeperShareReport {
    <# .SYNOPSIS Show a report of shared records and shared folders. #>
    [CmdletBinding()]
    Param (
        [ValidateSet('table', 'json', 'csv')][string] $Format = 'table',
        [string] $Output,
        [Alias('r')][string[]] $Record,
        [Alias('e')][string[]] $Email,
        [Alias('o')][switch] $Owner,
        [switch] $ShareDate,
        [Alias('sf')][switch] $SharedFolders,
        [Alias('f')][switch] $Folders,
        [Alias('tu')][switch] $ShowTeamUsers,
        [Parameter(ValueFromRemainingArguments=$true)][string[]] $Container
    )
    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    $options = [KeeperSecurity.Vault.ShareReportOptions]::new()
    $options.Records = $Record
    $options.Emails = $Email
    $options.Containers = $Container
    $options.ShowTeamUsers = $ShowTeamUsers.IsPresent
    $options.Detailed = $PSBoundParameters.ContainsKey('Verbose')
    $options.IncludeShareDate = $ShareDate.IsPresent
    $view = if ($Folders) { 'Folders' }
        elseif ($SharedFolders -and $Email) { 'UserFolders' }
        elseif ($Record) { 'RecordDetail' }
        elseif ($Owner) { 'Owner' }
        elseif ($Email) { 'UserRecords' }
        else { 'Summary' }
    $options.View = [System.Enum]::Parse([KeeperSecurity.Vault.ShareReportView], $view)
    $enterpriseData = $null
    if ($ShowTeamUsers) {
        try { $enterpriseData = (getEnterprise).enterpriseData }
        catch { Write-Warning 'Team membership is unavailable for this account.' }
    }
    try {
        $report = [KeeperSecurity.Vault.ShareReportExtensions]::GenerateShareReportAsync(
            $vault, $options, $enterpriseData
        ).GetAwaiter().GetResult()
    } catch { Write-Error $_.Exception.Message; return }
    foreach ($missing in $report.MissingRecords) { Write-Warning "Record $missing not found." }
    foreach ($missing in $report.MissingContainers) { Write-Warning "Container $missing not found." }
    foreach ($warning in $report.Warnings) { Write-Warning $warning }
    $columnMap = [ordered]@{
        shared_to = 'Shared To'; records = 'Records'; shared_folders = 'Shared Folders'
        username = 'Username'; record_owner = 'Record Owner'; record_uid = 'Record UID'
        record_title = 'Record Title'; folder_uid = 'Folder UID'; folder_name = 'Folder Name'
        folder_path = 'Folder Path'; share_type = 'Share Type'; permissions = 'Permissions'
        share_date = 'Share Date'; shared_with = 'Shared With'
    }
    $rows = @($report.Rows | ForEach-Object {
        $sourceRow = $_
        $row = [ordered]@{}
        foreach ($column in $report.Columns) {
            $property = switch ($column) {
                'share_date' { 'ShareDateText' }
                default { ($column -split '_' | ForEach-Object { $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) }) -join '' }
            }
            $row[$columnMap[$column]] = $sourceRow.$property
        }
        [PSCustomObject]$row
    })
    Write-ShareReportOutput -Rows $rows -Title $report.Title -Format $Format -Output $Output -EmptyColumns @($report.Columns | ForEach-Object { $columnMap[$_] })
}

function Get-KeeperSharedRecordsReport {
    <# .SYNOPSIS Report records shared by the logged-in user. #>
    [CmdletBinding()]
    Param (
        [Alias('tu')][switch] $ShowTeamUsers,
        [switch] $AllRecords,
        [string[]] $Folder,
        [ValidateSet('table', 'json', 'csv')][string] $Format = 'table',
        [string] $Output
    )
    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    $options = [KeeperSecurity.Vault.SharedRecordsReportOptions]::new()
    $options.ShowTeamUsers = $ShowTeamUsers.IsPresent
    $options.AllRecords = $AllRecords.IsPresent
    $options.Folders = $Folder
    $enterpriseData = $null
    if ($ShowTeamUsers) {
        try { $enterpriseData = (getEnterprise).enterpriseData }
        catch { Write-Warning 'Team membership is unavailable for this account.' }
    }
    try {
        $report = [KeeperSecurity.Vault.ShareReportExtensions]::GenerateSharedRecordsReportAsync(
            $vault, $options, $enterpriseData
        ).GetAwaiter().GetResult()
    } catch { Write-Error $_.Exception.Message; return }
    foreach ($missing in $report.MissingFolders) { Write-Warning "Folder $missing not found." }
    $rows = @($report.Rows | ForEach-Object {
        $item = $_
        $row = [ordered]@{}
        if ($AllRecords) { $row.Owner = $item.Owner }
        $row['Record UID'] = $item.RecordUid
        $row.Title = $item.Title
        $row['Share Type'] = $item.ShareType
        $row['Shared To'] = if ($item.AwaitingApproval) { "$($item.SharedTo) (pending)" } else { $item.SharedTo }
        $row.Permissions = $item.Permissions
        $row['Folder Path'] = $item.FolderPath
        [PSCustomObject]$row
    })
    $columns = if ($AllRecords) { @('Owner') } else { @() }
    $columns += @('Record UID', 'Title', 'Share Type', 'Shared To', 'Permissions', 'Folder Path')
    Write-ShareReportOutput -Rows $rows -Title 'Shared Records Report' -Format $Format -Output $Output -EmptyColumns $columns
}

New-Alias -Name ksrr -Value Get-KeeperSharedRecordsReport
New-Alias -Name srr -Value Get-KeeperSharedRecordsReport
