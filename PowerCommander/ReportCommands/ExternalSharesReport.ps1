#requires -Version 5.1

function Get-KeeperExternalSharesReport {
    <# .SYNOPSIS Run an enterprise external shares report. #>
    [CmdletBinding()]
    param(
        [ValidateSet('table', 'json', 'csv')][string]$Format = 'table',
        [string]$Output,
        [Alias('a')][ValidateSet('remove', 'none')][string]$Action = 'none',
        [Alias('t')][ValidateSet('direct', 'shared-folder', 'all')][string]$ShareType = 'all',
        [Alias('f')][switch]$Force,
        [Alias('r')][switch]$RefreshData
    )
    try {
        [Enterprise]$enterprise = getEnterprise
        $options = [KeeperSecurity.Vault.ExternalSharesReportOptions]::new()
        $options.RoleData = $enterprise.roleData
        $options.ShareType = $ShareType
        $options.RefreshData = $RefreshData.IsPresent
        $rows = @([KeeperSecurity.Vault.ExternalSharesReportExtensions]::GenerateExternalSharesReportAsync(
            $enterprise.loader, $enterprise.enterpriseData, $options
        ).GetAwaiter().GetResult())
        if ($Action -eq 'remove') {
            if ($rows.Count -eq 0) {
                Write-Host 'No external shares found.'
                return
            }
            if (-not $Force) {
                Write-Host 'You are about to delete the following shares:'
                $rows | Format-Table -Property Uid, Name, Type, SharedTo, Permissions -AutoSize
                $answer = Read-Host 'Do you wish to proceed? (y/n)'
                if ($answer -notin @('y', 'Y', 'yes', 'YES', 'Yes')) {
                    Write-Host 'Action aborted.'
                    return
                }
            }
            [KeeperSecurity.Vault.VaultOnline]$vault = getVault
            $result = [KeeperSecurity.Vault.ExternalSharesReportExtensions]::RemoveExternalSharesAsync(
                $vault, [KeeperSecurity.Vault.ExternalSharesReportRow[]]$rows
            ).GetAwaiter().GetResult()
            Write-Host "Removed $($result.Removed) external share(s)."
            if ($result.Failed -gt 0) {
                Write-Error "Failed to remove $($result.Failed) external share(s): $($result.Errors -join '; ')"
            }
            return
        }
        $display = @($rows | ForEach-Object {
            [PSCustomObject][ordered]@{
                uid = $_.Uid
                name = $_.Name
                type = $_.Type
                shared_to = $_.SharedTo
                permissions = $_.Permissions
            }
        })
        Write-KeeperReportOutput -Rows $display -DisplayRows $display -Format $Format -Output $Output `
            -TableColumns @('uid', 'name', 'type', 'shared_to', 'permissions')
    }
    catch {
        $PSCmdlet.WriteError((New-KeeperReportErrorRecord -Message (Get-KeeperReportFailureMessage -Exception $_.Exception)))
    }
}
New-Alias -Name external-shares-report -Value Get-KeeperExternalSharesReport
New-Alias -Name ext-shares-report -Value Get-KeeperExternalSharesReport
New-Alias -Name esr -Value Get-KeeperExternalSharesReport
