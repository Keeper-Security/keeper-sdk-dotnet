#requires -Version 5.1

function script:Format-KeeperConversionLabel {
    param([AllowNull()][string]$Text)
    return [KeeperSecurity.Vault.KeeperNSFFolderConversionHelpers]::SanitizeForDisplay($Text)
}

function script:Get-KeeperNSFConversionPath {
    param([KeeperSecurity.Vault.VaultOnline]$Vault, [KeeperSecurity.Vault.FolderNode]$Folder)
    return [KeeperSecurity.Vault.KeeperNSFFolderConversionHelpers]::SanitizeForDisplay(
        [KeeperSecurity.Vault.KeeperNSFFolderConversionHelpers]::GetKeeperNSFFolderPath($Vault, $Folder.FolderUid))
}

function script:Resolve-KeeperNSFConversionDestination {
    param([KeeperSecurity.Vault.VaultOnline]$Vault, [string]$Identifier, [bool]$Force, [ref]$Cancelled)
    $Cancelled.Value = $false
    if ([string]::IsNullOrWhiteSpace($Identifier) -or $Identifier -eq '/' -or $Identifier -ieq 'root') { return $null }
    [KeeperSecurity.Vault.FolderNode]$folder = $null
    if ($Vault.TryResolveKeeperNSFFolderReference($Identifier, [ref]$folder)) { return $folder.FolderUid }
    if ($Identifier.Contains('/') -or $Identifier.Contains('\')) {
        throw "NSF destination '$(Format-KeeperConversionLabel $Identifier)' was not found. Specify a valid UID or full path."
    }
    $nameMatches = @($Vault.KeeperNSFFolderNodes | Where-Object { $_.Name -ieq $Identifier } | Sort-Object FolderUid)
    if ($nameMatches.Count -eq 0) { throw "NSF destination '$(Format-KeeperConversionLabel $Identifier)' was not found." }
    if ($nameMatches.Count -eq 1) { return $nameMatches[0].FolderUid }
    if ($Force) { throw "NSF destination '$(Format-KeeperConversionLabel $Identifier)' is ambiguous. Specify a UID or full path." }
    Write-Host "Select NSF destination '$(Format-KeeperConversionLabel $Identifier)':"
    for ($index = 0; $index -lt $nameMatches.Count; $index++) {
        Write-Host ('  {0}. {1} ({2})' -f ($index + 1), (Get-KeeperNSFConversionPath $Vault $nameMatches[$index]), $nameMatches[$index].FolderUid)
    }
    $choice = Read-Host 'Enter number or q to cancel'
    if ($choice -eq 'q') { $Cancelled.Value = $true; return $null }
    [int]$selected = 0
    if (-not [int]::TryParse($choice, [ref]$selected) -or $selected -lt 1 -or $selected -gt $nameMatches.Count) {
        throw 'Invalid destination selection; conversion cancelled.'
    }
    return $nameMatches[$selected - 1].FolderUid
}
