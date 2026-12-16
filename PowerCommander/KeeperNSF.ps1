#requires -Version 5.1
$script:KD_LABEL_WIDTH = 21
$script:KD_FOLDER_LABEL_WIDTH = 25
$script:ShareObjectsCache = $null
$script:ShareObjectsCacheAccountUid = $null

$script:KdRootFolderUid = 'AAAAAAAAAAAAAAAAAPmtNA'

$script:AccessRoleLabels = @{
    0 = 'contributor'   # Navigator
    1 = 'contributor'   # Requestor
    2 = 'viewer'
    3 = 'share-manager'
    4 = 'content-manager'
    5 = 'content-share-manager'
    6 = 'full-manager'
    7 = 'unresolved'
}

$script:AccessTypeLabels = @{
    0 = 'AT_UNKNOWN'
    1 = 'AT_OWNER'
    2 = 'AT_USER'
    3 = 'AT_TEAM'
    4 = 'AT_ENTERPRISE'
    5 = 'AT_FOLDER'
    6 = 'AT_APPLICATION'
}

$script:KdFieldLabels = @{
    name     = 'File Name'
    url      = 'URL'
    otp      = 'OTP'
    login    = 'Login'
    password = 'Password'
    host     = 'Host'
    notes    = 'Notes'
    phone    = 'Phone'
    address  = 'Address'
}

class KdFolderListItem {
    [string]$FolderUid
    [string]$Name
    [string]$ParentUid
    [int]$Subfolders
    [int]$Records
}

class KdRecordListItem {
    [string]$RecordUid
    [string]$Name
    [string]$Type
    [long]$Revision
    [int]$Version
    [bool]$Shared
    [long]$FileSize
    [long]$ThumbnailSize
}

class KdRecordDetailItem {
    [string]$RecordUid
    [string]$Title
    [string]$Type
    [int]$Version
    [long]$Revision
}

class KdUserPermission {
    [string]$Username
    [bool]$Owner
    [string]$Role
    [bool]$CanEdit
    [bool]$CanView
    [bool]$CanDelete
    [bool]$Inherited
    [bool]$DeniedAccess
}

function Reset-KdShareObjectsCache {
    $script:ShareObjectsCache = $null
    $script:ShareObjectsCacheAccountUid = $null
}

function Get-AccessRoleLabel {
    Param([int]$roleType)
    if ($script:AccessRoleLabels.ContainsKey($roleType)) {
        return $script:AccessRoleLabels[$roleType]
    }
    return 'unknown'
}

function Get-KdRecordTypeAndTitle {
    Param($record)

    if ($record -and $record.Type) {
        $recordType = $record.Type
    }
    elseif ($record -and $record.Version -eq 4) {
        $recordType = 'file'
    }
    elseif ($record -and $record.Version -eq 5) {
        $recordType = 'application'
    }
    else {
        $recordType = 'Unknown'
    }

    $title = if ($record -and $record.Title) { $record.Title } else { '' }

    return [PSCustomObject]@{
        Type  = $recordType
        Title = $title
    }
}

function New-KdFolderListItems {
    Param($vault)

    $result = [System.Collections.ArrayList]::new()
    foreach ($folder in $vault.KeeperNSFFolderNodes) {
        $item = [KdFolderListItem]::new()
        $item.FolderUid  = $folder.FolderUid
        $item.Name       = $folder.Name
        $item.ParentUid  = if ($folder.ParentUid) { $folder.ParentUid } else { '(root)' }
        $item.Subfolders = $folder.Subfolders.Count
        $item.Records    = $folder.Records.Count
        $result.Add($item) | Out-Null
    }
    return $result
}

function New-KdRecordListItems {
    Param($vault)

    $result = [System.Collections.ArrayList]::new()
    foreach ($record in $vault.KeeperNSFRecordEntries) {
        $meta = Get-KdRecordTypeAndTitle $record
        $item = [KdRecordListItem]::new()
        $item.RecordUid     = $record.RecordUid
        $item.Name          = if ($record.Title) { $record.Title } else { $meta.Title }
        $item.Type          = $meta.Type
        $item.Revision      = $record.Revision
        $item.Version       = $record.Version
        $item.Shared        = $record.Shared
        $item.FileSize      = $record.FileSize
        $item.ThumbnailSize = $record.ThumbnailSize
        $result.Add($item) | Out-Null
    }
    return $result
}

function Resolve-KdNsfObject {
    Param(
        $vault,
        [string]$Uid,
        [string]$Name
    )

    if ($Uid) {
        $resolvedFolder = resolveKeeperNSFFolder -Identifier $Uid -Vault $vault
        if ($resolvedFolder) {
            return [PSCustomObject]@{ Record = $null; Folder = $resolvedFolder }
        }
        $resolvedRecord = resolveKeeperNSFRecord -Identifier $Uid -Vault $vault
        if ($resolvedRecord) {
            return [PSCustomObject]@{ Record = $resolvedRecord; Folder = $null }
        }
    }

    if ($Name) {
        $exactFolder = resolveKeeperNSFFolder -Identifier $Name -Vault $vault
        if ($exactFolder) {
            return [PSCustomObject]@{ Record = $null; Folder = $exactFolder }
        }

        $exactRecord = resolveKeeperNSFRecord -Identifier $Name -Vault $vault
        if ($exactRecord) {
            return [PSCustomObject]@{ Record = $exactRecord; Folder = $null }
        }

        $folderMatches = [System.Collections.Generic.List[KeeperSecurity.Vault.FolderNode]]::new()
        $recordMatches = [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecord]]::new()

        foreach ($f in $vault.KeeperNSFFolderNodes) {
            if ($f.Name -and $f.Name -ilike "*$Name*") {
                $folderMatches.Add($f)
            }
        }

        foreach ($r in $vault.KeeperNSFRecordEntries) {
            if ($r.Title -and $r.Title -ilike "*$Name*") {
                $recordMatches.Add($r)
            }
        }

        if ($folderMatches.Count -gt 1) {
            throw [KeeperSecurity.Vault.AmbiguousFolderException]::new(
                $Name, $folderMatches, 'Nested Shared Folders'
            )
        }

        if ($folderMatches.Count -eq 1) {
            return [PSCustomObject]@{ Record = $null; Folder = $folderMatches[0] }
        }

        if ($recordMatches.Count -gt 1) {
            throw [KeeperSecurity.Vault.AmbiguousNsfRecordException]::new($Name, $recordMatches)
        }

        if ($recordMatches.Count -eq 1) {
            return [PSCustomObject]@{ Record = $recordMatches[0]; Folder = $null }
        }
    }

    return [PSCustomObject]@{ Record = $null; Folder = $null }
}

function Resolve-KdNsfRecord {
    Param(
        $vault,
        [string]$Identifier
    )

    $record = resolveKeeperNSFRecord -Identifier $Identifier -Vault $vault
    if ($record) {
        return $record
    }

    $matches = @($vault.KeeperNSFRecordEntries | Where-Object {
        $_.Title -and $_.Title -ilike "*$Identifier*"
    })
    if ($matches.Count -gt 1) {
        throw [KeeperSecurity.Vault.AmbiguousNsfRecordException]::new($Identifier, $matches)
    }
    if ($matches.Count -eq 1) {
        return $matches[0]
    }

    return $null
}

function Get-KdFolderNodeMap {
    Param($vault)

    $map = @{}
    foreach ($node in $vault.KeeperNSFFolderNodes) {
        if ($node.FolderUid) {
            $map[$node.FolderUid] = $node
        }
    }
    return $map
}

function Get-KeeperNSFFolderList {
    <#
	.Synopsis
	Lists all Keeper NSF folders.

	.Description
	Displays all Keeper NSF folders synced to the vault, including UID, name, parent, and subfolder/record counts.
#>
    [CmdletBinding()]
    Param(
        [Parameter(DontShow = $true)]
        $Vault
    )

    if (-not $Vault) {
        try {
            [KeeperSecurity.Vault.VaultOnline]$Vault = getVault
        } catch {
            Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
            return
        }
    }

    if (-not $Vault.KeeperNSFFolderNodes) {
        Write-Host "No Keeper NSF folders found."
        return
    }

    $result = New-KdFolderListItems $Vault
    $result | Format-Table -AutoSize
}
New-Alias -Name nsf-folders -Value Get-KeeperNSFFolderList

function Get-KeeperNSFRecordList {
    <#
	.Synopsis
	Lists all Keeper NSF records.

	.Description
	Displays all Keeper NSF records synced to the vault, including UID, name, record type, revision, version, sharing, and file/thumbnail sizes.
#>
    [CmdletBinding()]
    Param(
        [Parameter(DontShow = $true)]
        $Vault
    )

    if (-not $Vault) {
        try {
            [KeeperSecurity.Vault.VaultOnline]$Vault = getVault
        } catch {
            Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
            return
        }
    }

    if (-not $Vault.KeeperNSFRecordEntries) {
        Write-Host "No Keeper NSF records found."
        return
    }

    $result = New-KdRecordListItems $Vault
    $result | Format-Table -AutoSize
}
New-Alias -Name nsf-records -Value Get-KeeperNSFRecordList

function Get-KeeperNSFList {
    <#
	.Synopsis
	Lists all Keeper NSF folders and records.

	.Description
	Displays Keeper NSF folders and records. Supports table, csv, and json output formats.
	Use -Folders or -Records to show only folders or records.

	.Parameter Folders
	Show only folders.

	.Parameter Records
	Show only records.

	.Parameter Format
	Output format: table (default), csv, or json.

	.Parameter Output
	Path to output file. Ignored for table format.
#>
    [CmdletBinding()]
    Param(
        [Parameter()]
        [switch] $Folders,

        [Parameter()]
        [switch] $Records,

        [Parameter()]
        [ValidateSet('table', 'csv', 'json')]
        [string] $Format = 'table',

        [Parameter()]
        [string] $Output
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    } catch {
        Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    $showFolders = -not $Records.IsPresent -or $Folders.IsPresent
    $showRecords = -not $Folders.IsPresent -or $Records.IsPresent

    $combined = [System.Collections.ArrayList]::new()
    $folderItems = $null
    $recordItems = $null

    if ($showFolders) {
        $folderItems = New-KdFolderListItems $vault
        foreach ($item in $folderItems) {
            $combined.Add(@{
                ItemType    = 'Folder'
                UID         = $item.FolderUid
                Title       = if ($item.Name) { $item.Name } else { '' }
                Type        = 'folder'
                Description = "Subfolders: $($item.Subfolders), Records: $($item.Records)"
                Parent      = $item.ParentUid
            }) | Out-Null
        }
    }

    if ($showRecords) {
        $recordItems = New-KdRecordListItems $vault
        foreach ($item in $recordItems) {
            $combined.Add(@{
                ItemType    = 'Record'
                UID         = $item.RecordUid
                Title       = $item.Name
                Type        = $item.Type
                Description = "Rev: $($item.Revision), Shared: $($item.Shared)"
                Parent      = ''
            }) | Out-Null
        }
    }

    if ($combined.Count -eq 0) {
        Write-Host "No Keeper NSF data found. Run Sync-Keeper to refresh." -ForegroundColor DarkYellow
        return
    }

    if ($Format -eq 'json') {
        $jsonData = $combined | ForEach-Object {
            [ordered]@{
                item_type   = $_.ItemType
                uid         = $_.UID
                title       = $_.Title
                type        = $_.Type
                description = $_.Description
                parent      = $_.Parent
            }
        }
        $jsonText = $jsonData | ConvertTo-Json -Depth 4
        if ($Output) {
            $jsonText | Out-File -FilePath $Output -Encoding utf8
            Write-Host "JSON output written to '$Output' ($($combined.Count) items)." -ForegroundColor Green
        } else {
            $jsonText
        }
        return
    }

    if ($Format -eq 'csv') {
        $csvData = $combined | ForEach-Object {
            [PSCustomObject]@{
                ItemType    = $_.ItemType
                UID         = $_.UID
                Title       = $_.Title
                Type        = $_.Type
                Description = $_.Description
                Parent      = $_.Parent
            }
        }
        if ($Output) {
            $csvData | Export-Csv -Path $Output -NoTypeInformation -Encoding utf8
            Write-Host "CSV output written to '$Output' ($($combined.Count) items)." -ForegroundColor Green
        } else {
            $csvData | ConvertTo-Csv -NoTypeInformation
        }
        return
    }

    $folderCount = @($combined | Where-Object { $_.ItemType -eq 'Folder' }).Count
    $recordCount = @($combined | Where-Object { $_.ItemType -eq 'Record' }).Count

    Write-Host ""
    Write-Host "=== Keeper NSF Summary ===" -ForegroundColor Cyan
    Write-Host "  Folders: $folderCount"
    Write-Host "  Records: $recordCount"
    Write-Host ""

    if ($showFolders -and $folderCount -gt 0) {
        Write-Host "--- Folders ---" -ForegroundColor Yellow
        $folderItems | Format-Table -AutoSize
    }

    if ($showRecords -and $recordCount -gt 0) {
        Write-Host "--- Records ---" -ForegroundColor Yellow
        $recordItems | Format-Table -AutoSize
    }
}
New-Alias -Name nsf-list -Value Get-KeeperNSFList

function Get-KeeperNSFRecord {
    <#
	.Synopsis
	Get detailed information about a Keeper NSF record or folder.

	.Description
	Retrieves and displays detailed information about a specific Keeper NSF record or folder by UID or name.
	Shows metadata, user permissions, and share administrators.

	.Parameter Uid
	Record or folder UID to look up.

	.Parameter Name
	Record or folder name to search for (case-insensitive).

	.Parameter Format
	Output format: detail (default) or json.

	.Parameter ShowInherited
	Include inherited permission rows in the output.

	.Parameter ShowDenied
	Include denied-access permission rows in the output.
#>
    [CmdletBinding()]
    Param (
        [string] $Uid,
        [string] $Name,

        [Parameter()]
        [ValidateSet('detail', 'json')]
        [string] $Format = 'detail',

        [switch] $ShowInherited,

        [switch] $ShowDenied,

        [switch] $Unmask
    )
    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    } catch {
        Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if (-not $Uid -and -not $Name) {
        Write-Host "Please provide either -Uid or -Name parameter." -ForegroundColor Red
        return
    }

    $storage = $vault.Storage
    $currentAccountUid = [KeeperSecurity.Utils.CryptoUtils]::Base64UrlEncode($vault.Auth.AuthContext.AccountUid)

    try {
        $resolved = Resolve-KdNsfObject -vault $vault -Uid $Uid -Name $Name
    }
    catch [KeeperSecurity.Vault.AmbiguousFolderException] {
        writeAmbiguousNsfError -ErrorRecord $_
        return
    }
    catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
        writeAmbiguousNsfError -ErrorRecord $_
        return
    }
    $kdRecord = $resolved.Record
    $kdFolder = $resolved.Folder

    if (-not $kdRecord -and -not $kdFolder) {
        $id = if ($Uid) { $Uid } else { $Name }
        Write-Host "Keeper NSF object with identifier '$id' not found." -ForegroundColor Red
        return
    }

    $reveal = $Unmask.IsPresent -or ($Format -ne 'json' -and (Get-KeeperPasswordVisible))
    if ($Format -eq 'json') {
        $jsonObj = if ($kdRecord) {
            Build-KdRecordJson $vault $storage $kdRecord $currentAccountUid `
                $ShowInherited.IsPresent $ShowDenied.IsPresent $reveal
        } else {
            Build-KdFolderJson $vault $storage $kdFolder $currentAccountUid `
                $ShowInherited.IsPresent $ShowDenied.IsPresent
        }
        $jsonObj | ConvertTo-Json -Depth 8
    }
    elseif ($kdRecord) {
        Show-KdRecordDetail $vault $storage $kdRecord $currentAccountUid `
            $ShowInherited.IsPresent $ShowDenied.IsPresent $reveal
    }
    else {
        Show-KdFolderDetail $vault $storage $kdFolder $currentAccountUid `
            $ShowInherited.IsPresent $ShowDenied.IsPresent
    }

    if ($kdRecord) {
        $vault.AuditLogRecordOpen($kdRecord.RecordUid)
        if ($reveal -and [KeeperSecurity.Vault.RecordSecurity]::HasPassword($kdRecord)) {
            $vault.AuditLogRecordRevealPassword($kdRecord.RecordUid)
        }
    }
}

function ConvertFrom-KdNsfFieldJson {
    Param([string]$RawValue)

    if ([string]::IsNullOrWhiteSpace($RawValue)) { return $null }

    $trimmed = $RawValue.Trim()
    if (-not ($trimmed.StartsWith('{') -or $trimmed.StartsWith('['))) {
        return $RawValue
    }

    try {
        return ($trimmed | ConvertFrom-Json -ErrorAction Stop)
    }
    catch {
        return $RawValue
    }
}

# Parses a stored keyValuePairs value ('{...}' group or '[...]' list); returns $null when it is not valid JSON.
function ConvertFrom-KdNsfKeyValuePairsJson {
    Param([string]$RawValue)

    if ([string]::IsNullOrWhiteSpace($RawValue)) { return $null }
    $trimmed = $RawValue.Trim()
    if (-not ($trimmed.StartsWith('{') -or $trimmed.StartsWith('['))) { return $null }
    try {
        $parsed = $trimmed | ConvertFrom-Json -ErrorAction Stop
    }
    catch { return $null }
    if ($trimmed.StartsWith('[')) { return , @($parsed) }
    return $parsed
}

# Masks values of password-like keys inside a parsed keyValuePairs group / pair / list.
function Hide-KdNsfKeyValuePairs {
    Param($Value)

    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $names = @($Value.PSObject.Properties.Name)
        $isPair = ($names -contains 'key') -and ($names -contains 'value')
        $pairKey = if ($isPair) { [string]$Value.key } else { $null }
        $result = [ordered]@{}
        foreach ($property in $Value.PSObject.Properties) {
            if ($isPair -and $property.Name -ceq 'value' -and [KeeperSecurity.Vault.KeyValuePairsUtils]::IsPasswordKey($pairKey)) {
                $result[$property.Name] = [KeeperSecurity.Vault.RecordSecurity]::Mask([string]$property.Value, $false)
            }
            elseif (-not $isPair -and [KeeperSecurity.Vault.KeyValuePairsUtils]::IsPasswordKey($property.Name)) {
                $result[$property.Name] = [KeeperSecurity.Vault.RecordSecurity]::Mask([string]$property.Value, $false)
            }
            else {
                $result[$property.Name] = Hide-KdNsfKeyValuePairs -Value $property.Value
            }
        }
        return $result
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = foreach ($item in $Value) { Hide-KdNsfKeyValuePairs -Value $item }
        return , @($items)
    }
    return $Value
}

function Get-KdNsfJsonProperty {
    Param($Object, [string]$Name)

    if ($null -eq $Object) { return $null }

    if ($Object -is [hashtable]) {
        foreach ($key in $Object.Keys) {
            if ($key -ieq $Name) { return $Object[$key] }
        }
        return $null
    }

    $prop = $Object.PSObject.Properties | Where-Object { $_.Name -ieq $Name } | Select-Object -First 1
    if ($prop) { return $prop.Value }
    return $null
}

function Format-KdNsfHostDisplayValue {
    Param($Value)

    if ($null -eq $Value) { return $null }

    if ($Value -is [string]) {
        $parsed = ConvertFrom-KdNsfFieldJson -RawValue $Value
        if ($parsed -ne $Value) {
            return Format-KdNsfHostDisplayValue -Value $parsed
        }
        if (-not [string]::IsNullOrWhiteSpace($Value)) {
            return $Value.Trim()
        }
        return $null
    }

    if ($Value -is [System.Collections.IEnumerable]) {
        $entries = @()
        foreach ($item in @($Value)) {
            $formatted = Format-KdNsfHostDisplayValue -Value $item
            if ($formatted) { $entries += $formatted }
        }
        if ($entries.Count -gt 0) {
            return ($entries -join '; ')
        }
        return $null
    }

    $hostName = Get-KdNsfJsonProperty -Object $Value -Name 'hostName'
    if (-not $hostName) { $hostName = Get-KdNsfJsonProperty -Object $Value -Name 'host' }
    $port = Get-KdNsfJsonProperty -Object $Value -Name 'port'

    if ($hostName -or $port) {
        $parts = @()
        if ($hostName) { $parts += "hostName: $hostName" }
        if ($port) { $parts += "port: $port" }
        return ($parts -join ', ')
    }
    return $null
}

function Format-KdNsfDateFieldValue {
    Param($Value)

    if ($Value -match '^\d+$') {
        try {
            $timestamp = [long]$Value
            if ($timestamp -le 0) { return $Value }
            if ($timestamp -gt 9999999999) {
                return [DateTimeOffset]::FromUnixTimeMilliseconds($timestamp).ToString('yyyy-MM-dd')
            }
            return [DateTimeOffset]::FromUnixTimeSeconds($timestamp).ToString('yyyy-MM-dd')
        } catch { }
    }
    return $Value
}

function Format-KdNsfComplexFieldValue {
    Param(
        [string]$FieldType,
        $Value
    )

    if ($Value -isnot [System.Management.Automation.PSCustomObject]) {
        if ($FieldType -eq 'date') {
            return Format-KdNsfDateFieldValue -Value $Value
        }
        return $Value
    }

    switch ($FieldType) {
        'name' {
            $parts = @(
                (Get-KdNsfJsonProperty -Object $Value -Name 'first'),
                (Get-KdNsfJsonProperty -Object $Value -Name 'middle'),
                (Get-KdNsfJsonProperty -Object $Value -Name 'last')
            ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
            if ($parts.Count -gt 0) { return ($parts -join ' ') }
            return $null
        }
        'address' {
            $parts = @(
                (Get-KdNsfJsonProperty -Object $Value -Name 'street1'),
                (Get-KdNsfJsonProperty -Object $Value -Name 'street2'),
                (Get-KdNsfJsonProperty -Object $Value -Name 'city'),
                (Get-KdNsfJsonProperty -Object $Value -Name 'state'),
                (Get-KdNsfJsonProperty -Object $Value -Name 'zip'),
                (Get-KdNsfJsonProperty -Object $Value -Name 'country')
            ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
            if ($parts.Count -gt 0) { return ($parts -join ', ') }
            return $null
        }
        'phone' {
            $number = Get-KdNsfJsonProperty -Object $Value -Name 'number'
            if (-not $number) { return $null }
            $result = $number
            $ext = Get-KdNsfJsonProperty -Object $Value -Name 'ext'
            if ($ext) { $result += " ext. $ext" }
            $type = Get-KdNsfJsonProperty -Object $Value -Name 'type'
            if ($type) { $result += " ($type)" }
            return $result
        }
        default {
            $parts = @($Value.PSObject.Properties | ForEach-Object {
                if ($null -ne $_.Value -and "$($_.Value)" -ne '') {
                    "$($_.Name): $($_.Value)"
                }
            })
            if ($parts.Count -gt 0) { return ($parts -join ', ') }
            return ($Value | ConvertTo-Json -Compress -Depth 10)
        }
    }
}

function Format-KdNsfFieldDisplayValue {
    Param(
        [string]$FieldType,
        [string]$FieldLabel,
        $RawValue,
        [bool]$Unmask = $false
    )

    if ($null -eq $RawValue) { return $null }
    if ($RawValue -is [string] -and [string]::IsNullOrWhiteSpace($RawValue)) { return $null }

    if ($FieldType -ieq 'keyValuePairs') {
        $pairs = ConvertFrom-KdNsfKeyValuePairsJson -RawValue ([string]$RawValue)
        if ($null -eq $pairs) {
            if ($Unmask) { return [string]$RawValue }
            return [KeeperSecurity.Vault.RecordSecurity]::MaskedValue
        }
        if (-not $Unmask) { $pairs = Hide-KdNsfKeyValuePairs -Value $pairs }
        return (ConvertTo-Json -InputObject $pairs -Depth 20 -Compress)
    }

    if ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($FieldType, $FieldLabel) -and -not $Unmask) {
        return [KeeperSecurity.Vault.RecordSecurity]::MaskedValue
    }

    if ($FieldType -eq 'host') {
        return Format-KdNsfHostDisplayValue -Value $RawValue
    }

    if ($RawValue -is [System.Management.Automation.PSCustomObject] -or $RawValue -is [hashtable]) {
        return Format-KdNsfComplexFieldValue -FieldType $FieldType -Value $RawValue
    }

    $parsed = ConvertFrom-KdNsfFieldJson -RawValue ([string]$RawValue)

    if ($parsed -is [System.Management.Automation.PSCustomObject] -or $parsed -is [hashtable]) {
        return Format-KdNsfComplexFieldValue -FieldType $FieldType -Value $parsed
    }

    if ($parsed -is [System.Collections.IEnumerable] -and $parsed -isnot [string]) {
        $items = @()
        foreach ($item in @($parsed)) {
            $formatted = Format-KdNsfFieldDisplayValue -FieldType $FieldType -FieldLabel $FieldLabel -RawValue $item -Unmask $Unmask
            if ($formatted) { $items += $formatted }
        }
        if ($items.Count -gt 0) {
            return ($items -join '; ')
        }
        return $null
    }

    if ($FieldType -eq 'date') {
        return Format-KdNsfDateFieldValue -Value ([string]$RawValue)
    }

    return [string]$RawValue
}

function Get-KdNsfFieldLabel {
    Param([string]$FieldType)

    if ($script:KdFieldLabels.ContainsKey($FieldType)) {
        return $script:KdFieldLabels[$FieldType]
    }
    if ([string]::IsNullOrWhiteSpace($FieldType)) {
        return $FieldType
    }
    return (Get-Culture).TextInfo.ToTitleCase($FieldType.ToLower())
}

function Show-KdRecordDetail {
    Param($vault, $storage, $record, $currentAccountUid, $includeInherited = $false,
        $includeDeniedAccess = $false, [bool]$Unmask = $false)

    $meta = Get-KdRecordTypeAndTitle $record
    $recordType = $meta.Type
    $title = $meta.Title

    Write-Host ""
    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "UID", $record.RecordUid)
    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Type", $recordType)
    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Title", $title)

    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Notes", $record.Notes)

    $recordFields = @($record.Fields | Where-Object { $null -ne $_ })
    $totps = @()
    if ($recordFields.Count -gt 0) {
        foreach ($field in $recordFields) {
            if (-not $field -or [string]::IsNullOrWhiteSpace($field.Type)) { continue }

            $rawValues = @($field.Value)
            if ($field.Type -ieq 'oneTimeCode' -or $field.Type -ieq 'otp') {
                foreach ($url in @($rawValues | Where-Object { -not [string]::IsNullOrEmpty($_) })) {
                    $totps += [PSCustomObject]@{ Field = $field; Url = [string]$url }
                }
                continue
            }

            $displayValues = @()
            foreach ($raw in $rawValues) {
                $formatted = Format-KdNsfFieldDisplayValue -FieldType $field.Type -FieldLabel $field.Label -RawValue $raw -Unmask $Unmask
                if ($null -eq $formatted) { $displayValues += '' }
                else { $displayValues += [string]$formatted }
            }

            $label = if (-not [string]::IsNullOrWhiteSpace($field.Label)) {
                $field.Label
            } else { Get-KdNsfFieldLabel -FieldType $field.Type }
            if ($displayValues.Count -eq 0) {
                Write-Host ("{0,$script:KD_LABEL_WIDTH}: " -f $label)
                continue
            }
            Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f $label, $displayValues[0])
            for ($i = 1; $i -lt $displayValues.Count; $i++) {
                Write-Host ("{0,$script:KD_LABEL_WIDTH}  {1}" -f "", $displayValues[$i])
            }
        }
    }

    foreach ($totp in $totps) {
        $label = if (-not [string]::IsNullOrWhiteSpace($totp.Field.Label)) {
            $totp.Field.Label
        } else { Get-KdNsfFieldLabel -FieldType $totp.Field.Type }
        $displayUrl = if ($Unmask) { $totp.Url } else { [KeeperSecurity.Vault.RecordSecurity]::MaskedValue }
        Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f $label, $displayUrl)
        try {
            $code = [KeeperSecurity.Utils.CryptoUtils]::GetTotpCode($totp.Url)
            if ($code) {
                Write-Host ("{0,$script:KD_LABEL_WIDTH}: expires in {1} sec." -f $code.Item1, ($code.Item3 - $code.Item2))
            }
        }
        catch {
            Write-Warning "Error generating one-time code: $($_.Exception.Message)"
        }
    }

    if ($record.FileSize -gt 0) {
        Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "File Size", ("{0:N0}" -f $record.FileSize))
    }
    if ($record.ThumbnailSize -gt 0) {
        Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Thumbnail Size", ("{0:N0}" -f $record.ThumbnailSize))
    }
    if ($record.ClientModifiedTime -gt 0) {
        try {
            $lastModified = [DateTimeOffset]::FromUnixTimeMilliseconds(
                [long]$record.ClientModifiedTime).LocalDateTime.ToString('F')
            Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Last Modified", $lastModified)
        } catch {
            Write-Verbose "Invalid NSF record modification timestamp for $($record.RecordUid): $($_.Exception.Message)"
        }
    }

    Write-Host ""

    $recordAccesses = Get-KdRecordAccesses $vault $record $includeInherited $includeDeniedAccess
    $shareAdminEmails = Get-KdRecordShareAdminEmails $vault $record.RecordUid

    Show-KdPermissions $vault $recordAccesses $shareAdminEmails $currentAccountUid 'record' $null $null $includeInherited $includeDeniedAccess

    Write-Host ""
}

function Show-KdFolderDetail {
    Param($vault, $storage, $folder, $currentAccountUid, $includeInherited = $false, $includeDeniedAccess = $false)

    Write-Host ""
    Write-Host ("{0,$script:KD_FOLDER_LABEL_WIDTH}: {1}" -f "Nested Share Folder UID", $folder.FolderUid)
    Write-Host ("{0,$script:KD_FOLDER_LABEL_WIDTH}: {1}" -f "Name", $folder.Name)

    $storedFolder = $storage.KdFolders.GetEntity($folder.FolderUid)
    $ownerAccountUid = if ($storedFolder) { $storedFolder.OwnerAccountUid } else { $null }
    $ownerUsername = if ($storedFolder) { $storedFolder.OwnerUsername } else { $null }

    $folderAccesses = Get-KdFolderAccesses $vault $folder $includeInherited $includeDeniedAccess
    Show-KdFolderPermissions $vault $folderAccesses $currentAccountUid $ownerAccountUid $ownerUsername $includeInherited $includeDeniedAccess
}

function Resolve-KdUsername {
    Param($vault, $accessTypeUid, $currentAccountUid)

    if ($accessTypeUid -eq $currentAccountUid) {
        return $vault.Auth.Username
    }
    try {
        $enterprise = $Script:Context.Enterprise
        if ($enterprise -and $enterprise.enterpriseData) {
            foreach ($eu in $enterprise.enterpriseData.Users) {
                $euAccountUid = [KeeperSecurity.Utils.CryptoUtils]::Base64UrlEncode($eu.AccountUid)
                if ($euAccountUid -eq $accessTypeUid) {
                    return $eu.Email
                }
            }
        }
    } catch { }

    if ($script:ShareObjectsCacheAccountUid -and $script:ShareObjectsCacheAccountUid -ne $currentAccountUid) {
        Reset-KdShareObjectsCache
    }

    if ($null -eq $script:ShareObjectsCache) {
        try {
            $rq = New-Object Records.GetShareObjectsRequest
            $rs = $vault.Auth.ExecuteAuthRest("vault/get_share_objects", $rq, [Records.GetShareObjectsResponse]).GetAwaiter().GetResult()
            $cache = @{}
            foreach ($userList in @($rs.ShareRelationships, $rs.ShareFamilyUsers, $rs.ShareEnterpriseUsers, $rs.ShareMCEnterpriseUsers)) {
                foreach ($su in $userList) {
                    if ($su.UserAccountUid -and -not $su.UserAccountUid.IsEmpty) {
                        $suUid = [KeeperSecurity.Utils.CryptoUtils]::Base64UrlEncode($su.UserAccountUid.ToByteArray())
                        if ($su.Username -and -not $cache.ContainsKey($suUid)) {
                            $cache[$suUid] = $su.Username
                        }
                    }
                }
            }
            foreach ($team in (@($rs.ShareTeams) + @($rs.ShareMCTeams))) {
                if ($team -and $team.TeamUid -and -not $team.TeamUid.IsEmpty -and $team.Teamname) {
                    $teamUid = [KeeperSecurity.Utils.CryptoUtils]::Base64UrlEncode($team.TeamUid.ToByteArray())
                    if (-not $cache.ContainsKey($teamUid)) {
                        $cache[$teamUid] = $team.Teamname
                    }
                }
            }
            $script:ShareObjectsCache = $cache
            $script:ShareObjectsCacheAccountUid = $currentAccountUid
        } catch {
            Write-Verbose "Could not load share objects cache: $($_.Exception.Message)"
            return $accessTypeUid
        }
    }

    if ($script:ShareObjectsCache.ContainsKey($accessTypeUid)) {
        return $script:ShareObjectsCache[$accessTypeUid]
    }

    return $accessTypeUid
}

function Test-KdIsFolderOwner {
    Param($access, $username, $ownerAccountUid, $ownerUsername)

    if ($ownerAccountUid -and $access.AccessTypeUid -eq $ownerAccountUid) {
        return $true
    }
    if ($ownerUsername -and $username -and $username.ToLower() -eq $ownerUsername.ToLower()) {
        return $true
    }
    return $false
}

function Test-KdIsDirectAccess {
    Param($access, $includeInherited = $false, $includeDeniedAccess = $false)

    if ($null -eq $access) { return $false }
    if ($access.DeniedAccess) { return [bool]$includeDeniedAccess }
    return [bool]($access.Owner -or (-not $access.Inherited) -or $includeInherited)
}

function Get-KdUserPermissions {
    Param($vault, $directAccesses, $currentAccountUid, $objectType, $ownerAccountUid, $ownerUsername,
        $includeInherited = $false, $includeDeniedAccess = $false)

    $userPerms = [System.Collections.ArrayList]::new()
    foreach ($access in $directAccesses) {
        if (-not (Test-KdIsDirectAccess $access $includeInherited $includeDeniedAccess)) { continue }
        $hint = $null
        if ($access.PSObject.Properties.Match('AccessorEmail').Count -gt 0) {
            $hint = $access.AccessorEmail
        }
        elseif ($access.PSObject.Properties.Match('AccessorName').Count -gt 0) {
            $hint = $access.AccessorName
        }
        if ($hint) {
            $username = $hint
        } else {
            $username = Resolve-KdUsername $vault $access.AccessTypeUid $currentAccountUid
        }
        if ($objectType -eq 'record') {
            $isOwner = $access.Owner
        } else {
            $isOwner = Test-KdIsFolderOwner $access $username $ownerAccountUid $ownerUsername
        }

        $perm = [KdUserPermission]::new()
        $perm.Username = $username
        $perm.Owner    = $isOwner
        $perm.Role     = Get-AccessRoleLabel $access.AccessRoleType
        if ($objectType -eq 'record') {
            $perm.CanEdit   = $access.CanEdit
            $perm.CanView   = $access.CanView
            $perm.CanDelete = $access.CanDelete
        }
        $perm.Inherited = $access.Inherited
        $perm.DeniedAccess = $access.DeniedAccess
        $userPerms.Add($perm) | Out-Null
    }
    return $userPerms
}

function ConvertTo-KdPermissionsJson {
    Param($userPerms, $objectType)

    $result = [System.Collections.ArrayList]::new()
    foreach ($perm in $userPerms) {
        if ($objectType -eq 'record') {
            $entry = [ordered]@{
                user      = $perm.Username
                shareable = $(if ($perm.CanEdit -or $perm.Owner) { 'Yes' } else { 'No' })
                read_only = $(if (-not $perm.CanEdit -and -not $perm.Owner) { 'Yes' } else { 'No' })
            }
            if ($perm.Owner) { $entry.owner = 'Yes' } else { $entry.role = $perm.Role }
            $entry.inherited = $perm.Inherited
            $entry.denied_access = $perm.DeniedAccess
            $result.Add($entry) | Out-Null
        }
    }
    return $result
}

function Resolve-KdFolderParentUid {
    Param($rawParent, $folderMap)

    if ([string]::IsNullOrEmpty($rawParent) -or $rawParent -eq $script:KdRootFolderUid -or -not $folderMap.ContainsKey($rawParent)) {
        return $null
    }
    return $rawParent
}

function Format-KdNsfFolderPath {
    Param($path)

    if ([string]::IsNullOrEmpty($path) -or $path -eq '/') {
        return '/'
    }
    return $path.TrimStart('/')
}

function ConvertTo-KdFolderPermissionsJson {
    Param($vault, $folderAccesses, $currentAccountUid, $ownerAccountUid, $ownerUsername,
        $includeInherited = $false, $includeDeniedAccess = $false)

    $userPerms = [System.Collections.ArrayList]::new()
    $teamPerms = [System.Collections.ArrayList]::new()
    $shareAdmins = [System.Collections.ArrayList]::new()

    foreach ($access in $folderAccesses) {
        if (-not (Test-KdIsDirectAccess $access $includeInherited $includeDeniedAccess)) { continue }
        $hint = $null
        if ($access.PSObject.Properties.Match('AccessorEmail').Count -gt 0) {
            $hint = $access.AccessorEmail
        }
        elseif ($access.PSObject.Properties.Match('AccessorName').Count -gt 0) {
            $hint = $access.AccessorName
        }
        $username = if ($hint) { $hint } else { Resolve-KdUsername $vault $access.AccessTypeUid $currentAccountUid }

        $atInt = [int]$access.AccessType
        $atLabel = if ($script:AccessTypeLabels.ContainsKey($atInt)) { $script:AccessTypeLabels[$atInt] } else { 'AT_UNKNOWN' }
        $accessor = if ($username) { $username } else { $access.AccessTypeUid }

        $isOwner = Test-KdIsFolderOwner $access $username $ownerAccountUid $ownerUsername

        $roleInt = [int]$access.AccessRoleType
        $roleLabel = if ($isOwner) { 'owner' } else { (Get-AccessRoleLabel $roleInt) }

        # Keep permission state in JSON so opt-in inherited/denied entries are identifiable.
        $inherited = [bool]$access.Inherited

        $entry = [ordered]@{
            accessor    = $accessor
            access_type = $atLabel
            role        = $roleLabel
            inherited   = $inherited
            denied_access = [bool]$access.DeniedAccess
        }

        if ($atLabel -eq 'AT_TEAM') {
            $teamPerms.Add($entry) | Out-Null
        }
        else {
            $userPerms.Add($entry) | Out-Null
        }

        if (-not $access.DeniedAccess -and $roleInt -eq 6) {
            $shareAdmins.Add($accessor) | Out-Null
        }
    }

    return @{
        user_permissions = @($userPerms)
        team_permissions = @($teamPerms)
        share_admins     = @($shareAdmins | Select-Object -Unique)
    }
}

function Get-KdNsfPermissionEntries {
    Param(
        $vault,
        [string] $Uid,
        [bool] $ForRecord
    )

    [string[]] $folderUids = @()
    [string[]] $recordUids = @()
    if ($ForRecord) {
        $recordUids = [string[]] @($Uid)
    }
    else {
        $folderUids = [string[]] @($Uid)
    }

    $asyncError = $null
    try {
        $permissions = $vault.GetKeeperNSFSharePermissionsAsync($folderUids, $recordUids).GetAwaiter().GetResult()
        if ($ForRecord -and $permissions.RecordPermissions.ContainsKey($Uid)) {
            return @($permissions.RecordPermissions[$Uid])
        }
        if (-not $ForRecord -and $permissions.FolderPermissions.ContainsKey($Uid)) {
            return @($permissions.FolderPermissions[$Uid])
        }
    }
    catch {
        Write-Verbose "Could not retrieve NSF access for '$Uid': $($_.Exception.Message)"
        $asyncError = $_.Exception.Message
    }

    try {
        $permissions = $vault.GetKeeperNSFSharePermissions($folderUids, $recordUids)
        if ($ForRecord -and $permissions.RecordPermissions.ContainsKey($Uid)) {
            return @($permissions.RecordPermissions[$Uid])
        }
        if (-not $ForRecord -and $permissions.FolderPermissions.ContainsKey($Uid)) {
            return @($permissions.FolderPermissions[$Uid])
        }
    }
    catch {
        Write-Verbose "Could not retrieve cached NSF access for '$Uid': $($_.Exception.Message)"
        $cacheError = $_.Exception.Message
        if ([string]::IsNullOrEmpty($asyncError)) {
            $asyncError = 'live lookup returned no matching permission entry'
        }
        $message = "Could not retrieve NSF permissions for '$Uid'. Live lookup: $asyncError; cached lookup failed: $cacheError"
        throw (New-Object -TypeName System.InvalidOperationException -ArgumentList $message)
    }

    if ([string]::IsNullOrEmpty($asyncError)) {
        $asyncError = 'live lookup returned no matching permission entry'
    }
    $message = "Could not retrieve NSF permissions for '$Uid'. Live lookup: $asyncError; cached lookup returned no matching permission entry."
    throw (New-Object -TypeName System.InvalidOperationException -ArgumentList $message)
}

function Get-KdRecordAccesses {
    Param($vault, $record, $includeInherited = $false, $includeDeniedAccess = $false)
    $entries = Get-KdNsfPermissionEntries -vault $vault -Uid ([string]$record.RecordUid) -ForRecord $true
    return @($entries | Where-Object { Test-KdIsDirectAccess $_ $includeInherited $includeDeniedAccess })
}

function Get-KdRecordShareAdminEmails {
    Param($vault, $recordUid)

    $shareAdminEmails = [System.Collections.ArrayList]::new()
    try {
        $rq = New-Object Enterprise.GetSharingAdminsRequest
        $rq.RecordUid = [Google.Protobuf.ByteString]::CopyFrom([KeeperSecurity.Utils.CryptoUtils]::Base64UrlDecode($recordUid))
        $response = $vault.Auth.ExecuteAuthRest("enterprise/get_sharing_admins", $rq, [Enterprise.GetSharingAdminsResponse]).GetAwaiter().GetResult()
        foreach ($profile in $response.UserProfileExts) {
            if ($profile.Email) { $shareAdminEmails.Add($profile.Email) | Out-Null }
        }
    }
    catch {
        Write-Verbose "Could not retrieve share admins: $($_.Exception.Message)"
    }
    return @($shareAdminEmails)
}

function Get-KdFolderAccesses {
    Param($vault, $folder, $includeInherited = $false, $includeDeniedAccess = $false)
    $entries = Get-KdNsfPermissionEntries -vault $vault -Uid ([string]$folder.FolderUid) -ForRecord $false
    return @($entries | Where-Object { Test-KdIsDirectAccess $_ $includeInherited $includeDeniedAccess })
}

function Show-KdFolderPermissions {
    Param($vault, $folderAccesses, $currentAccountUid, $ownerAccountUid, $ownerUsername,
        $includeInherited = $false, $includeDeniedAccess = $false)

    if (-not $folderAccesses -or $folderAccesses.Count -eq 0) {
        Write-Host "No permissions found for this folder."
        Write-Host ""
        return
    }

    $users = [System.Collections.ArrayList]::new()
    $teams = [System.Collections.ArrayList]::new()
    $shareAdmins = [System.Collections.ArrayList]::new()

    foreach ($access in $folderAccesses) {
        if (-not (Test-KdIsDirectAccess $access $includeInherited $includeDeniedAccess)) { continue }
        $hint = $null
        if ($access.PSObject.Properties.Match('AccessorEmail').Count -gt 0) {
            $hint = $access.AccessorEmail
        }
        elseif ($access.PSObject.Properties.Match('AccessorName').Count -gt 0) {
            $hint = $access.AccessorName
        }
        $username = if ($hint) { $hint } else { Resolve-KdUsername $vault $access.AccessTypeUid $currentAccountUid }

        $atInt = [int]$access.AccessType
        $atLabel = if ($script:AccessTypeLabels.ContainsKey($atInt)) { $script:AccessTypeLabels[$atInt] } else { 'AT_UNKNOWN' }
        $accessor = if ($username) { $username } else { $access.AccessTypeUid }

        $isOwner = Test-KdIsFolderOwner $access $username $ownerAccountUid $ownerUsername
        $roleInt = [int]$access.AccessRoleType
        $roleLabel = if ($isOwner) { 'owner' } else { (Get-AccessRoleLabel $roleInt) }

        if ($access.DeniedAccess) {
            $roleLabel = "$roleLabel (denied)"
        }
        elseif ($access.Inherited) {
            $roleLabel = "$roleLabel (inherited)"
        }

        $entry = [PSCustomObject]@{
            Accessor = $accessor
            RoleLabel = $roleLabel
            IsOwner = $isOwner
        }

        if ($atLabel -eq 'AT_TEAM') {
            $teams.Add($entry) | Out-Null
        }
        else {
            $users.Add($entry) | Out-Null
        }

        if (-not $access.DeniedAccess -and $roleInt -eq 6) {
            $shareAdmins.Add($entry) | Out-Null
        }
    }

    if ($users.Count -gt 0) {
        Write-Host ""
        Write-Host ("{0,$script:KD_FOLDER_LABEL_WIDTH}:" -f "User Permissions")
        foreach ($entry in $users) {
            Write-Host ("{0,$script:KD_FOLDER_LABEL_WIDTH}: {1}" -f $entry.Accessor, $entry.RoleLabel)
        }
    }

    if ($teams.Count -gt 0) {
        Write-Host ""
        Write-Host ("{0,$script:KD_FOLDER_LABEL_WIDTH}:" -f "Team Permissions")
        foreach ($entry in $teams) {
            Write-Host ("{0,$script:KD_FOLDER_LABEL_WIDTH}: {1}" -f $entry.Accessor, $entry.RoleLabel)
        }
    }

    if ($shareAdmins.Count -gt 0) {
        Write-Host ""
        Write-Host ("{0,$script:KD_FOLDER_LABEL_WIDTH}:" -f "Share Administrators")
        foreach ($entry in $shareAdmins) {
            $adminRole = if ($entry.IsOwner) { 'owner' } else { 'full-manager' }
            Write-Host ("{0,$script:KD_FOLDER_LABEL_WIDTH}: {1}" -f $entry.Accessor, $adminRole)
        }
    }

    Write-Host ""
}

function Show-KdPermissions {
    Param($vault, $directAccesses, $shareAdminEmails, $currentAccountUid, $objectType, $ownerAccountUid, $ownerUsername,
        $includeInherited = $false, $includeDeniedAccess = $false)

    $userPerms = Get-KdUserPermissions $vault $directAccesses $currentAccountUid $objectType $ownerAccountUid $ownerUsername $includeInherited $includeDeniedAccess

    if ($userPerms.Count -gt 0) {
        if ($objectType -ne 'folder') {
            Write-Host ("{0,$script:KD_LABEL_WIDTH}:" -f "User Permissions")
            Write-Host ""
            foreach ($perm in $userPerms) {
                Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "User", $perm.Username)
                if ($perm.DeniedAccess) {
                    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1} (denied)" -f "Role", $perm.Role)
                }
                elseif ($perm.Owner) {
                    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Owner", "Yes")
                }
                else {
                    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Role", $perm.Role)
                }
                if ($perm.Inherited -and -not $perm.DeniedAccess) {
                    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Access", 'inherited')
                }
                if (-not $perm.DeniedAccess) {
                    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Shareable", $(if ($perm.CanEdit -or $perm.Owner) { 'Yes' } else { 'No' }))
                    Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Read-Only", $(if (-not $perm.CanEdit -and -not $perm.Owner) { 'Yes' } else { 'No' }))
                }
                Write-Host ""
            }
        }
    }

    if ($objectType -ne 'folder' -and $shareAdminEmails -and $shareAdminEmails.Count -gt 0) {
        $maxShow = 10
        $total = $shareAdminEmails.Count
        Write-Host ""
        if ($total -gt $maxShow) {
            Write-Host ("{0,$script:KD_LABEL_WIDTH}:" -f "Share Admins ($total, showing first $maxShow)")
        }
        else {
            Write-Host ("{0,$script:KD_LABEL_WIDTH}:" -f "Share Admins ($total)")
        }
        $shown = 0
        foreach ($email in $shareAdminEmails) {
            if ($shown -ge $maxShow) { break }
            Write-Host "  $email"
            $shown++
        }
        if ($total -gt $maxShow) {
            Write-Host "  ... and $($total - $maxShow) more"
        }
    }
    elseif ($userPerms.Count -eq 0) {
        Write-Host "No permissions found for this $objectType."
    }
}

function Build-KdRecordFieldsJson {
    Param($fields, [bool]$Unmask = $false)

    $result = [System.Collections.ArrayList]::new()
    if (-not $fields) { return ,$result.ToArray() }

    foreach ($f in $fields) {
        $values = [System.Collections.ArrayList]::new()
        if ($null -ne $f.Value) {
            foreach ($v in $f.Value) {
                if ($null -eq $v) {
                    $values.Add($null) | Out-Null
                    continue
                }

                if ($f.Type -ieq 'keyValuePairs') {
                    $pairs = ConvertFrom-KdNsfKeyValuePairsJson -RawValue ([string]$v)
                    if ($null -ne $pairs) {
                        $values.Add($(if ($Unmask) { $pairs } else { Hide-KdNsfKeyValuePairs -Value $pairs })) | Out-Null
                    }
                    else {
                        $values.Add($(if ($Unmask) { $v } else { [KeeperSecurity.Vault.RecordSecurity]::MaskedValue })) | Out-Null
                    }
                    continue
                }

                if ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($f.Type, $f.Label) -and -not $Unmask -and
                    -not [string]::IsNullOrEmpty([string]$v)) {
                    $values.Add([KeeperSecurity.Vault.RecordSecurity]::MaskedValue) | Out-Null
                    continue
                }

                if ($v -is [string]) {
                    $parsed = ConvertFrom-KdNsfFieldJson -RawValue $v.Trim()
                    if ($parsed -isnot [string]) {
                        $values.Add($parsed) | Out-Null
                    }
                    else {
                        $values.Add($v) | Out-Null
                    }
                }
                else {
                    $values.Add($v) | Out-Null
                }
            }
        }
        $fieldJson = [ordered]@{
            type  = $f.Type
            value = @($values)
        }
        if (-not [string]::IsNullOrWhiteSpace($f.Label)) { $fieldJson.label = $f.Label }
        $result.Add($fieldJson) | Out-Null
    }
    return ,$result.ToArray()
}

function Build-KdRecordJson {
    Param($vault, $storage, $record, $currentAccountUid, $includeInherited = $false,
        $includeDeniedAccess = $false, [bool]$Unmask = $false)

    $meta = Get-KdRecordTypeAndTitle $record
    $recordType = $meta.Type
    $title = $meta.Title

    $recordAccesses = Get-KdRecordAccesses $vault $record $includeInherited $includeDeniedAccess
    $shareAdminEmails = Get-KdRecordShareAdminEmails $vault $record.RecordUid
    $userPerms = Get-KdUserPermissions $vault $recordAccesses $currentAccountUid 'record' $null $null $includeInherited $includeDeniedAccess
    $permissions = ConvertTo-KdPermissionsJson $userPerms 'record'

    $folderMap = Get-KdFolderNodeMap $vault
    $folderPath = if ($record.FolderUid) { Get-KdFolderPath $vault $record.FolderUid $folderMap } else { '/' }

    $recordFields = @($record.Fields | Where-Object { $null -ne $_ })
    $json = [ordered]@{
        uid            = $record.RecordUid
        type           = $recordType
        title          = $title
        notes          = $record.Notes
        folder         = [ordered]@{
            uid  = $record.FolderUid
            name = $record.FolderName
            path = $folderPath
        }
        fields         = (Build-KdRecordFieldsJson @($recordFields | Where-Object { -not $_.IsCustom }) $Unmask)
        file_size      = $record.FileSize
        thumbnail_size = $record.ThumbnailSize
        version        = $record.Version
        revision       = $record.Revision
        shared         = [bool]$record.Shared
        permissions    = $permissions
        share_admins   = @($shareAdminEmails)
    }

    $customFields = @($recordFields | Where-Object { $_.IsCustom })
    if ($customFields.Count -gt 0) { $json.custom = Build-KdRecordFieldsJson $customFields $Unmask }
    return $json
}

function Get-KdFolderPath {
    Param(
        $vault,
        $folder,
        $folderMap
    )

    if (-not $folderMap) {
        $folderMap = Get-KdFolderNodeMap $vault
    }

    if ($folder -is [string]) {
        $node = if ($folderMap.ContainsKey($folder)) { $folderMap[$folder] } else { $null }
        if ($node) {
            $folder = $node
        }
        elseif ([string]::IsNullOrEmpty($folder)) {
            return '/'
        }
        else {
            return $null
        }
    }

    $components = @()

    $current = if ($folder.ParentUid -and $folderMap.ContainsKey($folder.ParentUid)) {
        $folderMap[$folder.ParentUid]
    }
    else {
        $null
    }

    while ($current) {
        if ($current.Name) {
            $components += $current.Name
        }

        if (-not $current.ParentUid) {
            break
        }

        if ($folderMap.ContainsKey($current.ParentUid)) {
            $current = $folderMap[$current.ParentUid]
        }
        else {
            break
        }
    }

    if ($components.Count -eq 0) {
        return '/'
    }

    [Array]::Reverse($components)
    return '/' + ($components -join '/')
}

function Build-KdFolderJson {
    Param($vault, $storage, $folder, $currentAccountUid, $includeInherited = $false, $includeDeniedAccess = $false)

    $folderAccesses = Get-KdFolderAccesses $vault $folder $includeInherited $includeDeniedAccess
    $storedFolder = $storage.KdFolders.GetEntity($folder.FolderUid)
    $ownerAccountUid = if ($storedFolder) { $storedFolder.OwnerAccountUid } else { $null }
    $ownerUsername   = if ($storedFolder) { $storedFolder.OwnerUsername } else { $null }
    $permJson = ConvertTo-KdFolderPermissionsJson $vault $folderAccesses $currentAccountUid $ownerAccountUid $ownerUsername $includeInherited $includeDeniedAccess

    $records = [System.Collections.ArrayList]::new()
    foreach ($recordUid in $folder.Records) {
        [KeeperSecurity.Vault.KeeperNSFRecord]$kdRecord = $null
        $recordName = $recordUid
        if ($vault.TryGetKeeperNSFRecord($recordUid, [ref]$kdRecord)) {
            if ($kdRecord.Title) {
                $recordName = $kdRecord.Title
            }
            else {
                $meta = Get-KdRecordTypeAndTitle $kdRecord
                $recordName = $meta.Title
            }
        }
        $records.Add([ordered]@{
            record_uid  = $recordUid
            record_name = $recordName
        }) | Out-Null
    }

    $folderMap = Get-KdFolderNodeMap $vault
    $parentUid = Resolve-KdFolderParentUid $folder.ParentUid $folderMap
    $parentPath = if ($parentUid) {
        Format-KdNsfFolderPath (Get-KdFolderPath $vault $parentUid $folderMap)
    }
    else {
        '/'
    }

    $json = [ordered]@{
        folder_uid = $folder.FolderUid
        type       = 'nested_share_folder'
        name       = $folder.Name
        parent_uid = $parentUid
        folder     = [ordered]@{ uid = $parentUid; path = $parentPath }
        records    = $records
    }
    if ($ownerUsername) {
        $json['owner'] = $ownerUsername
    }
    if ($permJson.user_permissions.Count -gt 0) {
        $json['user_permissions'] = $permJson.user_permissions
    }
    if ($permJson.team_permissions.Count -gt 0) {
        $json['team_permissions'] = $permJson.team_permissions
    }
    if ($permJson.share_admins.Count -gt 0) {
        $json['share_admins'] = $permJson.share_admins
    }
    return $json
}

New-Alias -Name nsf-get -Value Get-KeeperNSFRecord

function Get-KeeperNSFRecordDetails {
    <#
	.Synopsis
	Get record metadata (title, type, version, revision) for one or more Keeper NSF records.

	.Description
	Retrieves and displays record metadata for the specified Keeper NSF records.
	Each identifier may be a record UID or an exact/partial title match.
	Supports output in table or JSON format.

	.Parameter RecordUids
	One or more record UIDs or titles to retrieve metadata for.

	.Parameter Format
	Output format: 'table' (default) or 'json'.
#>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromRemainingArguments = $true)]
        [string[]] $RecordUids,

        [Parameter()]
        [ValidateSet('table', 'json')]
        [string] $Format = 'table'
    )
    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    } catch {
        Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
        return
    }
    if (-not $RecordUids -or $RecordUids.Count -eq 0) {
        Write-Host 'At least one record UID or title is required.' -ForegroundColor Red
        return
    }

    $resolvedUids = [System.Collections.Generic.List[string]]::new()
    foreach ($uid in $RecordUids) {
        $uid = $uid.Trim()
        if ([string]::IsNullOrEmpty($uid)) { continue }
        try {
            $resolved = Resolve-KdNsfRecord -vault $vault -Identifier $uid
        }
        catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
            writeAmbiguousNsfError -ErrorRecord $_
            return
        }
        $resolvedUids.Add($(if ($resolved) { $resolved.RecordUid } else { $uid })) | Out-Null
    }

    if ($resolvedUids.Count -eq 0) {
        Write-Host 'At least one record UID or title is required.' -ForegroundColor Red
        return
    }

    try {
        $details = $vault.GetKeeperNSFRecordDetails([string[]]$resolvedUids.ToArray()).GetAwaiter().GetResult()
    }
    catch {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if ($Format -eq 'json') {
        $data = foreach ($entry in $details.Data) {
            [ordered]@{
                record_uid = $entry.RecordUid
                title      = $entry.Title
                type       = $entry.Type
                version    = $entry.Version
                revision   = $entry.Revision
            }
        }
        @{
            data              = @($data)
            forbidden_records = @($details.ForbiddenRecords)
        } | ConvertTo-Json -Depth 5
    }
    else {
        foreach ($entry in $details.Data) {
            Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Record UID", $entry.RecordUid)
            Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Title", $entry.Title)
            Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Type", $entry.Type)
            Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Version", $entry.Version)
            Write-Host ("{0,$script:KD_LABEL_WIDTH}: {1}" -f "Revision", $entry.Revision)
            Write-Host ""
        }
        if ($details.ForbiddenRecords.Count -gt 0) {
            Write-Host "Forbidden records: $($details.ForbiddenRecords.Count)" -ForegroundColor Yellow
            foreach ($uid in $details.ForbiddenRecords) {
                Write-Host "  $uid"
            }
        }
        Write-Host "Total records retrieved: $($details.Data.Count)"
    }
}
New-Alias -Name nsf-record-details -Value Get-KeeperNSFRecordDetails
