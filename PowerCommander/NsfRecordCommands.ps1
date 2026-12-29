#requires -Version 5.1

. "$PSScriptRoot/NsfBatchSampleData.ps1"
. "$PSScriptRoot/NsfConversionHelpers.ps1"

$script:KdNsfGenerateFieldValueToken = '$GEN'

function ConvertTo-KeeperNSFRecord {
    <#
    .SYNOPSIS
    Permanently converts classic records to Keeper NSF records.

    .DESCRIPTION
    The current user must own each classic record. Accepts classic record UIDs, titles, or paths in batches of up to 100 per API request.
    Conversion is permanent. Leave -FolderUid unspecified to convert to Vault (root); otherwise supply an existing NSF folder UID, unique name, or path.

    .EXAMPLE
    ConvertTo-KeeperNSFRecord -Record abc123

    .EXAMPLE
    ConvertTo-KeeperNSFRecord -Record abc123,def456 -FolderUid '/Team/Secrets' -Force
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    Param(
        [Parameter(Mandatory = $true, Position = 0)]
        [Alias('RecordUid')]
        [ValidateNotNullOrEmpty()]
        [string[]] $Record,

        [Parameter()]
        [Alias('Folder')]
        [ValidateNotNullOrEmpty()]
        [string] $FolderUid,

        [Parameter()]
        [switch] $Force
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        $classicRecords = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperRecord]'
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        foreach ($identifier in $Record) {
            if ([string]::IsNullOrWhiteSpace($identifier)) {
                throw 'Record UID or title cannot be empty.'
            }

            [KeeperSecurity.Vault.KeeperNSFRecord]$nsfRecord = $null
            if ($vault.TryGetKeeperNSFRecord($identifier, [ref]$nsfRecord)) {
                if (-not $seen.Add($nsfRecord.RecordUid)) {
                    Write-Warning "Record '$($nsfRecord.RecordUid)' was selected more than once; duplicate skipped."
                    continue
                }
                Write-Host "Record '$($nsfRecord.RecordUid)' is already an NSF record; skipped."
                continue
            }

            [KeeperSecurity.Vault.KeeperRecord]$classicRecord = Resolve-ClassicRecordForNSFConversion -Vault $vault -Identifier $identifier

            if (-not $seen.Add($classicRecord.Uid)) {
                Write-Warning "Record '$($classicRecord.Uid)' was selected more than once; duplicate skipped."
                continue
            }
            $classicRecords.Add($classicRecord)
        }

        if ($classicRecords.Count -eq 0) {
            Write-Host 'No classic records remain to convert.'
            return
        }
        $destinationFolderUid = $null
        if ($PSBoundParameters.ContainsKey('FolderUid')) {
            $cancelled = $false
            $destinationFolderUid = Resolve-KeeperNSFConversionDestination -Vault $vault -Identifier $FolderUid -Force $Force.IsPresent -Cancelled ([ref]$cancelled)
            if ($cancelled) { return }
        }

        [string[]]$recordUids = @($classicRecords | ForEach-Object { $_.Uid })
        if (-not $Force.IsPresent) {
            Write-Warning 'Conversion is permanent. Classic shared-folder membership and additional classic folder placements are not retained.'
        }
        $oldConfirmPreference = $ConfirmPreference
        try {
            if ($Force.IsPresent) { $ConfirmPreference = 'None' }
            if (-not $PSCmdlet.ShouldProcess(($recordUids -join ', '), 'Permanently convert classic record(s) to Keeper NSF')) {
                return
            }
        }
        finally {
            $ConfirmPreference = $oldConfirmPreference
        }

        $result = $vault.ConvertClassicRecordsToKeeperNSFForPowerCommander($recordUids, $destinationFolderUid)
        $refreshWarning = @($result | Where-Object { $_.RefreshWarning } | Select-Object -First 1)
        if ($refreshWarning.Count -gt 0) {
            Write-Warning $refreshWarning[0].RefreshWarning
        }
        foreach ($entry in $result) {
            if ($entry.OutcomeUncertain) {
                Write-Warning "Conversion outcome for '$($entry.RecordUid)' is uncertain; refresh the vault and verify the record before retrying."
            }
            elseif ($entry.Skipped) {
                Write-Warning "Record '$($entry.RecordUid)' skipped: $($entry.Message)"
            }
            $entry
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

New-Alias -Name nsf-convert-record -Value ConvertTo-KeeperNSFRecord

function script:Resolve-ClassicRecordForNSFConversion {
    Param(
        [Parameter(Mandatory = $true)][KeeperSecurity.Vault.VaultOnline]$Vault,
        [Parameter(Mandatory = $true)][string]$Identifier
    )

    [KeeperSecurity.Vault.KeeperRecord]$record = $null
    if ($Vault.TryGetKeeperRecord($Identifier, [ref]$record)) {
        return $record
    }

    $nameMatches = @()
    if ($Identifier.Contains('/') -or $Identifier.Contains('\')) {
        # Classic record paths are relative to the current classic folder unless rooted.
        $path = $Identifier.Replace('/', [string]$Script:PathDelimiter).Replace('\', [string]$Script:PathDelimiter)
        [KeeperSecurity.Vault.FolderNode]$currentFolder = $null
        if (-not $Vault.TryGetFolder($Script:Context.CurrentFolder, [ref]$currentFolder)) {
            $currentFolder = $Vault.RootFolder
        }
        $resolved = @(parseKeeperPath (splitKeeperPath $path) $Vault $currentFolder)
        if ($resolved.Count -eq 2 -and $resolved[0] -and $resolved[1] -and
            -not ([string]$resolved[1]).Contains([string]$Script:PathDelimiter)) {
            $folder = $resolved[0]
            $title = [string]$resolved[1]
            $nameMatches = @($folder.Records | ForEach-Object {
                [KeeperSecurity.Vault.KeeperRecord]$candidate = $null
                if ($Vault.TryGetKeeperRecord($_, [ref]$candidate) -and $candidate.Title -ieq $title) {
                    $candidate
                }
            } | Select-Object -First 2)
        }
    }
    else {
        $nameMatches = @($Vault.KeeperRecords | Where-Object { $_.Title -ieq $Identifier } | Select-Object -First 2)
    }

    if ($nameMatches.Count -ne 1) {
        throw "Classic record '$Identifier' was not found or is ambiguous. Specify its UID or full path."
    }
    return $nameMatches[0]
}

function Script:ConvertTo-NSFJsonValue {
    <#
    .SYNOPSIS
    Converts PowerShell values to Dictionary[string,object] / scalars for NSF record Fields bags
    (KeeperNSFRecordCreateRequest.Fields). For import-file JSON use ConvertTo-ImportJsonValue instead.
    #>
    Param([Parameter(Mandatory = $true)][AllowNull()] $InputObject)

    if ($null -eq $InputObject) { return $null }

    $base = $InputObject
    if ($InputObject -is [System.Management.Automation.PSObject] -and $null -ne $InputObject.PSObject) {
        $bo = $InputObject.PSObject.BaseObject
        if ($null -ne $bo) { $base = $bo }
    }

    if ($base -is [string] -or $base -is [System.ValueType]) {
        return $base
    }

    if ($base -is [System.Collections.IDictionary]) {
        # Use Dictionary[string,object] so NSF create/update Fields accepts custom values.
        $ht = New-Object 'System.Collections.Generic.Dictionary[string,object]'
        foreach ($key in $base.Keys) {
            $ht[[string]$key] = ConvertTo-NSFJsonValue -InputObject $base[$key]
        }
        return $ht
    }

    if ($base -is [System.Collections.IEnumerable]) {
        $list = New-Object 'System.Collections.Generic.List[object]'
        foreach ($item in $base) {
            $list.Add((ConvertTo-NSFJsonValue -InputObject $item)) | Out-Null
        }
        # Leading comma keeps single-element arrays as Object[] (PowerShell otherwise unwraps them).
        return ,$list.ToArray()
    }

    if ($null -ne $InputObject.PSObject -and $InputObject.PSObject.Properties.Count -gt 0) {
        $ht = New-Object 'System.Collections.Generic.Dictionary[string,object]'
        foreach ($prop in $InputObject.PSObject.Properties) {
            $ht[$prop.Name] = ConvertTo-NSFJsonValue -InputObject $prop.Value
        }
        return $ht
    }

    return $base
}

function Script:Resolve-KeeperNSFFieldValue {
    Param(
        [Parameter(Mandatory = $true)][string] $FieldKey,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string] $RawValue
    )

    if ([string]::IsNullOrEmpty($RawValue)) { return $RawValue }

    $fieldType = Get-KeeperNSFFieldType -FieldKey $FieldKey
    if ($fieldType -ieq 'password' -and $RawValue.StartsWith($script:KdNsfGenerateFieldValueToken, [System.StringComparison]::Ordinal)) {
        if ($RawValue -ceq $script:KdNsfGenerateFieldValueToken -or
            $RawValue.StartsWith($script:KdNsfGenerateFieldValueToken + ':', [System.StringComparison]::Ordinal)) {
            # Resolve after the record URL and enterprise policy are known.
            return $RawValue
        }

        throw "Unsupported password generation token '$RawValue'. Use $script:KdNsfGenerateFieldValueToken or -GeneratePassword."
    }

    if ($RawValue -clike '$JSON:*') {
        $jsonStr = $RawValue.Substring(6)
        if ([string]::IsNullOrEmpty($jsonStr)) {
            Write-Warning "JSON value cannot be empty. Format: `$JSON:<json_object>"
            return $RawValue
        }
        try {
            $parsed = $jsonStr | ConvertFrom-Json -ErrorAction Stop
        } catch {
            Write-Warning "Invalid JSON value: $($_.Exception.Message)"
            return $RawValue
        }
        return (ConvertTo-NSFJsonValue -InputObject $parsed)
    }

    return $RawValue
}

function Script:Get-KeeperNSFFieldType {
    Param([Parameter(Mandatory = $true)][string] $FieldKey)

    return [KeeperSecurity.Vault.KeeperNSFFieldKey]::GetFieldType($FieldKey)
}

function Script:Get-KeeperNSFFieldSeparator {
    Param([Parameter(Mandatory = $true)][string] $FieldKey)

    return [KeeperSecurity.Vault.KeeperNSFFieldKey]::FindSeparator($FieldKey)
}

function Script:Split-KeeperNSFFieldKey {
    Param([Parameter(Mandatory = $true)][string] $FieldKey)

    $fieldType = $null; $label = $null; $isCustom = $false; $isStandard = $false
    [KeeperSecurity.Vault.KeeperNSFFieldKey]::Split($FieldKey, [ref]$fieldType, [ref]$label, [ref]$isCustom, [ref]$isStandard)
    return [PSCustomObject]@{ Key = $FieldKey; FieldType = $fieldType; Label = $label; IsCustom = $isCustom; IsStandard = $isStandard }
}

# Combines positional field specs with -KeyValuePair / -KeyValueFile into keyValuePairs specs.
function Script:Get-KeeperNSFFieldSpecsWithPairs {
    Param([string[]] $FieldSpecs, [string[]] $KeyValuePair, [string[]] $KeyValueFile)

    $specs = [System.Collections.Generic.List[string]]::new()
    foreach ($f in @($FieldSpecs)) { if ($null -ne $f) { $specs.Add($f) } }
    foreach ($text in @($KeyValuePair)) { if ($null -ne $text) { $specs.Add("keyValuePairs=$text") } }
    foreach ($file in @($KeyValueFile)) {
        if (-not $file) { continue }
        $spec = ConvertTo-KeeperKeyValueFileSpec $file
        $specs.Add("$($spec.Key)=$($spec.Value)")
    }
    return , $specs.ToArray()
}

# Adds keyValuePairs group(s) from a field spec to the NSF field dictionary.
# Password-like keys become c.password.<label> custom fields only when AutoMask is on.
function Script:Add-KeeperNSFKeyValuePairsSpec {
    Param($FieldDict, [string] $Key, [string] $Value, [bool] $AutoMask)

    $split = Split-KeeperNSFFieldKey -FieldKey $Key
    if ([string]::IsNullOrEmpty($Value)) {
        $emptyKey = if ($split.IsCustom -or $split.IsStandard) { $Key } else { 'f.keyValuePairs' }
        $FieldDict[$emptyKey] = ''
        return
    }

    $groupName = if ($split.IsStandard -and $split.Label) { $split.Label } else { $null }
    try { $groups = ConvertTo-KeeperKeyValuePairInput $Value $groupName }
    catch { throw [System.ArgumentException]::new("Field `"keyValuePairs`": $($_.Exception.Message)") }
    if (-not @($groups | Where-Object { $_.Pairs.Count -gt 0 })) {
        Write-Host "Warning: Field `"keyValuePairs`": no key/value pairs found in `"$Value`"" -ForegroundColor Yellow
    }

    $output = [System.Collections.Generic.List[object]]::new()
    foreach ($group in $groups) {
        $hadPairs = $group.Pairs.Count -gt 0
        if ($AutoMask) {
            $plain = $null; $passwords = $null
            [KeeperSecurity.Vault.KeyValuePairsUtils]::SplitPasswordPairs($group.Pairs, [ref]$plain, [ref]$passwords)
            foreach ($pair in $passwords) {
                if ([string]::IsNullOrEmpty($pair.Value)) { continue }
                $passwordLabel = if ($group.Name) { "$($group.Name).$($pair.Key)" } else { $pair.Key }
                $FieldDict["c.password.$passwordLabel"] = $pair.Value
            }
            $group.Pairs = $plain
        }
        if ($group.Pairs.Count -gt 0 -or ($AutoMask -and $hadPairs)) { $output.Add($group) }
    }
    if ($output.Count -eq 0) { return }

    $outputKey = if ($split.IsCustom) { $Key } else { 'f.keyValuePairs' }
    if ($FieldDict.ContainsKey($outputKey) -and $FieldDict[$outputKey] -is [object[]]) {
        $output.InsertRange(0, [object[]]$FieldDict[$outputKey])
    }
    $FieldDict[$outputKey] = [object[]]$output.ToArray()
}

function Script:Get-KeeperNSFPairGroups {
    Param($Field)

    $groups = [System.Collections.Generic.List[KeeperSecurity.Vault.FieldTypeKeyValuePairs]]::new()
    if ($Field -and $Field.Value) {
        foreach ($raw in $Field.Value) {
            if ([string]::IsNullOrEmpty($raw)) { continue }
            $group = [KeeperSecurity.Utils.JsonUtils]::ParseJson[KeeperSecurity.Vault.FieldTypeKeyValuePairs]([System.Text.Encoding]::UTF8.GetBytes($raw))
            if ($group) { $groups.Add($group) }
        }
    }
    return , $groups
}

# The group an update replaces: same id, else a unique name (or an id given as the name), else the first group
# for a single unnamed update. -1 means the update is a new group. An ambiguous name is an error listing the ids.
function Script:Find-KeeperNSFPairGroupIndex {
    Param($Groups, $Update, [bool] $SingleUpdate)

    if ($Update.Id) {
        for ($i = 0; $i -lt $Groups.Count; $i++) { if ($Groups[$i].Id -ceq $Update.Id) { return $i } }
    }
    if ($Update.Name) { return [KeeperSecurity.Vault.KeyValuePairsUtils]::FindGroupIndex($Groups, $Update.Name) }
    if ($SingleUpdate -and $Groups.Count -gt 0) { return 0 }
    return -1
}

# The update keeps the replaced group's id (and its name unless it was matched by its own id).
function Script:Set-KeeperNSFPairGroupIdentity {
    Param($Existing, $Update)

    if ($Existing.Id -cne $Update.Id) { $Update.Name = $Existing.Name; $Update.Id = $Existing.Id }
}

# Merges keyValuePairs updates into the groups already stored on an NSF record (update only),
# so named groups that are not mentioned are preserved.
function Script:Merge-KeeperNSFKeyValuePairs {
    Param([KeeperSecurity.Vault.KeeperNSFRecord] $Record, $Fields)

    if (-not $Record -or -not $Record.Fields -or -not $Fields) { return }
    $entries = @(foreach ($key in @($Fields.Keys)) {
            $split = Split-KeeperNSFFieldKey -FieldKey $key
            if ($split.FieldType -ieq 'keyValuePairs') { $split }
        })

    $standard = @($entries | Where-Object { $_.IsStandard })
    if ($standard.Count -gt 0) {
        $existingField = $Record.Fields | Where-Object { $_.Type -ieq 'keyValuePairs' -and -not $_.IsCustom -and [string]::IsNullOrEmpty($_.Label) } | Select-Object -First 1
        if (-not $existingField) {
            $existingField = $Record.Fields | Where-Object { $_.Type -ieq 'keyValuePairs' -and -not $_.IsCustom } | Select-Object -First 1
        }
        $current = Get-KeeperNSFPairGroups -Field $existingField
        $affected = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $firstGroupId = if ($current.Count -gt 0) { $current[0].Id } else { $null }

        foreach ($entry in $standard) {
            $value = $Fields[$entry.Key]
            if ($value -isnot [object[]]) { continue }
            foreach ($update in $value) {
                if ($update -isnot [KeeperSecurity.Vault.FieldTypeKeyValuePairs]) { continue }
                $index = Find-KeeperNSFPairGroupIndex -Groups $current -Update $update -SingleUpdate (@($value).Count -eq 1)
                [void]$affected.Add($(if ($index -ge 0) { [string]$current[$index].Name } else { [string]$update.Name }))
                if ($index -ge 0) {
                    Set-KeeperNSFPairGroupIdentity -Existing $current[$index] -Update $update
                    if ($update.Pairs.Count -gt 0) { $current[$index] = $update } else { $current.RemoveAt($index) }
                }
                elseif ($update.Pairs.Count -gt 0) {
                    $current.Add($update)
                }
            }
        }

        $clearAll = @($standard | Where-Object { [string]::IsNullOrEmpty($_.Label) -and $Fields[$_.Key] -is [string] -and $Fields[$_.Key].Length -eq 0 }).Count -gt 0
        if ($clearAll) {
            foreach ($group in $current) { [void]$affected.Add([string]$group.Name) }
            $current.Clear()
        }
        else {
            foreach ($entry in @($standard | Where-Object { $_.Label -and $Fields[$_.Key] -is [string] -and $Fields[$_.Key].Length -eq 0 })) {
                $removeIndex = [KeeperSecurity.Vault.KeyValuePairsUtils]::FindGroupIndex($current, $entry.Label)
                if ($removeIndex -lt 0) { continue }
                [void]$affected.Add([string]$current[$removeIndex].Name)
                $current.RemoveAt($removeIndex)
            }
        }

        # drop masked password fields that belonged to replaced/removed groups
        $replacement = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($key in $Fields.Keys) {
            if ($key.StartsWith('c.password.', [System.StringComparison]::OrdinalIgnoreCase)) { [void]$replacement.Add($key.Substring(11)) }
        }
        foreach ($groupName in @($affected | Where-Object { $_ })) {
            $prefix = $groupName + '.'
            foreach ($old in @($Record.Fields | Where-Object {
                        $_.IsCustom -and $_.Type -ieq 'password' -and $_.Label -and
                        $_.Label.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) })) {
                if (-not $replacement.Contains($old.Label)) { $Fields["c.password.$($old.Label)"] = '' }
            }
        }

        foreach ($entry in $standard) { [void]$Fields.Remove($entry.Key) }
        if ($current.Count -eq 0 -and [KeeperSecurity.Vault.KeyValuePairsUtils]::IsPropertyFileType($Record.Type)) {
            # a property file always holds at least one group
            $current.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewGroup($null, '', $firstGroupId))
        }
        $Fields['f.keyValuePairs'] = [object[]]$current.ToArray()
    }

    foreach ($entry in @($entries | Where-Object { $_.IsCustom })) {
        $updates = $Fields[$entry.Key]
        if ($updates -isnot [object[]]) { continue }
        $existingField = $Record.Fields | Where-Object {
            $_.Type -ieq 'keyValuePairs' -and $_.IsCustom -and ([string]$_.Label) -ieq ([string]$entry.Label) } | Select-Object -First 1
        $current = Get-KeeperNSFPairGroups -Field $existingField
        foreach ($update in $updates) {
            if ($update -isnot [KeeperSecurity.Vault.FieldTypeKeyValuePairs]) { continue }
            $index = Find-KeeperNSFPairGroupIndex -Groups $current -Update $update -SingleUpdate $false
            if ($index -ge 0) { Set-KeeperNSFPairGroupIdentity -Existing $current[$index] -Update $update; $current[$index] = $update } else { $current.Add($update) }
        }
        $Fields[$entry.Key] = [object[]]$current.ToArray()
    }
}

# Create only: drops empty groups and the field itself when nothing is left.
function Script:Remove-EmptyKeeperNSFKeyValuePairGroups {
    Param($Fields)

    if (-not $Fields -or -not $Fields.ContainsKey('f.keyValuePairs') -or $Fields['f.keyValuePairs'] -isnot [object[]]) { return }
    $nonEmpty = [object[]]@($Fields['f.keyValuePairs'] | Where-Object { $_ -is [KeeperSecurity.Vault.FieldTypeKeyValuePairs] -and $_.Pairs.Count -gt 0 })
    if ($nonEmpty.Count -eq 0) { [void]$Fields.Remove('f.keyValuePairs') } else { $Fields['f.keyValuePairs'] = $nonEmpty }
}

function Script:Parse-KeeperNSFFieldSpecs {
    Param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]] $FieldSpecs,

        [Parameter()]
        [bool] $AutoMask = $false
    )

    $fieldDict = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $skipped = New-Object 'System.Collections.Generic.List[string]'
    $generateTokenKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($f in $FieldSpecs) {
        if ([string]::IsNullOrWhiteSpace($f)) { continue }

        $key = $null
        $val = $null
        $eqIdx = $f.IndexOf('=')
        if ($eqIdx -gt 0) {
            $key = $f.Substring(0, $eqIdx).Trim()
            $val = $f.Substring($eqIdx + 1).Trim()
            if ($val.Length -ge 2 -and $val[0] -eq '"' -and $val[$val.Length - 1] -eq '"') {
                $val = $val.Substring(1, $val.Length - 2).Replace('\"', '"')
            }
        }
        else {
            $colonIdx = $f.IndexOf(':')
            if ($colonIdx -gt 0) {
                $key = $f.Substring(0, $colonIdx).Trim()
                $val = $f.Substring($colonIdx + 1).Trim()
                if ($val.Length -ge 2 -and $val[0] -eq '"' -and $val[$val.Length - 1] -eq '"') {
                    $val = $val.Substring(1, $val.Length - 2).Replace('\"', '"')
                }
                Write-Host "Warning: Field '$key' uses ':' as delimiter; prefer key=value." -ForegroundColor Yellow
            }
        }

        if ([string]::IsNullOrEmpty($key)) {
            $skipped.Add($f) | Out-Null
            Write-Host "Warning: Skipping invalid field. Expected format: key=value" -ForegroundColor Yellow
            continue
        }

        if (-not [KeeperSecurity.Vault.KeeperNSFFieldKey]::IsCustom($key) -and
            -not [KeeperSecurity.Vault.KeeperNSFFieldKey]::IsStandard($key) -and
            $key.StartsWith('keyValuePairs.', [System.StringComparison]::OrdinalIgnoreCase)) {
            $key = "c.$key"
        }

        $fieldType = Get-KeeperNSFFieldType -FieldKey $key
        if ($fieldType -ieq 'keyValuePairs') {
            Add-KeeperNSFKeyValuePairsSpec -FieldDict $fieldDict -Key $key -Value $val -AutoMask $AutoMask
            continue
        }
        # An empty value removes a custom password field (c.password.<label>=); the standard password stays required.
        $passwordKey = Split-KeeperNSFFieldKey -FieldKey $key
        if ($fieldType -ieq 'password' -and [string]::IsNullOrEmpty($val) -and -not ($passwordKey.IsCustom -and $passwordKey.Label)) {
            throw "Password value cannot be empty. Use -GeneratePassword or '$($script:KdNsfGenerateFieldValueToken)' in single quotes."
        }
        if ($fieldType -ieq 'password' -and
            ($val -ceq $script:KdNsfGenerateFieldValueToken -or
             $val.StartsWith($script:KdNsfGenerateFieldValueToken + ':', [System.StringComparison]::Ordinal))) {
            [void]$generateTokenKeys.Add($key)
        }
        else {
            [void]$generateTokenKeys.Remove($key)
        }

        $resolved = Resolve-KeeperNSFFieldValue -FieldKey $key -RawValue $val
        if ($resolved -is [System.Management.Automation.PSObject] -and $null -ne $resolved.PSObject.BaseObject) {
            $resolved = $resolved.PSObject.BaseObject
        }
        # Field keys are case-insensitive; the last spelling/value wins for duplicates.
        $fieldDict[$key] = $resolved
    }

    return [PSCustomObject]@{
        Dictionary = $fieldDict
        Skipped    = $skipped
        ParsedCount = $fieldDict.Count
        HasGenerateToken = $generateTokenKeys.Count -gt 0
    }
}

function Add-KeeperNSFRecord {
    <#
	.Synopsis
	Creates a new Keeper NSF record.

	.Description
	Creates a new record in Keeper NSF using the v3 API.
	Supports setting title, type, notes, folder, and field values.

	.Parameter Title
	Title for the new record.

	.Parameter RecordType
	Record type (e.g. login, general). Defaults to 'login'.

	.Parameter Folder
	Optional folder UID, name, or path to place the record in. FolderUid remains an alias.

	.Parameter PasswordRules
	Five password generation values: Length,Upper,Lower,Digit,Special. Use with -GeneratePassword.

	.Parameter SpecialChars
	Allowed special characters for generated passwords when enterprise policy does not override them.
 
	.Parameter Notes
	Optional notes for the record.

	.Parameter Fields
	Optional field values as key=value pairs (e.g. login=admin password=secret url=https://example.com).
	Use c.<type>.<label>=value (or c.<type>:<label>) for custom fields, f.<type>=value for standard fields only,
	or c.<label>=value to create a text custom field. An empty value clears an existing field.
	In PowerShell, use 'password=$GEN' to generate a random password instead of storing the token literally.

	Complex (object-typed) fields can be supplied with the $JSON:<json> indirection token,
	e.g. for a `databaseCredentials` record's `host` field:
	  'host=$JSON:{"hostName":"1.2.3.4","port":"1234"}'
	NOTE: single-quote the spec so PowerShell does not parse $JSON: as a drive-qualified variable.

	.Parameter KeyValuePair
	propertyFile (keyValuePairs) pairs for the unnamed group: "KEY=VALUE; KEY2=VALUE2" or $JSON:<json>. Repeatable.

	.Parameter KeyValueFile
	Loads a .env, .properties, .json, .yaml, .yml or .toml file as a keyValuePairs group: [NAME=]FILE. Repeatable.

	.Parameter AutoMask
	Move password-like keys (password, secret, token, API_KEY...) into masked password fields. Off by default.

	.Parameter NoAutoMask
	Deprecated, has no effect: keeping password-like keys in the group is the default.

	.Parameter GeneratePassword
	When present, generates a random password via CryptoUtils.GeneratePassword and stores it on the
	'password' field, overriding any explicit password=... value supplied in -Fields.

	.Parameter GeneratePassphrase
	Generate a random passphrase and store it on the 'password' field, overriding any explicit
	password=... value supplied in -Fields. Cannot be used together with -GeneratePassword.
	When used alone, defaults are: 5 words, "-" separator, useCaps=true, useDigits=true.
	Alias: PassphraseRules.

	.Parameter PassphraseRuleValues
	Optional values for passphrase rules. Supplying values alone (without -GeneratePassphrase) also
	triggers passphrase generation.
	Up to 4 values: WordCount,Separator,UseCaps,UseDigits.
	WordCount must be between 5 and 9.
	Allowed separators: '-', '.', '_', '!', '?', ' ' (space).
	Examples:
	  -GeneratePassphrase -PassphraseRuleValues 5,-,true,true
	  -PassphraseRuleValues 7,-,false,false
	  -PassphraseRuleValues "5, ,true,false"
	  -PassphraseRuleValues 5,' ',true,false

	.EXAMPLE
	PS> Add-KeeperNSFRecord "App config" -RecordType propertyFile -KeyValuePair "PORT=443; APP_ENV=prod"
	PS> Add-KeeperNSFRecord "App config" -RecordType propertyFile -KeyValueFile Overrides=./overrides.env 'f.keyValuePairs.Extra=A=1'

	.EXAMPLE
	PS> Add-KeeperNSFRecord "Test NSF Record" -RecordType login -GeneratePassphrase login=admin
	Creates a login record with a generated passphrase (default: 5 words, "-" separator, caps and digits on).

	.EXAMPLE
	PS> Add-KeeperNSFRecord "Test NSF Record" -PassphraseRuleValues 5,-,true,true login=admin url=https://example.com
	Creates a login record with a custom passphrase and sets login/url fields.

	.EXAMPLE
	PS> Add-KeeperNSFRecord "Test NSF Record" -PassphraseRuleValues "5, ,true,false" login=admin
	Creates a record with a 5-word space-separated passphrase (no caps, no digits).

	.EXAMPLE
	PS> Add-KeeperNSFRecord -Title 'Service Login' -RecordType login -Folder 'Team/Services' -GeneratePassword -PasswordRules 20,5,5,5,3
	Creates a record in an existing NSF folder with a password generated using the same rules as Add-KeeperRecord.
#>
    [CmdletBinding()]
    Param (
        [Parameter()]
        [switch] $GeneratePassword,

        [Parameter()]
        [int[]] $PasswordRules,

        [Parameter()]
        [string] $SpecialChars,

        [Parameter()]
        [Alias('PassphraseRules')]
        [switch] $GeneratePassphrase,

        [Parameter()]
        [AllowEmptyCollection()]
        [string[]] $PassphraseRuleValues,

        [Parameter()]
        [string] $RecordType = 'login',

        [Parameter()]
        [Alias('FolderUid')]
        [string] $Folder,

        [Parameter(Position = 0, Mandatory = $true)]
        [string] $Title,

        [Parameter()]
        [string] $Notes,

        [Parameter()]
        [switch] $Force,

        [Parameter()]
        [string[]] $KeyValuePair,

        [Parameter()]
        [string[]] $KeyValueFile,

        [Parameter()]
        [switch] $AutoMask,
        [switch] $NoAutoMask,

        [Parameter(ValueFromRemainingArguments = $true)]
        [string[]] $Fields
    )

    $Fields = Get-KeeperNSFFieldSpecsWithPairs -FieldSpecs $Fields -KeyValuePair $KeyValuePair -KeyValueFile $KeyValueFile
    $generatePassphrase = $GeneratePassphrase.IsPresent -or ($PassphraseRuleValues -and $PassphraseRuleValues.Count -gt 0)

    if ($GeneratePassword.IsPresent -and $generatePassphrase) {
        Write-Host "Error: -GeneratePassword and -GeneratePassphrase cannot be used together." -ForegroundColor Red
        return
    }

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    } catch {
        Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
        return
    }
    if ($RecordType -notin @('general', 'legacy')) {
        [KeeperSecurity.Vault.RecordType]$recordTypeInfo = $null
        if (-not $vault.TryGetRecordTypeByName($RecordType, [ref]$recordTypeInfo)) {
            Write-Host "Record type '$RecordType' cannot be found." -ForegroundColor Red
            return
        }
    }
    $folderUid = $null
    if ($Folder) {
        try { $resolvedFolder = Resolve-KeeperNSFFolderReference -Identifier $Folder -Vault $vault }
        catch [KeeperSecurity.Vault.AmbiguousFolderException] {
            Write-Host "Folder '$Folder' is ambiguous. Pass the folder UID." -ForegroundColor Red
            return
        }
        if (-not $resolvedFolder) {
            Write-Host "Cannot resolve folder $Folder" -ForegroundColor Red
            return
        }
        $folderUid = $resolvedFolder.FolderUid
    }
    if (Test-KeeperRestrictedRecordType -Vault $vault -RecordType $RecordType) {
        Write-Host "Error: Record type '$RecordType' is restricted by your enterprise role policy and cannot be created." -ForegroundColor Red
        return
    }

    $fieldDict = $null
    if (($Fields -and $Fields.Count -gt 0) -or $GeneratePassword.IsPresent -or $generatePassphrase) {
        $fieldDict = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
        if ($Fields) {
            try { $parsed = Parse-KeeperNSFFieldSpecs -FieldSpecs $Fields -AutoMask $AutoMask.IsPresent }
            catch [System.ArgumentException] {
                Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
                return
            }
            if ($GeneratePassword.IsPresent -and $parsed.HasGenerateToken) {
                Write-Host "Error: Do not combine -GeneratePassword with password=$script:KdNsfGenerateFieldValueToken." -ForegroundColor Red
                return
            }
            foreach ($key in $parsed.Dictionary.Keys) {
                $fieldDict[$key] = $parsed.Dictionary[$key]
            }
            Remove-EmptyKeeperNSFKeyValuePairGroups -Fields $fieldDict
        }
        $passwordPolicy = if ($GeneratePassword.IsPresent -or $generatePassphrase -or (Test-KeeperGeneratedFieldToken -Fields $fieldDict)) {
            Get-KeeperGeneratedPasswordPolicy -Vault $vault -Url (Get-KeeperPolicyUrl -Fields $fieldDict)
        } else { $null }
        if ($GeneratePassword.IsPresent) {
            Remove-KeeperPasswordFields -Fields $fieldDict
            try {
                $generatedPassword = New-KeeperGeneratedPassword -Policy $passwordPolicy -PasswordRules $PasswordRules -SpecialChars $SpecialChars
            } catch {
                Write-Host "Error generating password: $($_.Exception.Message)" -ForegroundColor Red
                return
            }
            if (-not $generatedPassword) { return }
            $fieldDict['password'] = $generatedPassword
        }
        elseif ($generatePassphrase) {
            Remove-KeeperPasswordFields -Fields $fieldDict
            if (-not (Set-KeeperPassphraseField -FieldDict $fieldDict -PassphraseRuleValues $PassphraseRuleValues -Policy $passwordPolicy)) {
                return
            }
        }
        elseif (-not (Resolve-KeeperGeneratedFieldValues -Fields $fieldDict -Policy $passwordPolicy)) { return }
    }

    if ([KeeperSecurity.Vault.KeyValuePairsUtils]::IsPropertyFileType($RecordType) -and -not ($fieldDict -and $fieldDict.ContainsKey('f.keyValuePairs'))) {
        # a new property file holds one (empty) group
        if (-not $fieldDict) { $fieldDict = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase) }
        $fieldDict['f.keyValuePairs'] = [object[]]@([KeeperSecurity.Vault.KeyValuePairsUtils]::NewGroup($null))
    }

    try {
        $recordUid = $vault.CreateKeeperNSFRecord($Title, $RecordType, $folderUid, $Notes, $fieldDict).GetAwaiter().GetResult()
        Write-Host "Record '$Title' created successfully (UID: $recordUid)." -ForegroundColor Green
        return $recordUid
    }
    catch {
        $message = getKeeperInnerExceptionMessage -ErrorRecord $_
        if ($message -match '(?i)(already exists|duplicat(?:e|ed))') {
            Write-Host "Error: $message"
        }
        else {
            Write-Host "Error creating record: $message" -ForegroundColor Red
        }
    }
}

New-Alias -Name nsf-record-add -Value Add-KeeperNSFRecord

function Script:Read-KeeperNSFImportFile {
    Param(
        [Parameter(Mandatory = $true)]
        [string] $JsonText
    )

    if ([string]::IsNullOrWhiteSpace($JsonText)) {
        throw "JSON text cannot be empty."
    }

    try {
        # ConvertFrom-Json + ImportJsonValue preserves nested custom_fields.
        # JsonUtils.ParseJson / DataContractJsonSerializer turns those into empty System.Object.
        $parsed = $JsonText | ConvertFrom-Json -ErrorAction Stop
        $jsonValue = ConvertTo-ImportJsonValue -InputObject $parsed
        if ($null -eq $jsonValue -or $jsonValue.Kind -ne [KeeperSecurity.Commands.ImportJsonValue+JsonKind]::Object) {
            throw "Import JSON root must be an object."
        }

        $jsonValue = Repair-ImportJsonSingleElementArrays -JsonValue $jsonValue
        return [KeeperSecurity.Vault.KeeperImport]::LoadJsonDictionary($jsonValue)
    }
    catch {
        $msg = $_.Exception.Message
        if ($_.Exception.InnerException) {
            $msg = $_.Exception.InnerException.Message
        }
        throw "Invalid import JSON: $msg"
    }
}

function Add-KeeperNSFRecords {
    <#
	.Synopsis
	Creates multiple Keeper NSF records in a single batch API call.

	.Description
	Uses vault/records/v3/add batching (up to 1000 records per request; larger sets are chunked automatically).
	Accepts the same JSON record payload as Import-KeeperVault (kimport) / Export-KeeperVault.

	Each record supports: title, $type, login, password, login_url, notes, custom_fields, folders.
	Place records in an NSF folder via folders[].folder (folder name or UID). Permission fields on folders
	(can_edit, can_share) and shared_folders entries are ignored for NSF batch create.

	.Parameter FilePath
	Path to a UTF-8 JSON import file.

	.Parameter Json
	Inline JSON string (same schema as -FilePath).

	.Parameter DefaultFolderUid
	Optional NSF folder UID applied when a record has no folders[].folder.

	.Parameter DownloadSampleRecords
	Writes a sample batch import JSON file to disk and exits without creating records.
	Requires an authenticated Keeper session. The sample uses the same records section
	shape as Import-KeeperVault / kimport. Edit the file with your own data, then run
	Add-KeeperNSFRecords -FilePath.

	.EXAMPLE
	PS> Add-KeeperNSFRecords -DownloadSampleRecords
	Writes nsf-records-batch.sample.json in the current directory.

	.EXAMPLE
	PS> Add-KeeperNSFRecords -DownloadSampleRecords -FilePath .\my-nsf-batch.json
	Writes a sample batch file to my-nsf-batch.json.

	.EXAMPLE
	PS> Add-KeeperNSFRecords -FilePath .\nsf-records-batch.sample.json

	.EXAMPLE
	PS> Add-KeeperNSFRecords -Json '{"records":[{"title":"Site A","$type":"login","login":"a","password":"secret","login_url":"https://example.com"}]}'

	.EXAMPLE
	PS> Add-KeeperNSFRecords -FilePath .\records.json -DefaultFolderUid "<nsfFolderUid>"

	Example file (same shape as kimport records section; includes login, legacy/general, bankCard,
	databaseCredentials, serverCredentials, sshKeys, address, contact, secureNote, bankAccount):
	{
	  "records": [
	    {
	      "title": "Batch Site A",
	      "$type": "login",
	      "login": "user.a@example.com",
	      "password": "Secret-A-2026!",
	      "login_url": "https://a.example.com",
	      "notes": "Created via NSF batch"
	    },
	    {
	      "title": "Production DB",
	      "$type": "databaseCredentials",
	      "login": "db_user",
	      "password": "Secret-DB-2026!",
	      "custom_fields": {
	        "$host": { "hostName": "192.168.1.10", "port": "1433" },
	        "$databaseType": "sqlServer"
	      }
	    },
	    {
	      "title": "Office",
	      "$type": "address",
	      "custom_fields": {
	        "$address:Work": {
	          "street1": "123 Main Street",
	          "city": "San Jose",
	          "state": "CA",
	          "zip": "95110",
	          "country": "US"
	        }
	      }
	    },
	    {
	      "title": "Legacy Entry",
	      "login": "legacy@example.com",
	      "password": "secret",
	      "notes": "No $type - legacy/general format"
	    }
	  ]
	}

	Use -DownloadSampleRecords to write a full multi-type example file for editing.
#>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'File')]
    Param (
        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [ValidateNotNullOrEmpty()]
        [string] $FilePath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $Json,

        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [switch] $DownloadSampleRecords,

        [Parameter()]
        [string] $DefaultFolderUid
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Not connected to Keeper. Please login first."
        return
    }

    if ($DownloadSampleRecords) {
        if (-not $FilePath) {
            $FilePath = 'nsf-records-batch.sample.json'
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $parentDir = Split-Path -Parent $fullPath
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        $sampleJson = Get-KeeperNSFBatchSampleJson
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($fullPath, $sampleJson, $utf8NoBom)

        Write-Host "Sample NSF batch file written to: $fullPath" -ForegroundColor Green
        Write-Host "Edit the file with your records, then run:"
        Write-Host "    Add-KeeperNSFRecords -FilePath `"$FilePath`""
        if ($DefaultFolderUid) {
            Write-Host "    Add-KeeperNSFRecords -FilePath `"$FilePath`" -DefaultFolderUid `"$DefaultFolderUid`""
        }
        return
    }

    if (-not $FilePath -and -not $Json) {
        Write-Error "FilePath or Json is required when -DownloadSampleRecords is not specified."
        return
    }

    try {
        $importFile = if ($PSCmdlet.ParameterSetName -eq 'File') {
            if (-not (Test-Path -LiteralPath $FilePath)) {
                throw "File not found: $FilePath"
            }
            Read-KeeperNSFImportFile -JsonText (Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8)
        }
        else {
            Read-KeeperNSFImportFile -JsonText $Json
        }

        if (-not $importFile.Records -or $importFile.Records.Length -eq 0) {
            throw "Import file contains no records."
        }

        if ($importFile.SharedFolders -and $importFile.SharedFolders.Length -gt 0) {
            Write-Host "Note: shared_folders in the import file are ignored for NSF batch record create." -ForegroundColor Yellow
        }
    }
    catch {
        Write-Host "Error parsing import payload: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if (-not $PSCmdlet.ShouldProcess("$($importFile.Records.Length) Keeper NSF record(s)", "Create Keeper NSF records")) {
        return
    }

    try {
        Write-Host "Creating $($importFile.Records.Length) Keeper NSF record(s) in batch..."
        $results = $vault.CreateKeeperNSFRecordsFromImport($importFile, $DefaultFolderUid).GetAwaiter().GetResult()

        $ok = @($results | Where-Object { $_.Success })
        $fail = @($results | Where-Object { -not $_.Success })
        Write-Host "Batch complete: $($ok.Count) succeeded, $($fail.Count) failed."
        Write-Host ""

        foreach ($result in $results) {
            if ($result.Success) {
                Write-Host "  [OK]   $($result.Title)  UID: $($result.RecordUid)" -ForegroundColor Green
            }
            else {
                $msg = if ($result.Message) { $result.Message } else { '(no message)' }
                if ([string]$result.Status -match '(?i)duplicate' -or $msg -match '(?i)(already exists|duplicat(?:e|ed))') {
                    Write-Host "Error: $msg"
                }
                else {
                    Write-Host "  [FAIL] $($result.Title)  status=$($result.Status)  $msg" -ForegroundColor Red
                }
            }
        }

        return ,@($results)
    }
    catch {
        $message = getKeeperInnerExceptionMessage -ErrorRecord $_
        if ($message -match '(?i)(already exists|duplicat(?:e|ed))') {
            Write-Host "Error: $message"
        }
        else {
            Write-Host "Error creating records in batch: $message" -ForegroundColor Red
        }
    }
}

New-Alias -Name nsf-records-add -Value Add-KeeperNSFRecords

function Edit-KeeperNSFRecord {
    <#
	.Synopsis
	Updates an existing Keeper NSF record.

	.Description
	Updates the title, type, notes, and/or fields of a Keeper NSF record using the v3 API.
	Accepts a record UID or exact title. Ambiguous titles require a record UID.
	Only specified parameters are changed; others are preserved.

	.Parameter RecordUid
	Record UID or exact title of the record to update.

	.Parameter Title
	New title for the record.

	.Parameter RecordType
	New record type.

	.Parameter Notes
	New notes for the record.

	.Parameter Fields
	Field values to add or update as key=value pairs (e.g. login=newuser password=newpass).
	Use c.<type>.<label>=value (or c.<type>:<label>) for custom fields, f.<type>=value for standard fields only,
	or c.<label>=value to create a text custom field. An empty value clears an existing field.
	In PowerShell, use 'password=$GEN' to generate a random password instead of storing the token literally.

	Complex (object-typed) fields can be supplied with the $JSON:<json> indirection token,
	e.g. updating a `databaseCredentials` record's `host` field:
	  nsf-record-update <UID> -RecordType databaseCredentials 'host=$JSON:{"hostName":"1.2.3.4","port":"1234"}'
	NOTE: single-quote the spec so PowerShell does not parse $JSON: as a drive-qualified variable.

	.Parameter KeyValuePair
	propertyFile (keyValuePairs) pairs for the unnamed group: "KEY=VALUE; KEY2=VALUE2" or $JSON:<json>. Repeatable.
	f.keyValuePairs.NAME=... replaces group NAME and preserves the other groups; an empty value removes it.

	.Parameter KeyValueFile
	Loads a .env, .properties, .json, .yaml, .yml or .toml file as a keyValuePairs group: [NAME=]FILE. Repeatable.

	.Parameter AutoMask
	Move password-like keys into masked password fields. Off by default.

	.Parameter NoAutoMask
	Deprecated, has no effect: keeping password-like keys in the group is the default.

	.Parameter GeneratePassword
	When present, generates a random password via CryptoUtils.GeneratePassword and stores it on the
	'password' field, overriding any explicit password=... value supplied in -Fields.

	.Parameter GeneratePassphrase
	Generate a random passphrase and store it on the 'password' field, overriding any explicit
	password=... value supplied in -Fields. Cannot be used together with -GeneratePassword.
	When used alone, defaults are: 5 words, "-" separator, useCaps=true, useDigits=true.
	Alias: PassphraseRules.

	.Parameter PassphraseRuleValues
	Optional values for passphrase rules. Supplying values alone (without -GeneratePassphrase) also
	triggers passphrase generation.
	Up to 4 values: WordCount,Separator,UseCaps,UseDigits.
	WordCount must be between 5 and 9.
	Allowed separators: '-', '.', '_', '!', '?', ' ' (space).
	Examples:
	  -GeneratePassphrase -PassphraseRuleValues 5,-,true,true
	  -PassphraseRuleValues 7,-,false,false
	  -PassphraseRuleValues "5, ,true,false"
	  -PassphraseRuleValues 5,' ',true,false

	.EXAMPLE
	PS> Edit-KeeperNSFRecord <recordUid> 'f.keyValuePairs.Overrides=PORT=8443; APP_ENV=staging'

	.EXAMPLE
	PS> Edit-KeeperNSFRecord <recordUid> -GeneratePassphrase
	Regenerates the password field on an existing NSF record using default passphrase rules.

	.EXAMPLE
	PS> Edit-KeeperNSFRecord <recordUid> -PassphraseRuleValues 7,-,false,true
	Regenerates the password field with a 7-word passphrase ("-" separator, no caps, digits on).

	.EXAMPLE
	PS> Edit-KeeperNSFRecord <recordUid> -PassphraseRuleValues 6,.,true,false login=newuser
	Updates login and regenerates password with a 6-word "."-separated passphrase (caps on, digits off).
#>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)]
        [string] $RecordUid,

        [Parameter()]
        [string] $Title,

        [Parameter()]
        [string] $RecordType,

        [Parameter()]
        [string] $Notes,

        [Parameter()]
        [switch] $GeneratePassword,

        [Parameter()]
        [Alias('PassphraseRules')]
        [switch] $GeneratePassphrase,

        [Parameter()]
        [AllowEmptyCollection()]
        [string[]] $PassphraseRuleValues,

        [Parameter()]
        [string[]] $KeyValuePair,

        [Parameter()]
        [string[]] $KeyValueFile,

        [Parameter()]
        [switch] $AutoMask,
        [switch] $NoAutoMask,

        [Parameter(ValueFromRemainingArguments = $true)]
        [string[]] $Fields
    )

    $Fields = Get-KeeperNSFFieldSpecsWithPairs -FieldSpecs $Fields -KeyValuePair $KeyValuePair -KeyValueFile $KeyValueFile
    $hasTitle = $PSBoundParameters.ContainsKey('Title')
    $hasType  = $PSBoundParameters.ContainsKey('RecordType')
    $hasNotes = $PSBoundParameters.ContainsKey('Notes')
    $hasFields = $Fields -and $Fields.Count -gt 0
    $generatePassphrase = $GeneratePassphrase.IsPresent -or ($PassphraseRuleValues -and $PassphraseRuleValues.Count -gt 0)

    if ($hasTitle -and [string]::IsNullOrWhiteSpace($Title)) {
        Write-Host "Error: Record title cannot be empty." -ForegroundColor Red
        return
    }

    if ($GeneratePassword.IsPresent -and $generatePassphrase) {
        Write-Host "Error: -GeneratePassword and -GeneratePassphrase cannot be used together." -ForegroundColor Red
        return
    }

    if (-not $hasTitle -and -not $hasType -and -not $hasNotes -and -not $hasFields -and -not $GeneratePassword.IsPresent -and -not $generatePassphrase) {
        Write-Host "Error: At least one of -Title, -RecordType, -Notes, -GeneratePassword, -GeneratePassphrase, or field values must be specified." -ForegroundColor Red
        return
    }

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    } catch {
        Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if ($hasType) {
        [KeeperSecurity.Vault.RecordType]$recordTypeInfo = $null
        if (-not $vault.TryGetRecordTypeByName($RecordType, [ref]$recordTypeInfo)) {
            Write-Host "Error: Record type '$RecordType' not found." -ForegroundColor Red
            return
        }
        if (Test-KeeperRestrictedRecordType -Vault $vault -RecordType $RecordType) {
            Write-Host "Error: Record type '$RecordType' is restricted by your enterprise role policy and cannot be used." -ForegroundColor Red
            return
        }
    }

    [KeeperSecurity.Vault.KeeperNSFRecord]$resolvedRecord = $null
    try {
        $resolvedRecord = resolveKeeperNSFRecord -Identifier $RecordUid -Vault $vault
    }
    catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
        writeAmbiguousNsfError -ErrorRecord $_
        return
    }
    if (-not $resolvedRecord) {
        Write-Host "Error: NSF record '$RecordUid' not found by UID or exact title."
        return
    }
    $RecordUid = [string]$resolvedRecord.RecordUid

    $titleParam = if ($hasTitle) { $Title }      else { [NullString]::Value }
    $typeParam  = if ($hasType)  { $RecordType } else { [NullString]::Value }
    $notesParam = if ($hasNotes) { $Notes }      else { [NullString]::Value }

    $fieldDict = $null
    if ($hasFields -or $GeneratePassword.IsPresent -or $generatePassphrase) {
        $fieldDict = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
        if ($hasFields) {
            try { $parsed = Parse-KeeperNSFFieldSpecs -FieldSpecs $Fields -AutoMask $AutoMask.IsPresent }
            catch [System.ArgumentException] {
                Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
                return
            }
            if ($GeneratePassword.IsPresent -and $parsed.HasGenerateToken) {
                Write-Host "Error: Do not combine -GeneratePassword with password=$script:KdNsfGenerateFieldValueToken." -ForegroundColor Red
                return
            }
            foreach ($key in $parsed.Dictionary.Keys) {
                $fieldDict[$key] = $parsed.Dictionary[$key]
            }
            Merge-KeeperNSFKeyValuePairs -Record $resolvedRecord -Fields $fieldDict
            if ($parsed.ParsedCount -eq 0 -and -not $GeneratePassword.IsPresent -and -not $generatePassphrase) {
                Write-Host "Error: No valid field values were parsed. Use key=value (e.g. login=a12)." -ForegroundColor Red
                return
            }
        }
        $passwordPolicy = if ($GeneratePassword.IsPresent -or $generatePassphrase -or (Test-KeeperGeneratedFieldToken -Fields $fieldDict)) {
            Get-KeeperGeneratedPasswordPolicy -Vault $vault -Url (Get-KeeperPolicyUrl -Fields $fieldDict -Record $resolvedRecord)
        } else { $null }
        if ($GeneratePassword.IsPresent) {
            Remove-KeeperPasswordFields -Fields $fieldDict
            $fieldDict['password'] = New-KeeperGeneratedPassword -Policy $passwordPolicy -Options (New-KeeperPolicyPasswordOptions -Policy $passwordPolicy)
        }
        elseif ($generatePassphrase) {
            Remove-KeeperPasswordFields -Fields $fieldDict
            if (-not (Set-KeeperPassphraseField -FieldDict $fieldDict -PassphraseRuleValues $PassphraseRuleValues -Policy $passwordPolicy)) {
                return
            }
        }
        elseif (-not (Resolve-KeeperGeneratedFieldValues -Fields $fieldDict -Policy $passwordPolicy)) { return }
    }

    try {
        [void]$vault.UpdateKeeperNSFRecord($RecordUid, $titleParam, $typeParam, $notesParam, $fieldDict).GetAwaiter().GetResult()
        Write-Host "Record '$RecordUid' updated successfully." -ForegroundColor Green
    }
    catch {
        Write-Host "Error updating record: $($_.Exception.Message)" -ForegroundColor Red
    }
}

New-Alias -Name nsf-record-update -Value Edit-KeeperNSFRecord

function Edit-KeeperNSFRecords {
    <#
	.Synopsis
	Updates multiple Keeper NSF records in a single batch API call.

	.Description
	Uses vault/records/v3/update batching (up to 1000 records per request; larger sets are chunked automatically).
	Accepts the same JSON record payload as Import-KeeperVault (kimport) / Export-KeeperVault / Add-KeeperNSFRecords.
	Each record must include uid. Only provided title, $type, notes, login/password/login_url, and custom_fields are updated.

	.Parameter FilePath
	Path to a UTF-8 JSON import file.

	.Parameter Json
	Inline JSON string (same schema as -FilePath).

	.Parameter DownloadSampleRecords
	Writes a sample batch update JSON file to disk and exits without updating records.
	Requires an authenticated Keeper session. Replace the placeholder UIDs, then run
	Edit-KeeperNSFRecords -FilePath.

	.EXAMPLE
	PS> Edit-KeeperNSFRecords -DownloadSampleRecords
	Writes nsf-records-update-batch.sample.json in the current directory.

	.EXAMPLE
	PS> Edit-KeeperNSFRecords -FilePath .\nsf-records-update-batch.sample.json

	.EXAMPLE
	PS> Edit-KeeperNSFRecords -Json '{"records":[{"uid":"<recordUid>","title":"Renamed","login":"a","password":"secret"}]}'
#>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'File')]
    Param (
        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [ValidateNotNullOrEmpty()]
        [string] $FilePath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $Json,

        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [switch] $DownloadSampleRecords
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Not connected to Keeper. Please login first."
        return
    }

    if ($DownloadSampleRecords) {
        if (-not $FilePath) {
            $FilePath = 'nsf-records-update-batch.sample.json'
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $parentDir = Split-Path -Parent $fullPath
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        $sampleJson = Get-KeeperNSFBatchUpdateSampleJson
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($fullPath, $sampleJson, $utf8NoBom)

        Write-Host "Sample NSF batch update file written to: $fullPath" -ForegroundColor Green
        Write-Host "Replace REPLACE_WITH_EXISTING_RECORD_UID_* values, edit fields, then run:"
        Write-Host "    Edit-KeeperNSFRecords -FilePath `"$FilePath`""
        return
    }

    if (-not $FilePath -and -not $Json) {
        Write-Error "FilePath or Json is required when -DownloadSampleRecords is not specified."
        return
    }

    try {
        $importFile = if ($PSCmdlet.ParameterSetName -eq 'File') {
            if (-not (Test-Path -LiteralPath $FilePath)) {
                throw "File not found: $FilePath"
            }
            Read-KeeperNSFImportFile -JsonText (Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8)
        }
        else {
            Read-KeeperNSFImportFile -JsonText $Json
        }

        if (-not $importFile.Records -or $importFile.Records.Length -eq 0) {
            throw "Import file contains no records."
        }

        if ($importFile.SharedFolders -and $importFile.SharedFolders.Length -gt 0) {
            Write-Host "Note: shared_folders in the import file are ignored for NSF batch record update." -ForegroundColor Yellow
        }
    }
    catch {
        Write-Host "Error parsing import payload: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if (-not $PSCmdlet.ShouldProcess("$($importFile.Records.Length) Keeper NSF record(s)", "Update Keeper NSF records")) {
        return
    }

    try {
        Write-Host "Updating $($importFile.Records.Length) Keeper NSF record(s) in batch..."
        $results = $vault.UpdateKeeperNSFRecordsFromImport($importFile).GetAwaiter().GetResult()

        $ok = @($results | Where-Object { $_.Success })
        $fail = @($results | Where-Object { -not $_.Success })
        Write-Host "Batch complete: $($ok.Count) succeeded, $($fail.Count) failed."
        Write-Host ""

        foreach ($result in $results) {
            if ($result.Success) {
                Write-Host "  [OK]   $($result.Title)  UID: $($result.RecordUid)" -ForegroundColor Green
            }
            else {
                $msg = if ($result.Message) { $result.Message } else { '(no message)' }
                Write-Host "  [FAIL] $($result.Title)  UID: $($result.RecordUid)  status=$($result.Status)  $msg" -ForegroundColor Red
            }
        }

        return ,@($results)
    }
    catch {
        Write-Host "Error updating records in batch: $($_.Exception.Message)" -ForegroundColor Red
    }
}

New-Alias -Name nsf-records-update -Value Edit-KeeperNSFRecords


function Set-KeeperNSFRecordAccess {
    <#
	.Synopsis
	Grant or revoke user access to a Keeper NSF record.

	.Description
	Shares or unshares a Keeper NSF record with a user using the v3 API.
	Accepts a record UID or exact record title. Ambiguous titles require a record UID.
	When granting, encrypts and sends the record key to the recipient.

	.Parameter RecordUid
	Record UID or exact title of the record to share/unshare.

	.Parameter Action
	Action to perform: 'grant' (default) or 'revoke'.

	.Parameter Email
	One or more user email addresses to grant/revoke access.

	.Parameter Role
	Access role required for grant: viewer, share-manager, content-manager,
	content-share-manager, full-manager.

	.Parameter ExpireIn
	Optional. Share expiration period from now (e.g. 30d, 6mo, 1y, 24h, 30mi), integer minutes,
	or a TimeSpan. Same as Grant-KeeperRecordAccess.

	.Parameter ExpireAt
	Optional. Absolute share expiration as ISO datetime (e.g. 2027-01-01T00:00:00Z).

	.Parameter Force
	Skip confirmation before revoking access.

	.Parameter DryRun
	Preview each record and recipient without changing access.

	.Parameter Recursive
	Use a folder path or UID and include records in its subfolders.

	.Parameter ContactsOnly
	Reject recipients that are not known share contacts.

	.Parameter RotateOnExpiration
	Rotate an eligible pamUser password when its future grant expires.

	.EXAMPLE
	PS> Set-KeeperNSFRecordAccess -Record <record UID> -User user@example.com -Role viewer -DryRun

	.EXAMPLE
	PS> Set-KeeperNSFRecordAccess -Record 'Parent/Child' -User user@example.com -Role content-manager -Recursive -ExpireIn 30d
#>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "")]
    Param (
        [Alias('Record')]
        [Parameter(Position = 0, Mandatory = $true)]
        [string] $RecordUid,

        [Parameter()]
        [ValidateSet('grant', 'revoke')]
        [string] $Action = 'grant',

        [Alias('User')]
        [Parameter(Mandatory = $true)]
        [string[]] $Email,

        [Parameter()]
        [ValidateSet('viewer', 'share-manager', 'content-manager', 'content-share-manager', 'full-manager')]
        [string] $Role,

        [Parameter()]
        [switch] $DryRun,

        [Alias('R')]
        [Parameter()]
        [switch] $Recursive,

        [Parameter()]
        [switch] $ContactsOnly,

        [Alias('roe', 'rotate-on-expiration')]
        [Parameter()]
        [switch] $RotateOnExpiration,

        [Alias('expire-in')]
        [Parameter()]
        [System.Object] $ExpireIn,

        [Alias('expire-at')]
        [Parameter()]
        [string] $ExpireAt,

        [Alias('f')]
        [Parameter()]
        [switch] $Force
    )

    $normalizedEmails = @()
    foreach ($user in $Email) {
        $address = if ($null -ne $user) { $user.Trim() } else { '' }
        try {
            if (-not $address -or
                ([System.Net.Mail.MailAddress]::new($address)).Address -ine $address) {
                throw 'Invalid email address'
            }
        } catch {
            Write-Host "Error: Invalid recipient email '$user'." -ForegroundColor Red
            return
        }
        $normalizedEmails += $address
    }
    $Email = $normalizedEmails

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    } catch {
        Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
        return
    }
    if ($Action -eq 'grant' -and -not $Role) {
        Write-Host 'Error: -Role is required for grant.' -ForegroundColor Red
        return
    }
    if ($PSBoundParameters.ContainsKey('ExpireAt') -and $PSBoundParameters.ContainsKey('ExpireIn')) {
        Write-Host 'Error: -ExpireAt and -ExpireIn cannot be used together.' -ForegroundColor Red
        return
    }

    [KeeperSecurity.Vault.KeeperNSFRecord]$tmpRecord = $null
    $recordUids = @()
    if ($Recursive.IsPresent) {
        try { $folderNode = Resolve-KeeperNSFFolderReference -Identifier $RecordUid -Vault $vault }
        catch [KeeperSecurity.Vault.AmbiguousFolderException] {
            Write-Host "Folder '$RecordUid' is ambiguous. Pass the folder UID." -ForegroundColor Red
            return
        }
        if (-not $folderNode) {
            Write-Host 'Error: -Recursive requires an NSF folder path or UID.' -ForegroundColor Red
            return
        }
        $recordUids = @(Get-KeeperNSFRecordUidsInFolder -FolderUid $folderNode.FolderUid -Vault $vault -Recursive)
    }
    else {
        try {
            $tmpRecord = resolveKeeperNSFRecord -Identifier $RecordUid -Vault $vault
        }
        catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
            writeAmbiguousNsfError -ErrorRecord $_
            return
        }
        if (-not $tmpRecord) {
            Write-Host "Error: NSF record '$RecordUid' not found by UID or exact title."
            return
        }
        $recordUids = @([string]$tmpRecord.RecordUid)
    }
    if ($recordUids.Count -eq 0) {
        Write-Host 'No records found in the specified folder.'
        return
    }


    $shareOptions = $null
    $expirationIsNever = ($ExpireAt -is [string] -and $ExpireAt -eq 'never') -or
        ($ExpireIn -is [string] -and $ExpireIn -eq 'never')
    if ($Action -eq 'grant' -and -not $expirationIsNever -and
        ($PSBoundParameters.ContainsKey('ExpireIn') -or $PSBoundParameters.ContainsKey('ExpireAt'))) {
        try {
            $expirationDto = Get-ExpirationDate -ExpireIn $ExpireIn -ExpireAt $ExpireAt
        }
        catch {
            Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
            return
        }
        if (-not $expirationDto -or $expirationDto -le [DateTimeOffset]::UtcNow) {
            Write-Host 'Error: Share expiration must be in the future.' -ForegroundColor Red
            return
        }
        $shareOptions = New-Object KeeperSecurity.Vault.SharedFolderRecordOptions
        $shareOptions.Expiration = $expirationDto
    }
    if ($RotateOnExpiration.IsPresent) {
        if ($Action -ne 'grant' -or -not $shareOptions -or $shareOptions.Expiration -le [DateTimeOffset]::UtcNow) {
            Write-Host 'Error: -RotateOnExpiration requires grant and a future expiration.' -ForegroundColor Red
            return
        }
        foreach ($uid in $recordUids) {
            [KeeperSecurity.Vault.KeeperNSFRecord]$rotationRecord = $null
            if (-not $vault.TryGetKeeperNSFRecord($uid, [ref]$rotationRecord) -or
                $rotationRecord.Type -ne 'pamUser' -or
                -not [KeeperSecurity.Vault.VaultShareExpirationExtensions]::RecordHasRotationConfigured($vault, $uid)) {
                Write-Host "Error: -RotateOnExpiration requires a pamUser record with rotation configured: $uid" -ForegroundColor Red
                return
            }
        }
        $shareOptions.RotateOnExpiration = $true
    }

    if ($ContactsOnly.IsPresent -and $Action -eq 'grant') {
        try {
            $shareTargets = $vault.Auth.ExecuteAuthRest('vault/get_share_objects', (New-Object Records.GetShareObjectsRequest), [Records.GetShareObjectsResponse]).GetAwaiter().GetResult()
            $knownEmails = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($targetList in @($shareTargets.ShareRelationships, $shareTargets.ShareFamilyUsers, $shareTargets.ShareEnterpriseUsers, $shareTargets.ShareMCEnterpriseUsers)) {
                foreach ($target in $targetList) {
                    if ($target.Username) { [void]$knownEmails.Add($target.Username.Trim()) }
                }
            }
            foreach ($user in $Email) {
                if (-not $knownEmails.Contains($user)) { Write-Host "Error: '$user' is not a known share contact." -ForegroundColor Red; return }
            }
        } catch { Write-Host "Error checking contacts: $($_.Exception.Message)" -ForegroundColor Red; return }
    }

    if ($DryRun.IsPresent) {
        foreach ($uid in $recordUids) { foreach ($user in $Email) { Write-Host "[dry-run] $Action record $uid for $user" } }
        return
    }

    if ($Action -eq 'revoke' -and -not $Force.IsPresent) {
        $confirmation = Read-Host "Are you sure you want to revoke access to $($recordUids.Count) record(s) from $($Email.Count) user(s)? (yes/No)"
        if ($confirmation -notmatch '^(y|yes)$') {
            Write-Host "Revoke operation cancelled"
            return
        }
    }

    foreach ($uid in $recordUids) {
        foreach ($user in $Email) {
            try {
                if ($Action -eq 'grant') {
                    [void]$vault.ShareKeeperNSFRecord($uid, $user, $Role, $shareOptions).GetAwaiter().GetResult()
                    $expireMsg = if ($shareOptions -and $shareOptions.Expiration) {
                        " (expires $($shareOptions.Expiration.LocalDateTime.ToString('g')))"
                    } else { '' }
                    Write-Host "Granted '$Role' access to '$user' on record '$uid'$expireMsg." -ForegroundColor Green
                }
                else {
                    [void]$vault.UnshareKeeperNSFRecord($uid, $user).GetAwaiter().GetResult()
                    Write-Host "Revoked access for '$user' from record '$uid'." -ForegroundColor Green
                }
            }
            catch {
                $message = Get-KeeperExceptionMessage -Exception $_.Exception
                if ($message -eq 'Denying inherited team access on a record is not yet supported.') {
                    Write-Error -Message "Record '$uid', recipient '$user': $message"
                }
                else {
                    [void](Write-KeeperShareFailure -Exception $_.Exception -Context "Error ${Action}ing access for '$user' on record '$uid'")
                }
            }
        }
    }
}

New-Alias -Name nsf-share-record -Value Set-KeeperNSFRecordAccess

function Share-KeeperNSFRecords {
    <#
	.Synopsis
	Batch-share Keeper NSF records (grant access) in chunks of up to 1000 shares per API request.

	.Description
	Uses vault/records/v3/share batching. Independent of Set-KeeperNSFRecordAccess / nsf-share-record.
	Accepts JSON with a "shares" array. Each item: uid (or record_uid), email, optional role (default viewer),
	optional expire_in (e.g. 30d) or expire_at (ISO datetime).

	.Parameter FilePath
	Path to a UTF-8 JSON share file.

	.Parameter Json
	Inline JSON string (same schema as -FilePath).

	.Parameter DownloadSampleShares
	Writes a sample batch share JSON file and exits without sharing.

	.EXAMPLE
	PS> Share-KeeperNSFRecords -DownloadSampleShares

	.EXAMPLE
	PS> Share-KeeperNSFRecords -DownloadSampleShares -FilePath .\my-nsf-share-batch.json

	.EXAMPLE
	PS> Share-KeeperNSFRecords -FilePath .\nsf-records-share-batch.sample.json
#>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'File')]
    Param(
        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [ValidateNotNullOrEmpty()]
        [string] $FilePath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $Json,

        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [switch] $DownloadSampleShares
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Not connected to Keeper. Please login first."
        return
    }

    if ($DownloadSampleShares) {
        if (-not $FilePath) {
            $FilePath = 'nsf-records-share-batch.sample.json'
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $parentDir = Split-Path -Parent $fullPath
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        $sampleJson = Get-KeeperNSFShareBatchSampleJson
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($fullPath, $sampleJson, $utf8NoBom)

        Write-Host "Sample NSF share batch file written to: $fullPath" -ForegroundColor Green
        Write-Host "Edit the file with record UIDs and emails, then run:"
        Write-Host "    Share-KeeperNSFRecords -FilePath `"$FilePath`""
        return
    }

    if (-not $FilePath -and -not $Json) {
        Write-Error "FilePath or Json is required when -DownloadSampleShares is not specified."
        return
    }

    try {
        $jsonText = if ($PSCmdlet.ParameterSetName -eq 'File') {
            if (-not (Test-Path -LiteralPath $FilePath)) {
                throw "File not found: $FilePath"
            }
            Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8
        }
        else {
            $Json
        }

        $shareRequests = ConvertTo-KeeperNSFShareRequests -JsonText $jsonText
        if (-not $shareRequests -or $shareRequests.Count -eq 0) {
            throw "Share file contains no shares."
        }

        # Ensure a typed IList so PowerShell does not pass Object[] into ShareKeeperNSFRecords.
        if ($shareRequests -isnot [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordShareRequest]]) {
            $typed = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordShareRequest]'
            foreach ($item in @($shareRequests)) {
                if ($item -is [KeeperSecurity.Vault.KeeperNSFRecordShareRequest]) {
                    $typed.Add($item) | Out-Null
                }
            }
            $shareRequests = $typed
        }
    }
    catch {
        Write-Host "Error parsing share payload: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if (-not $PSCmdlet.ShouldProcess("$($shareRequests.Count) Keeper NSF record share(s)", "Share Keeper NSF records")) {
        return
    }

    try {
        Write-Host "Sharing $($shareRequests.Count) Keeper NSF record access(es) in batch..."
        $shareList = [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordShareRequest]]$shareRequests
        $results = $vault.ShareKeeperNSFRecords($shareList).GetAwaiter().GetResult()

        $ok = @($results | Where-Object { $_.Success })
        $fail = @($results | Where-Object { -not $_.Success })
        Write-Host "Batch complete: $($ok.Count) succeeded, $($fail.Count) failed."
        Write-Host ""

        foreach ($result in $results) {
            if ($result.Success) {
                Write-Host "  [OK]   $($result.RecordUid) -> $($result.UserEmail) ($($result.Role))" -ForegroundColor Green
            }
            else {
                $msg = if ($result.Message) { $result.Message } else { '(no message)' }
                if ([string]$result.Status -eq 'duplicate') {
                    Write-Host "Error: $msg"
                }
                else {
                    Write-Host "  [FAIL] $($result.RecordUid) -> $($result.UserEmail)  status=$($result.Status)  $msg" -ForegroundColor Red
                }
            }
        }

        return ,@($results)
    }
    catch {
        Write-Host "Error sharing records in batch: $($_.Exception.Message)" -ForegroundColor Red
    }
}

New-Alias -Name nsf-share-records -Value Share-KeeperNSFRecords

# Parse batch share JSON into KeeperNSFRecordShareRequest objects.
function Script:ConvertTo-KeeperNSFShareRequests {
    Param(
        [Parameter(Mandatory = $true)]
        [string] $JsonText
    )

    $parsed = $JsonText | ConvertFrom-Json -ErrorAction Stop
    $items = @()
    if ($null -ne $parsed.shares) {
        $items = @($parsed.shares)
    }
    elseif ($parsed -is [System.Array]) {
        $items = @($parsed)
    }
    else {
        throw "JSON must contain a 'shares' array (or be a root array of share objects)."
    }

    $list = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordShareRequest]'
    $validRoles = @('viewer', 'share-manager', 'content-manager', 'content-share-manager', 'full-manager')
    $index = 0
    foreach ($item in $items) {
        $uid = $null
        if ($item.uid) { $uid = [string]$item.uid }
        elseif ($item.record_uid) { $uid = [string]$item.record_uid }
        elseif ($item.RecordUid) { $uid = [string]$item.RecordUid }

        $email = $null
        if ($item.email) { $email = [string]$item.email }
        elseif ($item.user_email) { $email = [string]$item.user_email }
        elseif ($item.UserEmail) { $email = [string]$item.UserEmail }

        if ([string]::IsNullOrWhiteSpace($uid)) {
            throw "Share item at index $index is missing required 'uid' (or record_uid)."
        }
        if ([string]::IsNullOrWhiteSpace($email)) {
            throw "Share item at index $index is missing required 'email' (or user_email)."
        }

        $role = 'viewer'
        if ($item.role) { $role = [string]$item.role }
        $roleNormalized = $role.Trim().ToLowerInvariant()
        if ($validRoles -notcontains $roleNormalized) {
            throw "Invalid role '$role' at share index $index. Valid roles: $($validRoles -join ', ')."
        }

        $req = New-Object KeeperSecurity.Vault.KeeperNSFRecordShareRequest
        $req.RecordUid = $uid.Trim()
        $req.UserEmail = $email.Trim()
        $req.Role = $roleNormalized

        $expireIn = $null
        if ($item.expire_in) { $expireIn = $item.expire_in }
        elseif ($item.ExpireIn) { $expireIn = $item.ExpireIn }

        $expireAt = $null
        if ($item.expire_at) { $expireAt = [string]$item.expire_at }
        elseif ($item.ExpireAt) { $expireAt = [string]$item.ExpireAt }

        if ($expireIn -or $expireAt) {
            $expirationDto = Get-ExpirationDate -ExpireIn $expireIn -ExpireAt $expireAt
            $shareOptions = New-Object KeeperSecurity.Vault.SharedFolderRecordOptions
            $shareOptions.Expiration = $expirationDto
            $req.Options = $shareOptions
        }

        $list.Add($req) | Out-Null
        $index++
    }

    # Leading comma prevents PowerShell from unrolling the List into Object[].
    return ,$list
}

function Unshare-KeeperNSFRecords {
    <#
	.Synopsis
	Batch-unshare Keeper NSF records (revoke access) in chunks of up to 1000 per API request.

	.Description
	Uses vault/records/v3/share revokeSharingPermissions (and deny for inherited access).
	Independent of Set-KeeperNSFRecordAccess / nsf-share-record.
	Accepts JSON with an "unshares" array. Each item: uid (or record_uid), email.

	.Parameter FilePath
	Path to a UTF-8 JSON unshare file.

	.Parameter Json
	Inline JSON string (same schema as -FilePath).

	.Parameter DownloadSampleUnshares
	Writes a sample batch unshare JSON file and exits without unsharing.

	.EXAMPLE
	PS> Unshare-KeeperNSFRecords -DownloadSampleUnshares

	.EXAMPLE
	PS> Unshare-KeeperNSFRecords -DownloadSampleUnshares -FilePath .\my-nsf-unshare-batch.json

	.EXAMPLE
	PS> Unshare-KeeperNSFRecords -FilePath .\nsf-records-unshare-batch.sample.json
#>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'File')]
    Param(
        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [ValidateNotNullOrEmpty()]
        [string] $FilePath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $Json,

        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [switch] $DownloadSampleUnshares
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Not connected to Keeper. Please login first."
        return
    }

    if ($DownloadSampleUnshares) {
        if (-not $FilePath) {
            $FilePath = 'nsf-records-unshare-batch.sample.json'
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $parentDir = Split-Path -Parent $fullPath
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        $sampleJson = Get-KeeperNSFUnshareBatchSampleJson
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($fullPath, $sampleJson, $utf8NoBom)

        Write-Host "Sample NSF unshare batch file written to: $fullPath" -ForegroundColor Green
        Write-Host "Edit the file with record UIDs and emails, then run:"
        Write-Host "    Unshare-KeeperNSFRecords -FilePath `"$FilePath`""
        return
    }

    if (-not $FilePath -and -not $Json) {
        Write-Error "FilePath or Json is required when -DownloadSampleUnshares is not specified."
        return
    }

    try {
        $jsonText = if ($PSCmdlet.ParameterSetName -eq 'File') {
            if (-not (Test-Path -LiteralPath $FilePath)) {
                throw "File not found: $FilePath"
            }
            Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8
        }
        else {
            $Json
        }

        $unshareRequests = ConvertTo-KeeperNSFUnshareRequests -JsonText $jsonText
        if (-not $unshareRequests -or $unshareRequests.Count -eq 0) {
            throw "Unshare file contains no unshares."
        }

        if ($unshareRequests -isnot [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordUnshareRequest]]) {
            $typed = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordUnshareRequest]'
            foreach ($item in @($unshareRequests)) {
                if ($item -is [KeeperSecurity.Vault.KeeperNSFRecordUnshareRequest]) {
                    $typed.Add($item) | Out-Null
                }
            }
            $unshareRequests = $typed
        }
    }
    catch {
        Write-Host "Error parsing unshare payload: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if (-not $PSCmdlet.ShouldProcess("$($unshareRequests.Count) Keeper NSF record unshare(s)", "Unshare Keeper NSF records")) {
        return
    }

    try {
        Write-Host "Revoking $($unshareRequests.Count) Keeper NSF record access(es) in batch..."
        $unshareList = [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordUnshareRequest]]$unshareRequests
        $results = $vault.UnshareKeeperNSFRecords($unshareList).GetAwaiter().GetResult()

        $ok = @($results | Where-Object { $_.Success })
        $fail = @($results | Where-Object { -not $_.Success })
        Write-Host "Batch complete: $($ok.Count) succeeded, $($fail.Count) failed."
        Write-Host ""

        foreach ($result in $results) {
            if ($result.Success) {
                Write-Host "  [OK]   $($result.RecordUid) -> $($result.UserEmail)" -ForegroundColor Green
            }
            else {
                $msg = if ($result.Message) { $result.Message } else { '(no message)' }
                if ([string]$result.Status -eq 'duplicate') {
                    Write-Host "Error: $msg"
                }
                else {
                    Write-Host "  [FAIL] $($result.RecordUid) -> $($result.UserEmail)  status=$($result.Status)  $msg" -ForegroundColor Red
                }
            }
        }

        return ,@($results)
    }
    catch {
        Write-Host "Error unsharing records in batch: $($_.Exception.Message)" -ForegroundColor Red
    }
}

New-Alias -Name nsf-unshare-records -Value Unshare-KeeperNSFRecords

# Parse batch unshare JSON into KeeperNSFRecordUnshareRequest objects.
function Script:ConvertTo-KeeperNSFUnshareRequests {
    Param(
        [Parameter(Mandatory = $true)]
        [string] $JsonText
    )

    $parsed = $JsonText | ConvertFrom-Json -ErrorAction Stop
    $items = @()
    if ($null -ne $parsed.unshares) {
        $items = @($parsed.unshares)
    }
    elseif ($null -ne $parsed.shares) {
        # Allow reuse of share-batch JSON (uid/email only; role ignored).
        $items = @($parsed.shares)
    }
    elseif ($parsed -is [System.Array]) {
        $items = @($parsed)
    }
    else {
        throw "JSON must contain an 'unshares' array (or be a root array of unshare objects)."
    }

    $list = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordUnshareRequest]'
    $index = 0
    foreach ($item in $items) {
        $uid = $null
        if ($item.uid) { $uid = [string]$item.uid }
        elseif ($item.record_uid) { $uid = [string]$item.record_uid }
        elseif ($item.RecordUid) { $uid = [string]$item.RecordUid }

        $email = $null
        if ($item.email) { $email = [string]$item.email }
        elseif ($item.user_email) { $email = [string]$item.user_email }
        elseif ($item.UserEmail) { $email = [string]$item.UserEmail }

        if ([string]::IsNullOrWhiteSpace($uid)) {
            throw "Unshare item at index $index is missing required 'uid' (or record_uid)."
        }
        if ([string]::IsNullOrWhiteSpace($email)) {
            throw "Unshare item at index $index is missing required 'email' (or user_email)."
        }

        $req = New-Object KeeperSecurity.Vault.KeeperNSFRecordUnshareRequest
        $req.RecordUid = $uid.Trim()
        $req.UserEmail = $email.Trim()
        $list.Add($req) | Out-Null
        $index++
    }

    return ,$list
}

# Parse batch record-remove JSON into removal specs (uid, folder, operation).
function Script:ConvertTo-KeeperNSFRemovalSpecs {
    Param(
        [Parameter(Mandatory = $true)]
        [string] $JsonText
    )

    $parsed = $JsonText | ConvertFrom-Json -ErrorAction Stop
    $items = @()
    if ($null -ne $parsed.removals) {
        $items = @($parsed.removals)
    }
    elseif ($null -ne $parsed.records) {
        $items = @($parsed.records)
    }
    elseif ($parsed -is [System.Array]) {
        $items = @($parsed)
    }
    else {
        throw "JSON must contain a 'removals' array (or be a root array of removal objects)."
    }

    $list = New-Object 'System.Collections.Generic.List[pscustomobject]'
    foreach ($item in $items) {
        $uid = $null
        if ($item.uid) { $uid = [string]$item.uid }
        elseif ($item.record_uid) { $uid = [string]$item.record_uid }
        elseif ($item.RecordUid) { $uid = [string]$item.RecordUid }

        if ([string]::IsNullOrWhiteSpace($uid)) {
            throw "Each removal item must include uid (or record_uid)."
        }

        $folder = $null
        if ($item.folder) { $folder = [string]$item.folder }
        elseif ($item.folder_uid) { $folder = [string]$item.folder_uid }
        elseif ($item.FolderUid) { $folder = [string]$item.FolderUid }

        $operation = 'owner-trash'
        if ($item.operation) { $operation = [string]$item.operation }
        elseif ($item.Operation) { $operation = [string]$item.Operation }

        $operation = $operation.Trim().ToLowerInvariant()
        if ($operation -notin @('owner-trash', 'folder-trash', 'unlink')) {
            throw "Invalid operation '$operation' for uid '$uid'. Use owner-trash, folder-trash, or unlink."
        }

        $list.Add([pscustomobject]@{
                RecordUid = $uid
                Folder    = $folder
                Operation = $operation
            }) | Out-Null
    }

    return ,$list
}

#    Before: function Link-KeeperNSFRecord
# -----------------------------------------------------------------------------


function Set-KeeperNSFRecordPermission {
    <#
	.Synopsis
	Bulk grant or revoke record-level sharing permissions for records in a Keeper NSF folder.

	.Description
	Modifies sharing permissions on all records within a Keeper NSF folder using the v3 API.
	Fetches current access permissions, computes required changes, displays a plan, and
	executes the changes after confirmation.

	.Parameter FolderUid
	Folder UID or name containing the records. If omitted, operates on root-level records.

	.Parameter Action
	Action to perform: 'grant' or 'revoke'.

	.Parameter Role
	Access role: viewer, share-manager, content-manager, content-share-manager, full-manager.
	Required for grant action. For revoke, if specified, only revokes users with that role.

	.Parameter Recursive
	If specified, includes records in subfolders.

	.Parameter Force
	Skip confirmation prompt.

	.Parameter DryRun
	Show what would change without making modifications.
#>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "")]
    Param (
        [Parameter(Position = 0)]
        [string] $FolderUid,

        [Parameter(Mandatory = $true)]
        [ValidateSet('grant', 'revoke')]
        [string] $Action,

        [Parameter()]
        [ValidateSet('viewer', 'share-manager', 'content-manager', 'content-share-manager', 'full-manager')]
        [string] $Role,

        [Parameter()]
        [switch] $Recursive,

        [Parameter()]
        [switch] $Force,

        [Parameter()]
        [switch] $DryRun
    )

    if ($Action -eq 'grant' -and -not $Role) {
        Write-Host "Error: -Role is required for grant action." -ForegroundColor Red
        return
    }

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    } catch {
        Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if ($FolderUid) {
        try {
            $resolvedFolder = resolveKeeperNSFFolder -Identifier $FolderUid -Vault $vault
        }
        catch [KeeperSecurity.Vault.AmbiguousFolderException] {
            writeAmbiguousNsfError -ErrorRecord $_
            return
        }
        if ($resolvedFolder) {
            $FolderUid = $resolvedFolder.FolderUid
        }
    }

    $folderDisplay = if ($FolderUid) { $FolderUid } else { 'root' }
    $roleLabel = if ($Role) { "'$Role'" } else { 'all' }
    $scopeLabel = if ($Recursive.IsPresent) { 'recursively' } else { 'only' }
    Write-Host ""
    Write-Host "Request to $($Action.ToUpper()) $roleLabel permission(s) in '$folderDisplay' folder $scopeLabel" -ForegroundColor Cyan

    try {
        $permResult = $vault.UpdateKeeperNSFRecordPermissions($FolderUid, $Action, $Role, $Recursive.IsPresent, $true).GetAwaiter().GetResult()
    }
    catch {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    $hasChanges = ($permResult.Grants.Count -gt 0) -or ($permResult.Revokes.Count -gt 0) -or ($permResult.Denies.Count -gt 0)

    if ($permResult.Skipped.Count -gt 0) {
        Write-Host ""
        Write-Host "  SKIPPED ($($permResult.Skipped.Count)):" -ForegroundColor Yellow
        foreach ($s in $permResult.Skipped) {
            $email = if ($s.Email) { $s.Email } else { '-' }
            $curRole = if ($s.CurrentRole) { $s.CurrentRole } else { '-' }
            Write-Host "    $($s.RecordUid)  $email  [$curRole]  $($s.Message)"
        }
    }

    if ($permResult.Grants.Count -gt 0) {
        Write-Host ""
        Write-Host "  PLANNED GRANTS ($($permResult.Grants.Count)):" -ForegroundColor Green
        foreach ($g in $permResult.Grants) {
            $inherited = if ($g.ChangeType -eq 'create') { ' (inherited override)' } else { '' }
            Write-Host "    $($g.RecordUid)  $($g.Email)  $($g.CurrentRole) -> $($g.NewRole)$inherited"
        }
    }

    if ($permResult.Revokes.Count -gt 0) {
        Write-Host ""
        Write-Host "  PLANNED REVOKES ($($permResult.Revokes.Count)):" -ForegroundColor Red
        foreach ($r in $permResult.Revokes) {
            Write-Host "    $($r.RecordUid)  $($r.Email)  [$($r.CurrentRole)]"
        }
    }

    if ($permResult.Denies.Count -gt 0) {
        Write-Host ""
        Write-Host "  PLANNED DENIES ($($permResult.Denies.Count)):" -ForegroundColor Magenta
        foreach ($d in $permResult.Denies) {
            $inherited = if ($d.ChangeType -eq 'deny') { ' (inherited override)' } else { '' }
            Write-Host "    $($d.RecordUid)  $($d.Email)  [$($d.CurrentRole)]$inherited"
        }
    }

    if (-not $hasChanges -and $permResult.Skipped.Count -eq 0) {
        Write-Host "No permission changes are needed." -ForegroundColor DarkYellow
        return
    }

    if ($DryRun.IsPresent) {
        Write-Host ""
        Write-Host "[Dry-run mode - no changes were made]" -ForegroundColor Yellow
        $planTotal = $permResult.Grants.Count + $permResult.Revokes.Count + $permResult.Denies.Count
        Write-Host "Summary: $planTotal planned, $($permResult.Skipped.Count) skipped" -ForegroundColor Cyan
        return
    }

    if (-not $hasChanges) {
        Write-Host ""
        Write-Host "Summary: 0 changes, $($permResult.Skipped.Count) skipped" -ForegroundColor Cyan
        return
    }

    if (-not $Force) {
        $confirmation = Read-Host "Are you sure you want to apply the above changes? (yes/No)"
        if ($confirmation -notmatch '^(y|yes)$') {
            Write-Host "Update operation cancelled"
            return
        }
    }

    try {
        $permResult = $vault.UpdateKeeperNSFRecordPermissions($FolderUid, $Action, $Role, $Recursive.IsPresent, $false).GetAwaiter().GetResult()
    }
    catch {
        Write-Host "Error executing changes: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if ($permResult.Grants.Count -gt 0) {
        Write-Host ""
        Write-Host "  GRANT ($($permResult.Grants.Count)):" -ForegroundColor Green
        foreach ($g in $permResult.Grants) {
            $statusIcon = if ($g.Success) { '[OK]' } else { '[FAIL]' }
            $statusColor = if ($g.Success) { 'Green' } else { 'Red' }
            $inherited = if ($g.ChangeType -eq 'create') { ' (inherited override)' } else { '' }
            Write-Host "    $statusIcon $($g.RecordUid)  $($g.Email)  $($g.CurrentRole) -> $($g.NewRole)$inherited" -ForegroundColor $statusColor
            if (-not $g.Success -and $g.Message) {
                Write-Host "         Error: $($g.Message)" -ForegroundColor Red
            }
        }
    }

    if ($permResult.Revokes.Count -gt 0) {
        Write-Host ""
        Write-Host "  REVOKE ($($permResult.Revokes.Count)):" -ForegroundColor Red
        foreach ($r in $permResult.Revokes) {
            $statusIcon = if ($r.Success) { '[OK]' } else { '[FAIL]' }
            $statusColor = if ($r.Success) { 'Green' } else { 'Red' }
            Write-Host "    $statusIcon $($r.RecordUid)  $($r.Email)  [$($r.CurrentRole)]" -ForegroundColor $statusColor
            if (-not $r.Success -and $r.Message) {
                Write-Host "         Error: $($r.Message)" -ForegroundColor Red
            }
        }
    }

    if ($permResult.Denies.Count -gt 0) {
        Write-Host ""
        Write-Host "  DENY ($($permResult.Denies.Count)):" -ForegroundColor Magenta
        foreach ($d in $permResult.Denies) {
            $statusIcon = if ($d.Success) { '[OK]' } else { '[FAIL]' }
            $statusColor = if ($d.Success) { 'Green' } else { 'Red' }
            $inherited = if ($d.ChangeType -eq 'deny') { ' (inherited override)' } else { '' }
            Write-Host "    $statusIcon $($d.RecordUid)  $($d.Email)  [$($d.CurrentRole)]$inherited" -ForegroundColor $statusColor
            if (-not $d.Success -and $d.Message) {
                Write-Host "         Error: $($d.Message)" -ForegroundColor Red
            }
        }
    }

    $successCount = ($permResult.Grants | Where-Object { $_.Success }).Count + ($permResult.Revokes | Where-Object { $_.Success }).Count + ($permResult.Denies | Where-Object { $_.Success }).Count
    $failCount = ($permResult.Grants | Where-Object { -not $_.Success }).Count + ($permResult.Revokes | Where-Object { -not $_.Success }).Count + ($permResult.Denies | Where-Object { -not $_.Success }).Count
    Write-Host ""
    Write-Host "Summary: $successCount succeeded, $failCount failed, $($permResult.Skipped.Count) skipped" -ForegroundColor Cyan
}

New-Alias -Name nsf-record-permission -Value Set-KeeperNSFRecordPermission

function Get-KeeperNSFShortcut {
    <#
	.Synopsis
	Lists Keeper NSF records that appear in more than one folder (shortcuts).

	.Description
	Scans all Keeper NSF folder-record links and reports records that exist
	in two or more folders. Optionally filters by a specific record UID/title
	or folder UID/name.

	.Parameter Target
	Optional record UID, record title, folder UID, or folder name to filter results.

	.Parameter Format
	Output format: table (default), csv, or json.

	.Parameter Output
	Path to output file. Ignored for table format.
#>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0)]
        [string] $Target,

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

    $recordUid = $null
    $folderUid = $null

    if ($Target) {
        [KeeperSecurity.Vault.KeeperNSFRecord]$tmpRecord = $null
        if ($vault.TryGetKeeperNSFRecord($Target, [ref]$tmpRecord)) {
            $recordUid = $Target
        } else {
            [KeeperSecurity.Vault.FolderNode]$tmpFolder = $null
            if ($vault.TryGetKeeperNSFFolder($Target, [ref]$tmpFolder)) {
                $folderUid = $Target
            } else {
                $foundByTitle = $false
                try {
                    $resolvedRecord = resolveKeeperNSFRecord -Identifier $Target -Vault $vault
                }
                catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
                    writeAmbiguousNsfError -ErrorRecord $_
                    return
                }
                if ($resolvedRecord) {
                    $recordUid = $resolvedRecord.RecordUid
                    $foundByTitle = $true
                }
                if (-not $foundByTitle) {
                    try {
                        $resolvedFolder = resolveKeeperNSFFolder -Identifier $Target -Vault $vault
                    }
                    catch [KeeperSecurity.Vault.AmbiguousFolderException] {
                        writeAmbiguousNsfError -ErrorRecord $_
                        return
                    }
                    if ($resolvedFolder) {
                        $folderUid = $resolvedFolder.FolderUid
                        $foundByTitle = $true
                    }
                }
                if (-not $foundByTitle) {
                    Write-Host "Error: Target '$Target' not found as record UID, title, folder UID, or folder name." -ForegroundColor Red
                    return
                }
            }
        }
    }

    try {
        $entries = $vault.GetKeeperNSFShortcuts($recordUid, $folderUid)
    } catch {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if ($entries.Count -eq 0) {
        Write-Host "No shortcut records found." -ForegroundColor DarkYellow
        return
    }

    if ($Format -eq 'json') {
        $jsonItems = @()
        foreach ($e in $entries) {
            $folders = @()
            foreach ($f in $e.Folders) {
                $folders += [ordered]@{ folder_uid = $f.FolderUid; name = $f.Name }
            }
            $jsonItems += [ordered]@{
                record_uid   = $e.RecordUid
                record_title = $e.Title
                folders      = $folders
            }
        }
        $jsonText = $jsonItems | ConvertTo-Json -Depth 4
        if ($Output) {
            $jsonText | Out-File -FilePath $Output -Encoding utf8
            Write-Host "JSON output written to '$Output' ($($entries.Count) shortcuts)." -ForegroundColor Green
        } else {
            $jsonText
        }
        return
    }

    if ($Format -eq 'csv') {
        $csvData = @()
        foreach ($e in $entries) {
            $folderNames = ($e.Folders | ForEach-Object { $_.Name }) -join '; '
            $folderUids  = ($e.Folders | ForEach-Object { $_.FolderUid }) -join '; '
            $csvData += [PSCustomObject]@{
                RecordUid   = $e.RecordUid
                Title       = $e.Title
                FolderCount = $e.Folders.Count
                FolderUids  = $folderUids
                FolderNames = $folderNames
            }
        }
        if ($Output) {
            $csvData | Export-Csv -Path $Output -NoTypeInformation -Encoding utf8
            Write-Host "CSV output written to '$Output' ($($entries.Count) shortcuts)." -ForegroundColor Green
        } else {
            $csvData | ConvertTo-Csv -NoTypeInformation
        }
        return
    }

    Write-Host ""
    Write-Host "  Shortcut Records ($($entries.Count)):" -ForegroundColor Cyan
    Write-Host ""
    foreach ($e in $entries) {
        Write-Host "  $($e.RecordUid)  $($e.Title)  [$($e.Folders.Count) folders]" -ForegroundColor White
        foreach ($f in $e.Folders) {
            Write-Host "    - $($f.Name) ($($f.FolderUid))"
        }
    }
    Write-Host ""
}

New-Alias -Name nsf-shortcut-list -Value Get-KeeperNSFShortcut

function Set-KeeperNSFShortcutKeep {
    <#
	.Synopsis
	Keep a Keeper NSF record in one folder and remove it from all others.

	.Description
	For a record that appears in multiple Keeper NSF folders (a shortcut),
	keeps it in the specified folder and unlinks it from all other folders.

	.Parameter RecordUid
	Record UID or title of the record.

	.Parameter FolderUid
	Folder UID or folder name to keep the record in.

	.Parameter Force
	Skip confirmation prompt.
#>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "")]
    Param (
        [Parameter(Position = 0, Mandatory = $true)]
        [string] $RecordUid,

        [Parameter(Position = 1, Mandatory = $true)]
        [string] $FolderUid,

        [Parameter()]
        [switch] $Force
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    } catch {
        Write-Host "Error getting vault: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    try {
        $resolvedRecord = resolveKeeperNSFRecord -Identifier $RecordUid -Vault $vault
    }
    catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
        writeAmbiguousNsfError -ErrorRecord $_
        return
    }
    if ($resolvedRecord) {
        $RecordUid = $resolvedRecord.RecordUid
    }
    else {
        Write-Host "Error: Record '$RecordUid' not found." -ForegroundColor Red
        return
    }

    try {
        $resolvedFolder = resolveKeeperNSFFolder -Identifier $FolderUid -Vault $vault
    }
    catch [KeeperSecurity.Vault.AmbiguousFolderException] {
        writeAmbiguousNsfError -ErrorRecord $_
        return
    }
    if ($resolvedFolder) {
        $FolderUid = $resolvedFolder.FolderUid
    }
    else {
        Write-Host "Error: Folder '$FolderUid' not found." -ForegroundColor Red
        return
    }

    $shortcuts = $vault.GetKeeperNSFShortcuts($RecordUid, $null)
    if ($shortcuts.Count -eq 0) {
        Write-Host "Record '$RecordUid' does not appear in multiple folders." -ForegroundColor DarkYellow
        return
    }

    $entry = $shortcuts[0]
    $keepFolder = $entry.Folders | Where-Object { $_.FolderUid -eq $FolderUid }
    if (-not $keepFolder) {
        Write-Host "Error: Record '$RecordUid' is not in folder '$FolderUid'." -ForegroundColor Red
        return
    }

    $removeFolders = $entry.Folders | Where-Object { $_.FolderUid -ne $FolderUid }

    if (-not $Force) {
        Write-Host ""
        Write-Host "  Will remove record '$($entry.Title)' ($RecordUid) from:" -ForegroundColor Yellow
        foreach ($rf in $removeFolders) {
            Write-Host "    - $($rf.Name) ($($rf.FolderUid))"
        }
        Write-Host "  Keeping in: $($keepFolder.Name) ($($keepFolder.FolderUid))" -ForegroundColor Green
        Write-Host ""
        $confirmation = Read-Host "Are you sure you want to keep the record only in '$($keepFolder.Name)' and remove it from the other folder(s) above? (yes/No)"
        if ($confirmation -notmatch '^(y|yes)$') {
            Write-Host "Shortcut-keep operation cancelled"
            return
        }
    }

    try {
        $result = $vault.KeepKeeperNSFRecordInFolder($RecordUid, $FolderUid).GetAwaiter().GetResult()
    } catch {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    $successCount = ($result.Removals | Where-Object { $_.Success }).Count
    $failCount = ($result.Removals | Where-Object { -not $_.Success }).Count

    foreach ($removal in $result.Removals) {
        if ($removal.Success) {
            Write-Host "  [OK] Removed from '$($removal.FolderName)' ($($removal.FolderUid))" -ForegroundColor Green
        } else {
            Write-Host "  [FAIL] '$($removal.FolderName)' ($($removal.FolderUid)): $($removal.Message)" -ForegroundColor Red
        }
    }

    Write-Host ""
    Write-Host "Record kept in '$($result.KeptFolderName)'. $successCount removed, $failCount failed." -ForegroundColor Cyan
}

New-Alias -Name nsf-shortcut-keep -Value Set-KeeperNSFShortcutKeep

function Remove-KeeperNSFRecord {
    <#
	.Synopsis
	Removes one or more Keeper NSF records (Keeper NSF v3 API).

	.Parameter Record
	One or more record UIDs or titles.

	.Parameter Folder
	Folder UID or name that provides context (required for unlink).

	.Parameter Operation
	Removal operation: owner-trash, folder-trash, or unlink.

	.Parameter Force
	Skip confirmation after preview.

	.Parameter DryRun
	Preview only; do not remove records.

	.EXAMPLE
	PS> Remove-KeeperNSFRecord <recordUid>
	Moves one record to owner trash (default). Alias: nsf-rm <recordUid>

	.EXAMPLE
	PS> Remove-KeeperNSFRecord <recordUid> -DryRun
	Previews removal impact without deleting.

	.EXAMPLE
	PS> Remove-KeeperNSFRecord <recordUid1>,<recordUid2>,<recordUid3> -Force
	Removes multiple records in one batch (owner trash), skipping the confirmation prompt.

	.EXAMPLE
	PS> '<recordUid1>','<recordUid2>' | Remove-KeeperNSFRecord -Operation folder-trash -Folder <folderUid>
	Batch-removes records from a folder via the pipeline (folder trash).

	.EXAMPLE
	PS> nsf-rm <recordUid> -Operation unlink -Folder <folderUid> -Force
	Unlinks a single record from a folder without moving it to trash.

	.EXAMPLE
	PS> Remove-KeeperNSFRecords -DownloadSampleRemovals
	Writes nsf-records-remove-batch.sample.json for JSON batch remove (alias: nsf-records-rm).
#>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "")]
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Default')]
    Param(
        [Parameter(Position = 0, Mandatory = $true, ValueFromPipeline = $true)]
        [string[]] $Record,

        [string] $Folder,

        [Alias('o')]
        [ValidateSet('owner-trash', 'folder-trash', 'unlink')]
        [string] $Operation = 'owner-trash',

        [Alias('f')]
        [switch] $Force,

        [switch] $DryRun
    )

    begin {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        $removals = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordRemoval]'
        # Resolve every record before removing anything: a destructive batch either runs in full or not at all,
        # so one ambiguous/missing identifier can't result in a half-done delete of the others.
        $resolveErrors = New-Object 'System.Collections.Generic.List[string]'
        $totalRecordCount = 0
        $unresolvedRecordCount = 0
        $folderHint = $null
        $folderResolutionError = $null

        if ($Folder) {
            try {
                $folderNode = resolveKeeperNSFFolder -Identifier $Folder -Vault $vault
            }
            catch [KeeperSecurity.Vault.AmbiguousFolderException] {
                $folderResolutionError = $_.Exception.Message
            }
            if (-not $folderResolutionError -and -not $folderNode) {
                $errorRecord = New-Object System.Management.Automation.ErrorRecord -ArgumentList (
                    (New-Object System.Exception("Keeper NSF folder `"$Folder`" was not found. Run Sync-Keeper or nsf-list first.")),
                    'FolderNotFound',
                    [System.Management.Automation.ErrorCategory]::ObjectNotFound,
                    $Folder
                )
                $PSCmdlet.ThrowTerminatingError($errorRecord)
            }
            $folderHint = $Folder
        }
        elseif ($Operation -ne 'owner-trash' -and $Script:Context.CurrentFolder) {
            $folderHint = $Script:Context.CurrentFolder
        }

        $op = switch ($Operation) {
            'owner-trash' { [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::OwnerTrash }
            'folder-trash' { [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::FolderTrash }
            'unlink' { [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::Unlink }
        }

        if (-not $folderResolutionError -and
            $op -eq [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::Unlink -and
            [string]::IsNullOrWhiteSpace($folderHint)) {
            $errorRecord = New-Object System.Management.Automation.ErrorRecord -ArgumentList (
                (New-Object System.Exception("Folder context is required for unlink. Use -Folder or cd into a Keeper NSF folder.")),
                'FolderContextRequired',
                [System.Management.Automation.ErrorCategory]::InvalidOperation,
                $Operation
            )
            $PSCmdlet.ThrowTerminatingError($errorRecord)
        }
    }

    process {
        foreach ($name in $Record) {
            $totalRecordCount++
            if ($folderResolutionError) {
                if (-not $resolveErrors.Contains($folderResolutionError)) {
                    $resolveErrors.Add($folderResolutionError)
                }
                $unresolvedRecordCount++
                continue
            }

            try {
                $kdRecord = resolveKeeperNSFRecord -Identifier $name -Vault $vault
            }
            catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
                $resolveErrors.Add($_.Exception.Message)
                $unresolvedRecordCount++
                continue
            }
            if (-not $kdRecord) {
                $resolveErrors.Add("Keeper NSF record `"$name`" was not found. Run Sync-Keeper or nsf-list first.")
                $unresolvedRecordCount++
                continue
            }

            [string]$folderUid = $null
            try {
                $folderResolved = $vault.TryResolveKeeperNSFRecordRemovalFolder($kdRecord.RecordUid, $folderHint, $op, [ref]$folderUid)
            }
            catch {
                $ambiguous = getAmbiguousNsfException -ErrorRecord $_
                if (-not $ambiguous) { throw }
                $resolveErrors.Add($ambiguous.Message)
                $unresolvedRecordCount++
                continue
            }
            if (-not $folderResolved) {
                if ($Folder) {
                    $resolveErrors.Add("Keeper NSF folder `"$Folder`" was not found. Run Sync-Keeper or nsf-list first.")
                }
                else {
                    $resolveErrors.Add("No folder context for record `"$name`". Use -Folder or -Operation owner-trash.")
                }
                $unresolvedRecordCount++
                continue
            }

            $removal = New-Object KeeperSecurity.Vault.KeeperNSFRecordRemoval
            $removal.RecordUid = $kdRecord.RecordUid
            $removal.FolderUid = $folderUid
            $removal.Operation = $op
            $removals.Add($removal)
        }
    }

    end {
        if ($resolveErrors.Count -gt 0) {
            foreach ($resolveError in $resolveErrors) {
                Write-Host "Error: $resolveError"
            }
            Write-Host "Aborted: $unresolvedRecordCount of $totalRecordCount record(s) could not be resolved. No records were removed."
            return
        }

        if ($removals.Count -eq 0) {
            return
        }

        Write-Host ""
        Write-Host "=== Keeper NSF Remove Preview ===" -ForegroundColor Cyan
        $previewResult = $vault.RemoveKeeperNSFRecords($removals, $true).GetAwaiter().GetResult()
        Write-KeeperNSFRemoveImpact -Response $previewResult.PreviewResponse

        $previewErrors = @($previewResult.PreviewResponse.Results | Where-Object {
                $_.Error -and -not [string]::IsNullOrWhiteSpace($_.Error.Message)
            })
        if ($previewErrors.Count -gt 0) {
            Write-Host ""
            Write-Host "One or more records could not be previewed. Aborting." -ForegroundColor Yellow
            return
        }

        try {
            [KeeperSecurity.Vault.VaultOnline]::ValidateRemoveResponse($previewResult.PreviewResponse, $false)
        }
        catch {
            Write-Error -Message $_.Exception.Message
            return
        }

        if ($DryRun) {
            Write-Host ""
            Write-Host "Dry run: no records were removed." -ForegroundColor DarkYellow
            return
        }

        if (-not $Force) {
            $prompt = if ($Operation -eq 'owner-trash') {
                "Are you sure you want to move the record(s) above to your trash? (yes/No)"
            } elseif ($Operation -eq 'folder-trash') {
                "Are you sure you want to move the record(s) above to folder trash? (yes/No)"
            } else {
                "Are you sure you want to unlink the record(s) above from the folder? (yes/No)"
            }
            $confirmation = Read-Host $prompt
            if ($confirmation -notmatch '^(y|yes)$') {
                Write-Host "Remove operation cancelled"
                return
            }
        }

        if ($previewResult.PreviewResponse.ConfirmationToken.IsEmpty) {
            Write-Error -Message "Preview did not return a confirmation token."
            return
        }

        Write-Host ""
        Write-Host "Removing records..." -ForegroundColor Cyan
        $confirmResult = $vault.RemoveKeeperNSFRecords($removals, $false).GetAwaiter().GetResult()
        if (-not $confirmResult.Confirmed) {
            Write-Error -Message "Record removal was not confirmed by the server."
            return
        }

        $vault.SyncDown($false).GetAwaiter().GetResult() | Out-Null
        Write-Host ""
        Write-Host "Keeper NSF record removal completed." -ForegroundColor Green
    }
}
New-Alias -Name nsf-rm -Value Remove-KeeperNSFRecord

function Remove-KeeperNSFRecords {
    <#
	.Synopsis
	Batch-remove Keeper NSF records from a JSON file (Keeper NSF v3 API).

	.Description
	Accepts JSON with a "removals" array. Each item: uid (or record_uid), optional folder
	(folder_uid; required for unlink / recommended for folder-trash), optional operation
	(owner-trash default, folder-trash, or unlink).
	Independent of Remove-KeeperNSFRecord / nsf-rm (UID args or pipeline).

	.Parameter FilePath
	Path to a UTF-8 JSON remove file.

	.Parameter Json
	Inline JSON string (same schema as -FilePath).

	.Parameter DownloadSampleRemovals
	Writes a sample batch remove JSON file and exits without removing.

	.Parameter Force
	Skip confirmation after preview.

	.Parameter DryRun
	Preview only; do not remove records.

	.EXAMPLE
	PS> Remove-KeeperNSFRecords -DownloadSampleRemovals

	.EXAMPLE
	PS> Remove-KeeperNSFRecords -DownloadSampleRemovals -FilePath .\my-nsf-remove-batch.json

	.EXAMPLE
	PS> Remove-KeeperNSFRecords -FilePath .\nsf-records-remove-batch.sample.json

	.EXAMPLE
	PS> Remove-KeeperNSFRecords -FilePath .\nsf-records-remove-batch.sample.json -Force
#>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'File')]
    Param(
        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [ValidateNotNullOrEmpty()]
        [string] $FilePath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $Json,

        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [switch] $DownloadSampleRemovals,

        [Alias('f')]
        [switch] $Force,

        [switch] $DryRun
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Not connected to Keeper. Please login first."
        return
    }

    if ($DownloadSampleRemovals) {
        if (-not $FilePath) {
            $FilePath = 'nsf-records-remove-batch.sample.json'
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $parentDir = Split-Path -Parent $fullPath
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        $sampleJson = Get-KeeperNSFRemoveBatchSampleJson
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($fullPath, $sampleJson, $utf8NoBom)

        Write-Host "Sample NSF remove batch file written to: $fullPath" -ForegroundColor Green
        Write-Host "Edit the file with record UIDs (and folder UIDs where needed), then run:"
        Write-Host "    Remove-KeeperNSFRecords -FilePath `"$FilePath`""
        return
    }

    if (-not $FilePath -and -not $Json) {
        Write-Error "FilePath or Json is required when -DownloadSampleRemovals is not specified."
        return
    }

    try {
        $jsonText = if ($PSCmdlet.ParameterSetName -eq 'File') {
            if (-not (Test-Path -LiteralPath $FilePath)) {
                throw "File not found: $FilePath"
            }
            Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8
        }
        else {
            $Json
        }

        $specs = ConvertTo-KeeperNSFRemovalSpecs -JsonText $jsonText
        if (-not $specs -or $specs.Count -eq 0) {
            throw "Remove file contains no removals."
        }
    }
    catch {
        Write-Host "Error parsing remove payload: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    # Resolve every record before removing anything: a destructive batch either runs in full or not at all,
    # so one ambiguous/missing identifier can't result in a half-done delete of the others.
    $removals = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordRemoval]'
    $resolveErrors = New-Object 'System.Collections.Generic.List[string]'
    $index = 0
    foreach ($spec in $specs) {
        if ([string]::IsNullOrWhiteSpace($spec.RecordUid)) {
            $resolveErrors.Add("Missing record_uid (or uid) at index $index")
            $index++
            continue
        }
        try {
            $kdRecord = resolveKeeperNSFRecord -Identifier $spec.RecordUid -Vault $vault
        }
        catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
            $resolveErrors.Add($_.Exception.Message)
            $index++
            continue
        }
        if (-not $kdRecord) {
            $resolveErrors.Add("Keeper NSF record `"$($spec.RecordUid)`" was not found. Run Sync-Keeper or nsf-list first.")
            $index++
            continue
        }

        $op = switch ($spec.Operation) {
            'owner-trash' { [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::OwnerTrash }
            'folder-trash' { [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::FolderTrash }
            'unlink' { [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::Unlink }
        }

        $folderHint = $spec.Folder
        if ([string]::IsNullOrWhiteSpace($folderHint) -and $op -ne [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::OwnerTrash -and $Script:Context.CurrentFolder) {
            $folderHint = $Script:Context.CurrentFolder
        }

        if (-not [string]::IsNullOrWhiteSpace($folderHint)) {
            try {
                $resolvedFolderHint = resolveKeeperNSFFolder -Identifier $folderHint -Vault $vault
            }
            catch [KeeperSecurity.Vault.AmbiguousFolderException] {
                $resolveErrors.Add($_.Exception.Message)
                $index++
                continue
            }

            if (-not $resolvedFolderHint) {
                $resolveErrors.Add("Keeper NSF folder `"$folderHint`" was not found for record `"$($spec.RecordUid)`".")
                $index++
                continue
            }

            $folderHint = [string]$resolvedFolderHint.FolderUid
        }

        if ($op -eq [KeeperSecurity.Vault.KeeperNSFRecordRemoveOperation]::Unlink -and [string]::IsNullOrWhiteSpace($folderHint)) {
            $resolveErrors.Add("Folder is required for unlink of record `"$($spec.RecordUid)`".")
            $index++
            continue
        }

        [string]$folderUid = $null
        try {
            $folderResolved = $vault.TryResolveKeeperNSFRecordRemovalFolder($kdRecord.RecordUid, $folderHint, $op, [ref]$folderUid)
        }
        catch {
            $ambiguous = getAmbiguousNsfException -ErrorRecord $_
            if (-not $ambiguous) { throw }
            $resolveErrors.Add($ambiguous.Message)
            $index++
            continue
        }
        if (-not $folderResolved) {
            if ($spec.Folder) {
                $resolveErrors.Add("Keeper NSF folder `"$($spec.Folder)`" was not found for record `"$($spec.RecordUid)`".")
            }
            else {
                $resolveErrors.Add("No folder context for record `"$($spec.RecordUid)`". Set folder in JSON or use operation owner-trash.")
            }
            $index++
            continue
        }

        $removal = New-Object KeeperSecurity.Vault.KeeperNSFRecordRemoval
        $removal.RecordUid = $kdRecord.RecordUid
        $removal.FolderUid = $folderUid
        $removal.Operation = $op
        $removals.Add($removal)
        $index++
    }

    if ($resolveErrors.Count -gt 0) {
        foreach ($resolveError in $resolveErrors) {
            Write-Host "Error: $resolveError"
        }
        Write-Host "Aborted: $($resolveErrors.Count) of $($specs.Count) record(s) could not be resolved. No records were removed."
        return
    }

    if ($removals.Count -eq 0) {
        return
    }

    Write-Host ""
    Write-Host "=== Keeper NSF Remove Preview ===" -ForegroundColor Cyan
    $previewResult = $vault.RemoveKeeperNSFRecords($removals, $true).GetAwaiter().GetResult()
    Write-KeeperNSFRemoveImpact -Response $previewResult.PreviewResponse

    $previewErrors = @($previewResult.PreviewResponse.Results | Where-Object {
            $_.Error -and -not [string]::IsNullOrWhiteSpace($_.Error.Message)
        })
    if ($previewErrors.Count -gt 0) {
        Write-Host ""
        Write-Host "One or more records could not be previewed. Aborting." -ForegroundColor Yellow
        return
    }

    try {
        [KeeperSecurity.Vault.VaultOnline]::ValidateRemoveResponse($previewResult.PreviewResponse, $false)
    }
    catch {
        Write-Error -Message $_.Exception.Message
        return
    }

    if ($DryRun) {
        Write-Host ""
        Write-Host "Dry run: no records were removed." -ForegroundColor DarkYellow
        return
    }

    if (-not $Force) {
        $confirmation = Read-Host "Are you sure you want to remove the record(s) above? (yes/No)"
        if ($confirmation -notmatch '^(y|yes)$') {
            Write-Host "Remove operation cancelled"
            return
        }
    }

    if ($previewResult.PreviewResponse.ConfirmationToken.IsEmpty) {
        Write-Error -Message "Preview did not return a confirmation token."
        return
    }

    Write-Host ""
    Write-Host "Removing $($removals.Count) Keeper NSF record(s) in batch..." -ForegroundColor Cyan
    $confirmResult = $vault.RemoveKeeperNSFRecords($removals, $false).GetAwaiter().GetResult()
    if ($confirmResult.PartialSuccess) {
        Write-Warning "Partial record removal: $($confirmResult.ConfirmedChunkCount) chunk(s) succeeded, $($confirmResult.FailedChunkCount) failed."
        foreach ($err in @($confirmResult.ChunkErrors)) {
            Write-Warning "  $err"
        }
        $vault.SyncDown($false).GetAwaiter().GetResult() | Out-Null
        return
    }
    if (-not $confirmResult.Confirmed) {
        $detail = if ($confirmResult.ChunkErrors -and $confirmResult.ChunkErrors.Count -gt 0) {
            ($confirmResult.ChunkErrors -join '; ')
        } else {
            'Record removal was not confirmed by the server.'
        }
        Write-Error -Message $detail
        return
    }

    $vault.SyncDown($false).GetAwaiter().GetResult() | Out-Null
    Write-Host ""
    Write-Host "Keeper NSF record removal completed." -ForegroundColor Green
}
New-Alias -Name nsf-records-rm -Value Remove-KeeperNSFRecords

function Link-KeeperNSFRecord {
    <#
	.Synopsis
	Links a Keeper NSF record into a Keeper NSF folder (Keeper NSF v3 API).

	.Description
	Uses vault/folders/v3/record_update (AddRecords) for a single link.
	For bulk linking from JSON, use Link-KeeperNSFRecords (nsf-lns).

	.Parameter Record
	Record UID or title.

	.Parameter Folder
	Destination folder UID, name, or "/" for Keeper NSF root.
#>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Default')]
    Param(
        [Parameter(Position = 0, Mandatory = $true)]
        [string] $Record,

        [Parameter(Position = 1, Mandatory = $true)]
        [string] $Folder
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault

    try {
        $kdRecord = resolveKeeperNSFRecord -Identifier $Record -Vault $vault
    }
    catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
        writeAmbiguousNsfError -ErrorRecord $_
        return
    }
    if (-not $kdRecord) {
        Write-Error -Message "Keeper NSF record `"$Record`" was not found. Run Sync-Keeper or nsf-list first."
        return
    }

    try {
        $folderNode = resolveKeeperNSFFolder -Identifier $Folder -Vault $vault
    }
    catch [KeeperSecurity.Vault.AmbiguousFolderException] {
        writeAmbiguousNsfError -ErrorRecord $_
        return
    }
    if (-not $folderNode) {
        Write-Error -Message "Keeper NSF folder `"$Folder`" was not found. Run Sync-Keeper or nsf-list first."
        return
    }

    $folderLabel = if ([string]::IsNullOrEmpty($folderNode.FolderUid)) { 'root' } else { "$($folderNode.Name) ($($folderNode.FolderUid))" }
    $target = "$($kdRecord.RecordUid) -> $folderLabel"
    if (-not $PSCmdlet.ShouldProcess($target, "Link Keeper NSF record into folder")) {
        return
    }

    try {
        $result = $vault.LinkKeeperNSFRecordToFolder($Record, $Folder).GetAwaiter().GetResult()
        [KeeperSecurity.Vault.VaultOnline]::ValidateFolderRecordUpdateResult($result)
    }
    catch {
        Write-Error -Message $_.Exception.Message
        return
    }

    $vault.SyncDown($false).GetAwaiter().GetResult() | Out-Null
    Write-Host "Keeper NSF record linked into folder." -ForegroundColor Green
}
New-Alias -Name nsf-ln -Value Link-KeeperNSFRecord

function Link-KeeperNSFRecords {
    <#
	.Synopsis
	Batch-link Keeper NSF records into folders (up to 500 records per folder API request).

	.Description
	Uses vault/folders/v3/record_update (AddRecords). Independent of Link-KeeperNSFRecord / nsf-ln.
	JSON schema: a "links" array. Each item: folder_uid, record_uid (or uid / record_uid aliases).

	.Parameter FilePath
	Path to a UTF-8 JSON link batch file.

	.Parameter Json
	Inline JSON string (same schema as -FilePath).

	.Parameter DownloadSampleLinks
	Writes a sample link batch JSON file and exits without linking.

	.EXAMPLE
	PS> Link-KeeperNSFRecords -DownloadSampleLinks

	.EXAMPLE
	PS> Link-KeeperNSFRecords -FilePath .\nsf-folder-records-link-batch.sample.json
#>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'File')]
    Param(
        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [ValidateNotNullOrEmpty()]
        [string] $FilePath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $Json,

        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [switch] $DownloadSampleLinks
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Not connected to Keeper. Please login first."
        return
    }

    if ($DownloadSampleLinks) {
        if (-not $FilePath) {
            $FilePath = 'nsf-folder-records-link-batch.sample.json'
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $parentDir = Split-Path -Parent $fullPath
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        $sampleJson = Get-KeeperNSFFolderRecordLinkBatchSampleJson
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($fullPath, $sampleJson, $utf8NoBom)

        Write-Host "Sample NSF folder-record link batch file written to: $fullPath" -ForegroundColor Green
        Write-Host "Replace placeholders, then run:"
        Write-Host "    Link-KeeperNSFRecords -FilePath `"$FilePath`""
        return
    }

    if (-not $FilePath -and -not $Json) {
        Write-Error "FilePath or Json is required when -DownloadSampleLinks is not specified."
        return
    }

    try {
        $jsonText = if ($PSCmdlet.ParameterSetName -eq 'File') {
            if (-not (Test-Path -LiteralPath $FilePath)) {
                throw "File not found: $FilePath"
            }
            Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8
        }
        else {
            $Json
        }

        $requests = ConvertTo-KeeperNSFFolderRecordLinkRequests -JsonText $jsonText
        if (-not $requests -or $requests.Count -eq 0) {
            throw "Link file contains no entries."
        }

        if ($requests -isnot [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFFolderRecordLinkRequest]]) {
            $typed = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFFolderRecordLinkRequest]'
            foreach ($item in @($requests)) {
                if ($item -is [KeeperSecurity.Vault.KeeperNSFFolderRecordLinkRequest]) {
                    $typed.Add($item) | Out-Null
                }
            }
            $requests = $typed
        }
    }
    catch {
        Write-Host "Error parsing folder-record link payload: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if (-not $PSCmdlet.ShouldProcess("$($requests.Count) Keeper NSF folder-record link(s)", "Link Keeper NSF records into folders")) {
        return
    }

    try {
        Write-Host "Linking $($requests.Count) Keeper NSF record(s) into folders in batch..."
        $list = [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFFolderRecordLinkRequest]]$requests
        $results = $vault.LinkKeeperNSFRecordsToFolders($list).GetAwaiter().GetResult()
        Write-KeeperNSFFolderRecordBatchResults -Results $results -ActionLabel 'link'
        return ,@($results)
    }
    catch {
        Write-Host "Error linking records in batch: $($_.Exception.Message)" -ForegroundColor Red
    }
}

New-Alias -Name nsf-lns -Value Link-KeeperNSFRecords


function Move-KeeperNSFRecords {
    <#
	.Synopsis
	Batch-moves Keeper NSF records between folders from JSON (single API request, no chunking).

	.Description
	Independent of Move-KeeperNSFItem / nsf-move.
	JSON schema: a "moves" array. Each item: source_folder_uid, target_folder_uid, record_uid.

	.Parameter FilePath
	Path to a UTF-8 JSON move batch file.

	.Parameter Json
	Inline JSON string (same schema as -FilePath).

	.Parameter DownloadSampleMoves
	Writes a sample move batch JSON file and exits without moving records.

	.EXAMPLE
	PS> Move-KeeperNSFRecords -DownloadSampleMoves

	.EXAMPLE
	PS> Move-KeeperNSFRecords -FilePath .\nsf-records-move-batch.sample.json
#>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'File')]
    Param(
        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [ValidateNotNullOrEmpty()]
        [string] $FilePath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $Json,

        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [switch] $DownloadSampleMoves
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Not connected to Keeper. Please login first."
        return
    }

    if ($DownloadSampleMoves) {
        if (-not $FilePath) {
            $FilePath = 'nsf-records-move-batch.sample.json'
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $parentDir = Split-Path -Parent $fullPath
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        $sampleJson = Get-KeeperNSFRecordMoveBatchSampleJson
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($fullPath, $sampleJson, $utf8NoBom)

        Write-Host "Sample NSF record move batch file written to: $fullPath" -ForegroundColor Green
        Write-Host "Replace placeholders, then run:"
        Write-Host "    Move-KeeperNSFRecords -FilePath `"$FilePath`""
        return
    }

    if (-not $FilePath -and -not $Json) {
        Write-Error "FilePath or Json is required when -DownloadSampleMoves is not specified."
        return
    }

    try {
        $jsonText = if ($PSCmdlet.ParameterSetName -eq 'File') {
            if (-not (Test-Path -LiteralPath $FilePath)) {
                throw "File not found: $FilePath"
            }
            Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8
        }
        else {
            $Json
        }

        $requests = ConvertTo-KeeperNSFRecordMoveRequests -JsonText $jsonText
        if (-not $requests -or $requests.Count -eq 0) {
            throw "Move file contains no entries."
        }

        if ($requests -isnot [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordMoveRequest]]) {
            $typed = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordMoveRequest]'
            foreach ($item in @($requests)) {
                if ($item -is [KeeperSecurity.Vault.KeeperNSFRecordMoveRequest]) {
                    $typed.Add($item) | Out-Null
                }
            }
            $requests = $typed
        }
    }
    catch {
        Write-Host "Error parsing record move payload: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if (-not $PSCmdlet.ShouldProcess("$($requests.Count) Keeper NSF record move(s)", "Move Keeper NSF records between folders")) {
        return
    }

    try {
        Write-Host "Moving $($requests.Count) Keeper NSF record(s) in batch..."
        $list = [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordMoveRequest]]$requests
        $results = $vault.MoveKeeperNSFRecords($list).GetAwaiter().GetResult()
        Write-KeeperNSFRecordMoveBatchResults -Results $results
        return ,@($results)
    }
    catch {
        Write-Host "Error moving records in batch: $($_.Exception.Message)" -ForegroundColor Red
    }
}

New-Alias -Name nsf-move-records -Value Move-KeeperNSFRecords

function Script:Write-KeeperNSFRecordMoveBatchResults {
    Param(
        [Parameter(Mandatory = $true)]
        $Results
    )

    $ok = @($Results | Where-Object { $_.Success })
    $fail = @($Results | Where-Object { -not $_.Success })
    Write-Host "Batch complete: $($ok.Count) succeeded, $($fail.Count) failed."
    Write-Host ""

    foreach ($result in $Results) {
        if ($result.Success) {
            Write-Host "  [OK]   $($result.RecordUid)  $($result.SourceFolderUid) -> $($result.TargetFolderUid)" -ForegroundColor Green
        }
        else {
            $msg = if ($result.Message) { $result.Message } else { '(no message)' }
            Write-Host "  [FAIL] $($result.RecordUid)  $($result.SourceFolderUid) -> $($result.TargetFolderUid)  status=$($result.Status)  $msg" -ForegroundColor Red
        }
    }
}

# Build move requests from record-move batch JSON.
function Script:ConvertTo-KeeperNSFRecordMoveRequests {
    Param(
        [Parameter(Mandatory = $true)]
        [string] $JsonText
    )

    $parsed = $JsonText | ConvertFrom-Json -ErrorAction Stop
    $items = @()
    if ($null -ne $parsed.moves) {
        $items = @($parsed.moves)
    }
    elseif ($parsed -is [System.Array]) {
        $items = @($parsed)
    }
    else {
        throw "JSON must contain a 'moves' array (or be a root array of move objects)."
    }

    $list = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFRecordMoveRequest]'
    $index = 0
    foreach ($item in $items) {
        # Use property-existence checks (not truthy checks) so an explicit "" (Keeper NSF root) is preserved.
        $hasSourceFolder = $false
        $sourceFolderUid = $null
        if ($null -ne $item.PSObject.Properties['source_folder_uid']) {
            $hasSourceFolder = $true
            if ($null -ne $item.source_folder_uid) { $sourceFolderUid = [string]$item.source_folder_uid }
        }
        elseif ($null -ne $item.PSObject.Properties['SourceFolderUid']) {
            $hasSourceFolder = $true
            if ($null -ne $item.SourceFolderUid) { $sourceFolderUid = [string]$item.SourceFolderUid }
        }

        $hasTargetFolder = $false
        $targetFolderUid = $null
        if ($null -ne $item.PSObject.Properties['target_folder_uid']) {
            $hasTargetFolder = $true
            if ($null -ne $item.target_folder_uid) { $targetFolderUid = [string]$item.target_folder_uid }
        }
        elseif ($null -ne $item.PSObject.Properties['TargetFolderUid']) {
            $hasTargetFolder = $true
            if ($null -ne $item.TargetFolderUid) { $targetFolderUid = [string]$item.TargetFolderUid }
        }

        $recordUid = $null
        if ($item.record_uid) { $recordUid = [string]$item.record_uid }
        elseif ($item.uid) { $recordUid = [string]$item.uid }
        elseif ($item.RecordUid) { $recordUid = [string]$item.RecordUid }

        if (-not $hasSourceFolder -or $null -eq $sourceFolderUid) {
            throw "Move item at index $index is missing required 'source_folder_uid' (use `"`" for the Keeper NSF root)."
        }
        if (-not $hasTargetFolder -or $null -eq $targetFolderUid) {
            throw "Move item at index $index is missing required 'target_folder_uid' (use `"`" for the Keeper NSF root)."
        }
        if ([string]::IsNullOrWhiteSpace($recordUid)) {
            throw "Move item at index $index is missing required 'record_uid' (or uid)."
        }

        $req = New-Object KeeperSecurity.Vault.KeeperNSFRecordMoveRequest
        $req.SourceFolderUid = $sourceFolderUid.Trim()
        $req.TargetFolderUid = $targetFolderUid.Trim()
        $req.RecordUid = $recordUid.Trim()
        $list.Add($req) | Out-Null
        $index++
    }

    return ,$list
}

function Unlink-KeeperNSFRecords {
    <#
	.Synopsis
	Batch-unlink Keeper NSF records from folders (up to 500 records per folder API request).

	.Description
	Uses vault/folders/v3/record_update (RemoveRecords). Record remains in other folders.
	JSON schema: an "unlinks" array. Each item: folder_uid (empty/"/" for NSF root), record_uid.

	.Parameter FilePath
	Path to a UTF-8 JSON unlink batch file.

	.Parameter Json
	Inline JSON string (same schema as -FilePath).

	.Parameter DownloadSampleUnlinks
	Writes a sample unlink batch JSON file and exits without unlinking.

	.EXAMPLE
	PS> Unlink-KeeperNSFRecords -DownloadSampleUnlinks

	.EXAMPLE
	PS> Unlink-KeeperNSFRecords -FilePath .\nsf-folder-records-unlink-batch.sample.json
#>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'File')]
    Param(
        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [ValidateNotNullOrEmpty()]
        [string] $FilePath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string] $Json,

        [Parameter(Mandatory = $false, ParameterSetName = 'DownloadSample')]
        [switch] $DownloadSampleUnlinks
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Not connected to Keeper. Please login first."
        return
    }

    if ($DownloadSampleUnlinks) {
        if (-not $FilePath) {
            $FilePath = 'nsf-folder-records-unlink-batch.sample.json'
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $parentDir = Split-Path -Parent $fullPath
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        $sampleJson = Get-KeeperNSFFolderRecordUnlinkBatchSampleJson
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($fullPath, $sampleJson, $utf8NoBom)

        Write-Host "Sample NSF folder-record unlink batch file written to: $fullPath" -ForegroundColor Green
        Write-Host "Replace placeholders, then run:"
        Write-Host "    Unlink-KeeperNSFRecords -FilePath `"$FilePath`""
        return
    }

    if (-not $FilePath -and -not $Json) {
        Write-Error "FilePath or Json is required when -DownloadSampleUnlinks is not specified."
        return
    }

    try {
        $jsonText = if ($PSCmdlet.ParameterSetName -eq 'File') {
            if (-not (Test-Path -LiteralPath $FilePath)) {
                throw "File not found: $FilePath"
            }
            Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8
        }
        else {
            $Json
        }

        $requests = ConvertTo-KeeperNSFFolderRecordUnlinkRequests -JsonText $jsonText
        if (-not $requests -or $requests.Count -eq 0) {
            throw "Unlink file contains no entries."
        }

        if ($requests -isnot [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFFolderRecordUnlinkRequest]]) {
            $typed = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFFolderRecordUnlinkRequest]'
            foreach ($item in @($requests)) {
                if ($item -is [KeeperSecurity.Vault.KeeperNSFFolderRecordUnlinkRequest]) {
                    $typed.Add($item) | Out-Null
                }
            }
            $requests = $typed
        }
    }
    catch {
        Write-Host "Error parsing folder-record unlink payload: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    if (-not $PSCmdlet.ShouldProcess("$($requests.Count) Keeper NSF folder-record unlink(s)", "Unlink Keeper NSF records from folders")) {
        return
    }

    try {
        Write-Host "Unlinking $($requests.Count) Keeper NSF record(s) from folders in batch..."
        $list = [System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFFolderRecordUnlinkRequest]]$requests
        $results = $vault.UnlinkKeeperNSFRecordsFromFolders($list).GetAwaiter().GetResult()
        Write-KeeperNSFFolderRecordBatchResults -Results $results -ActionLabel 'unlink'
        return ,@($results)
    }
    catch {
        Write-Host "Error unlinking records in batch: $($_.Exception.Message)" -ForegroundColor Red
    }
}

New-Alias -Name nsf-unln -Value Unlink-KeeperNSFRecords

# Print per-item OK/FAIL lines after a folder-record link/unlink batch call.
function Script:Write-KeeperNSFFolderRecordBatchResults {
    Param(
        [Parameter(Mandatory = $true)]
        $Results,
        [string] $ActionLabel = 'folder-record'
    )

    $ok = @($Results | Where-Object { $_.Success })
    $fail = @($Results | Where-Object { -not $_.Success })
    Write-Host "Batch complete: $($ok.Count) succeeded, $($fail.Count) failed."
    Write-Host ""

    foreach ($result in $Results) {
        $folderLabel = if ([string]::IsNullOrEmpty($result.FolderUid)) { 'root' } else { $result.FolderUid }
        if ($result.Success) {
            Write-Host "  [OK]   $($result.RecordUid) @ $folderLabel" -ForegroundColor Green
        }
        else {
            $msg = if ($result.Message) { $result.Message } else { '(no message)' }
            if ([string]$result.Status -eq 'duplicate') {
                Write-Host "Error: $msg"
            }
            else {
                Write-Host "  [FAIL] $($result.RecordUid) @ $folderLabel  status=$($result.Status)  $msg" -ForegroundColor Red
            }
        }
    }
}

# Pull the links/unlinks array out of folder-record batch JSON (or accept a root array).
function Script:Get-KeeperNSFFolderRecordJsonItems {
    Param(
        [Parameter(Mandatory = $true)]
        [string] $JsonText,
        [Parameter(Mandatory = $true)]
        [string] $ArrayName
    )

    $parsed = $JsonText | ConvertFrom-Json -ErrorAction Stop
    if ($null -ne $parsed.$ArrayName) {
        return @($parsed.$ArrayName)
    }
    if ($parsed -is [System.Array]) {
        return @($parsed)
    }
    throw "JSON must contain a '$ArrayName' array (or be a root array of objects)."
}

# Normalize one JSON link/unlink object to folder_uid and record_uid.
function Script:Get-KeeperNSFFolderRecordItemFields {
    Param($Item, [int] $Index)

    $folderUid = $null
    if ($Item.folder_uid) { $folderUid = [string]$Item.folder_uid }
    elseif ($Item.FolderUid) { $folderUid = [string]$Item.FolderUid }
    elseif ($Item.folder) { $folderUid = [string]$Item.folder }

    $recordUid = $null
    if ($Item.record_uid) { $recordUid = [string]$Item.record_uid }
    elseif ($Item.uid) { $recordUid = [string]$Item.uid }
    elseif ($Item.RecordUid) { $recordUid = [string]$Item.RecordUid }
    elseif ($Item.record) { $recordUid = [string]$Item.record }

    if ([string]::IsNullOrWhiteSpace($recordUid)) {
        throw "Item at index $Index is missing required 'record_uid' (or uid)."
    }

    return @{
        FolderUid = if ($null -eq $folderUid) { '' } else { $folderUid.Trim() }
        RecordUid = $recordUid.Trim()
    }
}

# Build link requests from folder-record batch JSON.
function Script:ConvertTo-KeeperNSFFolderRecordLinkRequests {
    Param(
        [Parameter(Mandatory = $true)]
        [string] $JsonText
    )

    $items = Get-KeeperNSFFolderRecordJsonItems -JsonText $JsonText -ArrayName 'links'
    $list = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFFolderRecordLinkRequest]'
    $index = 0
    foreach ($item in $items) {
        $fields = Get-KeeperNSFFolderRecordItemFields -Item $item -Index $index
        $req = New-Object KeeperSecurity.Vault.KeeperNSFFolderRecordLinkRequest
        $req.FolderUid = $fields.FolderUid
        $req.RecordUid = $fields.RecordUid
        $list.Add($req) | Out-Null
        $index++
    }
    return ,$list
}

# Build unlink requests from folder-record batch JSON.
function Script:ConvertTo-KeeperNSFFolderRecordUnlinkRequests {
    Param(
        [Parameter(Mandatory = $true)]
        [string] $JsonText
    )

    $items = Get-KeeperNSFFolderRecordJsonItems -JsonText $JsonText -ArrayName 'unlinks'
    $list = New-Object 'System.Collections.Generic.List[KeeperSecurity.Vault.KeeperNSFFolderRecordUnlinkRequest]'
    $index = 0
    foreach ($item in $items) {
        $fields = Get-KeeperNSFFolderRecordItemFields -Item $item -Index $index
        # Empty folder_uid maps to NSF root (same as Link-KeeperNSFRecords / SDK).
        $req = New-Object KeeperSecurity.Vault.KeeperNSFFolderRecordUnlinkRequest
        $req.FolderUid = $fields.FolderUid
        $req.RecordUid = $fields.RecordUid
        $list.Add($req) | Out-Null
        $index++
    }
    return ,$list
}

function Transfer-KeeperNSFRecordOwnership {
    <#
	.Synopsis
	Transfers ownership of one or more Keeper NSF records to another user (Keeper NSF v3 API).

	.Description
	Positional arguments: one or more record UIDs or titles, then the new owner's email address.
	After a successful transfer you will no longer have access to the record(s).

	.Example
	nsf-transfer-record rvwIBG_ban2VTH64OsnzLn alice@example.com

	.Example
	nsf-transfer-record rec1 rec2 rec3 alice@example.com
#>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Default')]
    Param(
        [Parameter(ValueFromRemainingArguments = $true, Mandatory = $true)]
        [string[]] $ArgumentList,

        [Alias('f')]
        [switch] $Force
    )

    if ($ArgumentList.Count -lt 2) {
        Write-Error -Message "Usage: nsf-transfer-record RECORD [RECORD...] NEW_OWNER_EMAIL"
        return
    }

    $newOwnerEmail = $ArgumentList[-1]
    $recordArgs = @($ArgumentList[0..($ArgumentList.Count - 2)])

    if ($recordArgs.Count -eq 0 -or [string]::IsNullOrWhiteSpace($newOwnerEmail)) {
        Write-Error -Message "Record UID(s) and new owner email are required."
        return
    }

    if ($newOwnerEmail -notmatch '@') {
        Write-Error -Message "New owner must be an email address: `"$newOwnerEmail`""
        return
    }

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    $resolvedRecords = New-Object 'System.Collections.Generic.List[string]'

    foreach ($name in $recordArgs) {
        try {
            $kdRecord = resolveKeeperNSFRecord -Identifier $name -Vault $vault
        }
        catch [KeeperSecurity.Vault.AmbiguousNsfRecordException] {
            writeAmbiguousNsfError -ErrorRecord $_
            return
        }
        if (-not $kdRecord) {
            Write-Error -Message "Keeper NSF record `"$name`" was not found. Run Sync-Keeper or nsf-list first."
            return
        }
        $resolvedRecords.Add($kdRecord.RecordUid)
    }

    if (-not $Force) {
        Write-Host ""
        Write-Host "*** WARNING ***" -ForegroundColor Yellow
        Write-Host "After ownership is transferred you will lose owner rights on the record(s)."
        Write-Host "You may still see the record(s) if you retain access via a shared folder or admin role; otherwise they will disappear after sync."
        Write-Host "Make sure the new owner is correct before continuing."
        Write-Host ""
        $confirmation = Read-Host "Are you sure you want to transfer ownership to '$newOwnerEmail'? This action cannot be undone. (yes/No)"
        if ($confirmation -notmatch '^(y|yes)$') {
            Write-Host "Transfer operation cancelled"
            return
        }
    }

    try {
        $results = $vault.TransferKeeperNSFRecordOwnership($resolvedRecords, $newOwnerEmail).GetAwaiter().GetResult()
        [KeeperSecurity.Vault.VaultOnline]::ValidateKeeperNSFTransferResults($results)

        foreach ($result in $results) {
            Write-Host "Record '$($result.RecordUid)' ownership transferred to $($result.Username)." -ForegroundColor Green
            Write-Host "You no longer own this record. Run Sync-Keeper to refresh; it will remain visible only if you retain access via a shared folder or admin role." -ForegroundColor Yellow
        }
    }
    catch {
        Write-Error -Message $_.Exception.Message
        return
    }

    $vault.SyncDown($false).GetAwaiter().GetResult() | Out-Null
}
New-Alias -Name nsf-transfer-record -Value Transfer-KeeperNSFRecordOwnership
