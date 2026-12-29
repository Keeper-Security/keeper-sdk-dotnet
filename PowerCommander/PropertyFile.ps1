#requires -Version 5.1

# Property File records (propertyFile): variable groups and variables, edited the way the Keeper Vault does.
# A group has a stable id (never changed), a name (not unique) and ordered variables (key, value, notes).
# A property file always keeps at least one group. Values are never masked or moved because of their name.

# .NET exceptions reach PowerShell wrapped in a MethodInvocationException; show the SDK's message
function script:Get-KeeperPropertyFileErrorMessage {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e.InnerException -and ($e -is [System.Management.Automation.MethodInvocationException] -or $e -is [System.Reflection.TargetInvocationException])) { $e = $e.InnerException }
    return $e.Message
}

function script:ConvertTo-KeeperPropertyFileValue {
    # $BASE64:<text> carries values with awkward characters
    param([string] $Value)
    if ($null -ne $Value -and $Value.StartsWith('$BASE64:', [System.StringComparison]::Ordinal)) {
        try { return (New-Object System.Text.UTF8Encoding($false, $true)).GetString([Convert]::FromBase64String($Value.Substring(8))) }
        catch { throw [System.ArgumentException]::new('A $BASE64: value is not valid base64 text.') }
    }
    return [string]$Value
}

function script:Split-KeeperPropertyFileAssignment {
    param([string] $Text, [string] $What)
    $eq = $Text.IndexOf('=')
    if ($eq -lt 0) { throw [System.ArgumentException]::new("Expected $What, got `"$Text`".") }
    @{ Key = $Text.Substring(0, $eq); Value = (ConvertTo-KeeperPropertyFileValue $Text.Substring($eq + 1)) }
}

# KEY=VALUE arguments and -Note KEY=NOTE arguments as a list of @{Key; Value; Notes} (Value $null = note only)
function script:ConvertTo-KeeperPropertyFileAssignments {
    param([string[]] $Variable, [string[]] $Note, [bool] $AllowNoteOnly)
    $noteFor = @{}
    foreach ($text in @($Note)) {
        if ([string]::IsNullOrEmpty($text)) { continue }
        $parts = Split-KeeperPropertyFileAssignment $text '-Note KEY=NOTE'
        $noteFor[[KeeperSecurity.Vault.KeyValuePairsUtils]::JsTrim($parts.Key)] = $parts.Value
    }
    $result = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($text in @($Variable)) {
        if ([string]::IsNullOrEmpty($text)) { continue }
        $parts = Split-KeeperPropertyFileAssignment $text 'KEY=VALUE'
        $key = [KeeperSecurity.Vault.KeyValuePairsUtils]::JsTrim($parts.Key)
        if (-not $key) { throw [System.ArgumentException]::new('A variable name cannot be empty.') }
        if (-not $seen.Add($key)) { throw [System.ArgumentException]::new("Variable `"$key`" is given more than once.") }
        $result.Add(@{ Key = $key; Value = $parts.Value; Notes = $(if ($noteFor.ContainsKey($key)) { $noteFor[$key] } else { $null }) })
    }
    $unknown = @($noteFor.Keys | Where-Object { -not $seen.Contains($_) })
    if ($AllowNoteOnly) {
        foreach ($key in $unknown) { $result.Add(@{ Key = $key; Value = $null; Notes = $noteFor[$key] }) }
    }
    elseif ($unknown.Count -gt 0) {
        throw [System.ArgumentException]::new("-Note names variables that are not given: $($unknown -join ', ')")
    }
    return , $result
}

# Pairs for a new group: the files' variables, then the KEY=VALUE arguments
function script:Get-KeeperPropertyFileNewPairs {
    param([string[]] $File, [string[]] $Variable, [string[]] $Note)
    $pairs = [System.Collections.Generic.List[KeeperSecurity.Vault.KeyValuePairEntry]]::new()
    foreach ($path in @($File)) {
        if ([string]::IsNullOrEmpty($path)) { continue }
        $pairs.AddRange([KeeperSecurity.Vault.PropertyFileEditor]::ReadFileStrict($path, $null))
    }
    foreach ($item in (ConvertTo-KeeperPropertyFileAssignments -Variable $Variable -Note $Note -AllowNoteOnly $false)) {
        $pairs.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewPair($item.Key, $item.Value, $(if ($item.Notes) { $item.Notes } else { '' })))
    }
    return , $pairs
}

# Finds the property file record by UID, path or title (classic or Keeper Drive); returns @{ Record; Revision }
function script:Resolve-KeeperPropertyFileRecord {
    param([KeeperSecurity.Vault.VaultOnline] $Vault, [string] $Identifier)

    $record = $null
    [long]$revision = 0
    [KeeperSecurity.Vault.KeeperRecord]$classic = $null
    if ($Vault.TryGetKeeperRecord($Identifier, [ref]$classic)) {
        $record = $classic
        $revision = $classic.Revision
    }
    else {
        [KeeperSecurity.Vault.KeeperNSFRecord]$nsfRecord = $null
        if ($Vault.TryGetKeeperNSFRecord($Identifier, [ref]$nsfRecord)) {
            [KeeperSecurity.Vault.TypedRecord]$typed = $null
            if (-not [KeeperSecurity.Vault.VaultExtensions]::TryConvertKeeperNSFRecordToTypedRecord($nsfRecord, [ref]$typed)) {
                throw [System.ArgumentException]::new("Record $Identifier could not be loaded for edit.")
            }
            $record = $typed
            $revision = $nsfRecord.Revision
        }
        else {
            $objs = @(Get-KeeperChildItem -ObjectType Record | Where-Object Name -eq $Identifier)
            if ($objs.Count -gt 1) { throw [System.ArgumentException]::new("Multiple records match `"$Identifier`". Use the record UID.") }
            if ($objs.Count -eq 1 -and $Vault.TryGetKeeperRecord($objs[0].Uid, [ref]$classic)) {
                $record = $classic
                $revision = $classic.Revision
            }
        }
    }
    if (-not $record) { throw [System.ArgumentException]::new("Record `"$Identifier`" not found.") }
    if ($record -isnot [KeeperSecurity.Vault.TypedRecord] -or -not [KeeperSecurity.Vault.KeyValuePairsUtils]::IsPropertyFileType($record.TypeName)) {
        throw [System.ArgumentException]::new("Record `"$($record.Title)`" is not a property file (record type `"propertyFile`").")
    }
    return @{ Record = $record; Revision = $revision }
}

function script:Save-KeeperPropertyFileRecord {
    param($Vault, $Record)
    $Vault.UpdateRecord($Record).GetAwaiter().GetResult() | Out-Null
}

# Loads the record, applies $Mutate (returns a message) and saves it. Nothing is saved when anything fails.
function script:Update-KeeperPropertyFileRecord {
    param([string] $Identifier, $ExpectedRevision, [scriptblock] $Mutate)

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    try {
        $target = Resolve-KeeperPropertyFileRecord -Vault $vault -Identifier $Identifier
        if ($null -ne $ExpectedRevision -and $target.Revision -ne [long]$ExpectedRevision) {
            throw [System.ArgumentException]::new("The record has changed: its revision is $($target.Revision), not $ExpectedRevision. Nothing was saved.")
        }
        $message = & $Mutate $target.Record
        Save-KeeperPropertyFileRecord -Vault $vault -Record $target.Record
        if ($message) { Write-Host $message }
    }
    catch {
        Write-Error -Message (Get-KeeperPropertyFileErrorMessage $_) -ErrorAction Stop
    }
}

function script:Write-KeeperPropertyFileOutput {
    param([string] $Text, [string] $OutputFile)
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
    $stream = [System.IO.File]::Open($path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        # readable only by the current user on Linux and macOS (Windows relies on the folder's permissions)
        if ($IsWindows -eq $false) {
            try { [System.IO.File]::SetUnixFileMode($path, [System.IO.UnixFileMode]'UserRead, UserWrite') } catch { Write-Warning "Could not restrict permissions on $path; it may be readable by other users." }
        }
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
        $stream.Write($bytes, 0, $bytes.Length)
    }
    finally { $stream.Dispose() }
    Write-Host "Wrote $path"
}

function Get-KeeperPropertyFile {
    <#
    .Synopsis
    Shows or exports the variable groups and variables of a property file record.

    .Parameter Record
    Record UID, path or title (classic or Keeper Drive).

    .Parameter Group
    Variable group id or unique name (default: every group).

    .Parameter Format
    Table (default, one object per variable, values masked unless -Unmask), Json, Env or Properties.
    Json, Env and Properties output holds real values; Env and Properties combine every group in record order,
    like a Keeper Desktop mount.

    .Parameter Unmask
    Show values in Table output.

    .Parameter OutputFile
    Write Json, Env or Properties output to a file readable only by the current user (Linux and macOS).

    .Example
    PS> Get-KeeperPropertyFile "Payments API" -Group production -Format Env -OutputFile ./prod.env
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter()] [string] $Group,
        [Parameter()] [ValidateSet('Table', 'Json', 'Env', 'Properties')] [string] $Format = 'Table',
        [Parameter()] [switch] $Unmask,
        [Parameter()] [string] $OutputFile
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    try {
        $target = Resolve-KeeperPropertyFileRecord -Vault $vault -Identifier $Record
        $typed = $target.Record
        $allGroups = [KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($typed)
        $groups = @($allGroups)
        if ($Group) { $groups = @([KeeperSecurity.Vault.PropertyFileEditor]::FindGroup($allGroups, $Group)) }
        if ($Format -eq 'Table') {
            if ($OutputFile) { throw [System.ArgumentException]::new('-OutputFile needs -Format Json, Env or Properties.') }
            foreach ($g in $groups) {
                foreach ($pair in $g.Pairs) {
                    [PSCustomObject]@{
                        RecordUid = $typed.Uid
                        GroupId   = $g.Id
                        Group     = $g.Name
                        Key       = $pair.Key
                        Value     = [KeeperSecurity.Vault.PropertyFileEditor]::MaskValue($pair.Value, $Unmask.IsPresent)
                        Notes     = $pair.Notes
                    }
                }
            }
            return
        }
        if ($Format -eq 'Json') {
            $items = foreach ($g in $groups) {
                '    {"id": ' + [KeeperSecurity.Vault.PropertyFileEditor]::JsonQuote($g.Id) + ', "name": ' + [KeeperSecurity.Vault.PropertyFileEditor]::JsonQuote($g.Name) +
                ', "pairs": ' + ([KeeperSecurity.Vault.PropertyFileEditor]::ToJsonPairs($g.Pairs).TrimEnd() -replace "`n", "`n    ") + '}'
            }
            $text = "{`n  `"record_uid`": " + [KeeperSecurity.Vault.PropertyFileEditor]::JsonQuote($typed.Uid) +
            ",`n  `"title`": " + [KeeperSecurity.Vault.PropertyFileEditor]::JsonQuote($typed.Title) +
            ",`n  `"revision`": $($target.Revision),`n  `"groups`": [`n" + ($items -join ",`n") + "`n  ]`n}`n"
        }
        else {
            $pairs = [System.Collections.Generic.List[KeeperSecurity.Vault.KeyValuePairEntry]]::new()
            foreach ($g in $groups) {
                foreach ($p in $g.Pairs) {
                    $key = [KeeperSecurity.Vault.KeyValuePairsUtils]::JsTrim($p.Key)
                    if ($key) { $pairs.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewPair($key, $p.Value, $p.Notes)) }
                }
            }
            $text = if ($Format -eq 'Env') { [KeeperSecurity.Vault.PropertyFileEditor]::ToEnv($pairs) } else { [KeeperSecurity.Vault.PropertyFileEditor]::ToProperties($pairs) }
        }
        if ($OutputFile) { Write-KeeperPropertyFileOutput -Text $text -OutputFile $OutputFile } else { $text.TrimEnd("`n") }
    }
    catch {
        Write-Error -Message (Get-KeeperPropertyFileErrorMessage $_) -ErrorAction Stop
    }
}
New-Alias -Name kpf -Value Get-KeeperPropertyFile

function Get-KeeperPropertyFileGroup {
    <#
    .Synopsis
    Lists the variable groups of a property file record (id, name and variable count).

    .Parameter Record
    Record UID, path or title (classic or Keeper Drive).
    #>
    [CmdletBinding()]
    Param ([Parameter(Position = 0, Mandatory = $true)] [string] $Record)

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    try {
        $target = Resolve-KeeperPropertyFileRecord -Vault $vault -Identifier $Record
        foreach ($g in [KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($target.Record)) {
            [PSCustomObject]@{ GroupId = $g.Id; Name = $g.Name; Variables = $g.Pairs.Count; Revision = $target.Revision }
        }
    }
    catch {
        Write-Error -Message (Get-KeeperPropertyFileErrorMessage $_) -ErrorAction Stop
    }
}

function New-KeeperPropertyFile {
    <#
    .Synopsis
    Creates a property file record with one variable group.

    .Parameter Title
    Record title.

    .Parameter Variable
    KEY=VALUE variables. Use $BASE64:<base64> for values with awkward characters.

    .Parameter File
    .env, .properties, .json, .yaml or .toml file to load (all or nothing: any unusable line fails with line numbers).

    .Parameter Note
    KEY=NOTE for a variable given with -Variable.

    .Parameter GroupName
    Name of the variable group.

    .Parameter Folder
    Classic or Keeper Drive folder (default: the current folder).

    .Example
    PS> New-KeeperPropertyFile "Payments API" -Folder Shared/Apps -GroupName production -File ./prod.env
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Title,
        [Parameter(Position = 1, ValueFromRemainingArguments = $true)] [string[]] $Variable,
        [Parameter()] [string[]] $File,
        [Parameter()] [string[]] $Note,
        [Parameter()] [string] $GroupName,
        [Parameter()] [string] $Folder
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    try {
        $Title = [KeeperSecurity.Vault.KeyValuePairsUtils]::JsTrim($Title)
        if (-not $Title) { throw [System.ArgumentException]::new('A title is required.') }
        $pairs = Get-KeeperPropertyFileNewPairs -File $File -Variable $Variable -Note $Note
        $pairs = [KeeperSecurity.Vault.KeyValuePairsUtils]::PersistPairs($pairs, 'the group')
        $name = [KeeperSecurity.Vault.KeyValuePairsUtils]::JsTrim($GroupName)

        $nsfFolder = $null
        $folderUid = $Script:Context.CurrentFolder
        if ($Folder) {
            $classicFolder = tryResolveKeeperFolder -Identifier $Folder -Vault $vault -SupportPaths
            if ($classicFolder) { $folderUid = $classicFolder.FolderUid }
            else {
                $nsfFolder = resolveKeeperNSFFolder -Identifier $Folder -Vault $vault
                if (-not $nsfFolder) { throw [System.ArgumentException]::new("Folder `"$Folder`" not found or not accessible") }
            }
        }

        if ($nsfFolder) {
            $spec = 'keyValuePairs=$JSON:' + [KeeperSecurity.Vault.PropertyFileEditor]::ToJsonGroup($name, $pairs)
            Add-KeeperNSFRecord -Title $Title -RecordType propertyFile -Folder $nsfFolder.FolderUid -Fields @($spec)
            return
        }

        $record = New-Object KeeperSecurity.Vault.TypedRecord 'propertyFile'
        [KeeperSecurity.Utils.RecordTypesUtils]::AdjustTypedRecord($vault, $record)
        $record.Title = $Title
        [void][KeeperSecurity.Vault.PropertyFileEditor]::AddGroup($record, $name, $pairs)
        $created = $vault.CreateRecord($record, $folderUid).GetAwaiter().GetResult()
        Write-Host "Record created: $($created.Uid)"
    }
    catch {
        Write-Error -Message (Get-KeeperPropertyFileErrorMessage $_) -ErrorAction Stop
    }
}

function Set-KeeperPropertyFileVariable {
    <#
    .Synopsis
    Adds variables or changes their values and notes. Other variables are untouched; new ones go last.

    .Parameter Record
    Record UID, path or title.

    .Parameter Variable
    KEY=VALUE variables. Use $BASE64:<base64> for values with awkward characters.

    .Parameter Note
    KEY=NOTE. For a variable that is not in -Variable this only changes its note.

    .Parameter Group
    Variable group id or unique name (default: the first group).

    .Parameter ExpectedRevision
    Fail without changes when the record revision differs.

    .Example
    PS> Set-KeeperPropertyFileVariable "Payments API" -Group staging LOG_LEVEL=debug -Note LOG_LEVEL=temporary
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter(Position = 1, ValueFromRemainingArguments = $true)] [string[]] $Variable,
        [Parameter()] [string[]] $Note,
        [Parameter()] [string] $Group,
        [Parameter()] [Nullable[long]] $ExpectedRevision
    )

    $assignments = $null
    try { $assignments = ConvertTo-KeeperPropertyFileAssignments -Variable $Variable -Note $Note -AllowNoteOnly $true }
    catch { Write-Error -Message (Get-KeeperPropertyFileErrorMessage $_) -ErrorAction Stop }
    if ($assignments.Count -eq 0) { Write-Error -Message 'Give at least one KEY=VALUE.' -ErrorAction Stop }

    Update-KeeperPropertyFileRecord -Identifier $Record -ExpectedRevision $ExpectedRevision -Mutate {
        param($typed)
        $g = [KeeperSecurity.Vault.PropertyFileEditor]::FindGroup([KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($typed), $Group)
        $updated = 0
        $added = 0
        foreach ($a in $assignments) {
            # PowerShell turns $null into '' for string arguments; [NullString] keeps null (= leave the value or note as it is)
            $value = [System.Management.Automation.Language.NullString]::Value
            if ($null -ne $a.Value) { $value = [string]$a.Value }
            $notes = [System.Management.Automation.Language.NullString]::Value
            if ($null -ne $a.Notes) { $notes = [string]$a.Notes }
            if ([KeeperSecurity.Vault.PropertyFileEditor]::SetVariable($g, $a.Key, $value, $notes)) { $added++ } else { $updated++ }
        }
        "Variable group $([KeeperSecurity.Vault.PropertyFileEditor]::GroupLabel($g)): $updated updated, $added added."
    }
}

function Remove-KeeperPropertyFileVariable {
    <#
    .Synopsis
    Deletes variables from a variable group.

    .Parameter Record
    Record UID, path or title.

    .Parameter Key
    Variable names.

    .Parameter Group
    Variable group id or unique name (default: the first group).

    .Parameter ExpectedRevision
    Fail without changes when the record revision differs.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter(Position = 1, Mandatory = $true, ValueFromRemainingArguments = $true)] [string[]] $Key,
        [Parameter()] [string] $Group,
        [Parameter()] [Nullable[long]] $ExpectedRevision
    )

    Update-KeeperPropertyFileRecord -Identifier $Record -ExpectedRevision $ExpectedRevision -Mutate {
        param($typed)
        $g = [KeeperSecurity.Vault.PropertyFileEditor]::FindGroup([KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($typed), $Group)
        $missing = @([KeeperSecurity.Vault.PropertyFileEditor]::RemoveVariables($g, $Key))
        if ($missing.Count -eq @($Key).Count) { throw [System.ArgumentException]::new("None of the variables exist in the group: $($missing -join ', ')") }
        "Variable group $([KeeperSecurity.Vault.PropertyFileEditor]::GroupLabel($g)): $(@($Key).Count - $missing.Count) removed" + $(if ($missing.Count) { "; not found: $($missing -join ', ')." } else { '.' })
    }
}

function Rename-KeeperPropertyFileVariable {
    <#
    .Synopsis
    Renames a variable, keeping its value, note and position.

    .Parameter Record
    Record UID, path or title.

    .Parameter OldKey
    Current name.

    .Parameter NewKey
    New name.

    .Parameter Group
    Variable group id or unique name (default: the first group).

    .Parameter ExpectedRevision
    Fail without changes when the record revision differs.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter(Position = 1, Mandatory = $true)] [string] $OldKey,
        [Parameter(Position = 2, Mandatory = $true)] [string] $NewKey,
        [Parameter()] [string] $Group,
        [Parameter()] [Nullable[long]] $ExpectedRevision
    )

    Update-KeeperPropertyFileRecord -Identifier $Record -ExpectedRevision $ExpectedRevision -Mutate {
        param($typed)
        $g = [KeeperSecurity.Vault.PropertyFileEditor]::FindGroup([KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($typed), $Group)
        [KeeperSecurity.Vault.PropertyFileEditor]::RenameVariable($g, $OldKey, $NewKey)
        "Renamed `"$OldKey`" to `"$NewKey`" in $([KeeperSecurity.Vault.PropertyFileEditor]::GroupLabel($g))."
    }
}

function Add-KeeperPropertyFileGroup {
    <#
    .Synopsis
    Adds a variable group (its id is printed).

    .Parameter Record
    Record UID, path or title.

    .Parameter Variable
    KEY=VALUE variables.

    .Parameter Name
    Group name.

    .Parameter File
    File to load. Repeatable.

    .Parameter Note
    KEY=NOTE for a variable given with -Variable.

    .Parameter ExpectedRevision
    Fail without changes when the record revision differs.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter(Position = 1, ValueFromRemainingArguments = $true)] [string[]] $Variable,
        [Parameter()] [string] $Name,
        [Parameter()] [string[]] $File,
        [Parameter()] [string[]] $Note,
        [Parameter()] [Nullable[long]] $ExpectedRevision
    )

    Update-KeeperPropertyFileRecord -Identifier $Record -ExpectedRevision $ExpectedRevision -Mutate {
        param($typed)
        $pairs = Get-KeeperPropertyFileNewPairs -File $File -Variable $Variable -Note $Note
        $g = [KeeperSecurity.Vault.PropertyFileEditor]::AddGroup($typed, $Name, $pairs)
        "Added variable group $([KeeperSecurity.Vault.PropertyFileEditor]::GroupLabel($g)) with $($g.Pairs.Count) variable(s)."
    }
}

function Rename-KeeperPropertyFileGroup {
    <#
    .Synopsis
    Renames a variable group; its id does not change.

    .Parameter Record
    Record UID, path or title.

    .Parameter Group
    Variable group id or unique name.

    .Parameter Name
    New group name.

    .Parameter ExpectedRevision
    Fail without changes when the record revision differs.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter(Mandatory = $true)] [string] $Group,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter()] [Nullable[long]] $ExpectedRevision
    )

    Update-KeeperPropertyFileRecord -Identifier $Record -ExpectedRevision $ExpectedRevision -Mutate {
        param($typed)
        $g = [KeeperSecurity.Vault.PropertyFileEditor]::FindGroup([KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($typed), $Group)
        [KeeperSecurity.Vault.PropertyFileEditor]::RenameGroup($g, $Name)
        "Renamed variable group $([KeeperSecurity.Vault.PropertyFileEditor]::GroupLabel($g))."
    }
}

function Remove-KeeperPropertyFileGroup {
    <#
    .Synopsis
    Deletes a variable group, or every group with -All. A property file always keeps one (empty) group.

    .Parameter Record
    Record UID, path or title.

    .Parameter Group
    Variable group id or unique name.

    .Parameter All
    Delete every group.

    .Parameter ExpectedRevision
    Fail without changes when the record revision differs.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter()] [string] $Group,
        [Parameter()] [switch] $All,
        [Parameter()] [Nullable[long]] $ExpectedRevision
    )

    if ($All.IsPresent -eq [bool]$Group) { Write-Error -Message 'Give either -Group or -All.' -ErrorAction Stop }
    Update-KeeperPropertyFileRecord -Identifier $Record -ExpectedRevision $ExpectedRevision -Mutate {
        param($typed)
        $removed = [KeeperSecurity.Vault.PropertyFileEditor]::RemoveGroups($typed, $Group, $All.IsPresent)
        "Removed $removed variable group(s); a property file always keeps at least one group."
    }
}

function Import-KeeperPropertyFile {
    <#
    .Synopsis
    Imports local .env, .properties, .json, .yaml or .toml files into a variable group.

    .Parameter Record
    Record UID, path or title.

    .Parameter File
    File to import. Several files can be given with -Mode Append.

    .Parameter Format
    env, properties, json, yaml or toml (default: from the file name).

    .Parameter Mode
    Replace (default) and Merge are all or nothing: any unusable line, repeated name, file over 512 KiB or group over 10,000
    variables fails with line numbers (never values). Replace makes the group hold exactly the file's variables; Merge updates
    names in place, adds new ones at the end and can delete names with -RemoveKey.
    Append follows the Vault's import dialog: unusable lines are skipped and reported, the variables are added after the existing
    ones, and a name with a different value is a conflict settled by -OnConflict.

    .Parameter Group
    Variable group id or unique name (default: the first group).

    .Parameter NewGroup
    Import into a new group with this name.

    .Parameter RemoveKey
    Names to delete (Merge only).

    .Parameter OnConflict
    Append only: Fail (default, lists the names), KeepExisting (the group's value, or the first in the files) or KeepImported.

    .Parameter ExpectedRevision
    Fail without changes when the record revision differs.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter(Mandatory = $true)] [string[]] $File,
        [Parameter()] [ValidateSet('env', 'properties', 'json', 'yaml', 'toml')] [string] $Format,
        [Parameter()] [ValidateSet('Replace', 'Merge', 'Append')] [string] $Mode = 'Replace',
        [Parameter()] [string] $Group,
        [Parameter()] [string] $NewGroup,
        [Parameter()] [string[]] $RemoveKey,
        [Parameter()] [ValidateSet('Fail', 'KeepExisting', 'KeepImported')] [string] $OnConflict = 'Fail',
        [Parameter()] [Nullable[long]] $ExpectedRevision
    )

    $hasNewGroup = $PSBoundParameters.ContainsKey('NewGroup')
    Update-KeeperPropertyFileRecord -Identifier $Record -ExpectedRevision $ExpectedRevision -Mutate {
        param($typed)
        $importMode = [KeeperSecurity.Vault.PropertyFileImportMode]$Mode
        $policy = [KeeperSecurity.Vault.PropertyFileConflictPolicy]$OnConflict
        $files = @($File | Where-Object { $_ })
        if ($files.Count -gt 1 -and $importMode -ne 'Append') { throw [System.ArgumentException]::new('Several files can only be used with -Mode Append.') }
        $removeKeys = @()
        if ($null -ne $RemoveKey) { $removeKeys = @($RemoveKey | ForEach-Object { [KeeperSecurity.Vault.KeyValuePairsUtils]::JsTrim($_) }) }
        if ($removeKeys | Where-Object { -not $_ }) { throw [System.ArgumentException]::new('-RemoveKey needs a non-empty name.') }
        if ($removeKeys.Count -gt 0 -and $importMode -ne 'Merge') { throw [System.ArgumentException]::new('-RemoveKey can only be used with -Mode Merge.') }
        if ($policy -ne 'Fail' -and $importMode -ne 'Append') { throw [System.ArgumentException]::new('-OnConflict can only be used with -Mode Append.') }
        if ($hasNewGroup -and $Group) { throw [System.ArgumentException]::new('Give either -Group or -NewGroup.') }
        if ($hasNewGroup -and $importMode -eq 'Merge') { throw [System.ArgumentException]::new('-NewGroup cannot be combined with -Mode Merge.') }

        $incoming = [System.Collections.Generic.List[KeeperSecurity.Vault.KeyValuePairEntry]]::new()
        foreach ($path in $files) {
            if ($importMode -eq 'Append') {
                [System.Collections.Generic.List[string]]$warnings = $null
                $incoming.AddRange([KeeperSecurity.Vault.PropertyFileEditor]::ReadFileLenient($path, [ref]$warnings, $Format))
                foreach ($w in $warnings) { Write-Host "Skipped: $w" }
            }
            else {
                $incoming.AddRange([KeeperSecurity.Vault.PropertyFileEditor]::ReadFileStrict($path, $Format))
            }
        }
        $imported = @($incoming | ForEach-Object { $_.Key })
        if ($removeKeys | Where-Object { $imported -ccontains $_ }) { throw [System.ArgumentException]::new('A name cannot be both imported and removed.') }

        $groups = [KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($typed)
        if ($hasNewGroup) {
            $g = [KeeperSecurity.Vault.KeyValuePairsUtils]::NewGroup([System.Collections.Generic.List[KeeperSecurity.Vault.KeyValuePairEntry]]::new(), $NewGroup)
            $groups.Add($g)
        }
        else {
            $g = [KeeperSecurity.Vault.PropertyFileEditor]::FindGroup($groups, $Group)
        }
        [KeeperSecurity.Vault.PropertyFileEditor]::ImportVariables($g, $incoming, $importMode, [string[]]$removeKeys, $policy)
        "Imported $($incoming.Count) variable(s) into variable group $([KeeperSecurity.Vault.PropertyFileEditor]::GroupLabel($g)); it now holds $($g.Pairs.Count) variable(s)."
    }
}

function Resolve-KeeperPropertyFileDuplicate {
    <#
    .Synopsis
    Keeps one value per variable name that repeats with different values.

    .Parameter Record
    Record UID, path or title.

    .Parameter Keep
    First or Last.

    .Parameter Group
    Variable group id or unique name (default: every group).

    .Parameter ExpectedRevision
    Fail without changes when the record revision differs.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Position = 0, Mandatory = $true)] [string] $Record,
        [Parameter(Mandatory = $true)] [ValidateSet('First', 'Last')] [string] $Keep,
        [Parameter()] [string] $Group,
        [Parameter()] [Nullable[long]] $ExpectedRevision
    )

    Update-KeeperPropertyFileRecord -Identifier $Record -ExpectedRevision $ExpectedRevision -Mutate {
        param($typed)
        $groups = [KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($typed)
        $selected = if ($Group) { @([KeeperSecurity.Vault.PropertyFileEditor]::FindGroup($groups, $Group)) } else { @($groups) }
        $resolved = @(foreach ($g in $selected) { [KeeperSecurity.Vault.PropertyFileEditor]::ResolveDuplicates($g, $Keep -eq 'First') })
        if ($resolved.Count -eq 0) { 'No variable name repeats with different values.' } else { "Resolved: $($resolved -join ', ')." }
    }
}
