#requires -Version 5.1

function script:Format-KeeperConversionLabel {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return '' }
    $builder = New-Object System.Text.StringBuilder
    foreach ($character in $Text.ToCharArray()) {
        $value = [int]$character
        if ($value -lt 32 -or ($value -ge 127 -and $value -le 159)) {
            [void]$builder.Append(('{0}u{1:X4}' -f '\', $value))
        }
        else { [void]$builder.Append($character) }
    }
    return $builder.ToString()
}

function script:Get-KeeperNSFConversionPath {
    param([KeeperSecurity.Vault.VaultOnline]$Vault, [KeeperSecurity.Vault.FolderNode]$Folder)
    $names = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $current = $Folder
    while ($current -and $seen.Add($current.FolderUid)) {
        $names.Insert(0, (Format-KeeperConversionLabel $current.Name))
        [KeeperSecurity.Vault.FolderNode]$parent = $null
        if (-not $current.ParentUid -or -not $Vault.TryGetKeeperNSFFolder($current.ParentUid, [ref]$parent)) { break }
        $current = $parent
    }
    return '/' + ($names -join '/')
}

function script:Resolve-KeeperNSFConversionDestination {
    param([KeeperSecurity.Vault.VaultOnline]$Vault, [string]$Identifier, [bool]$Force)
    if ([string]::IsNullOrWhiteSpace($Identifier) -or $Identifier -eq '/' -or $Identifier -ieq 'root') { return $null }
    [KeeperSecurity.Vault.FolderNode]$folder = $null
    if ($Vault.TryResolveKeeperNSFFolderReference($Identifier, [ref]$folder)) { return $folder.FolderUid }
    if ($Identifier.Contains('/') -or $Identifier.Contains('\')) {
        throw "NSF destination '$Identifier' was not found. Specify a valid UID or full path."
    }
    $matches = @($Vault.KeeperNSFFolderNodes | Where-Object { $_.Name -ieq $Identifier } | Sort-Object FolderUid)
    if ($matches.Count -eq 0) { throw "NSF destination '$Identifier' was not found." }
    if ($Force) { throw "NSF destination '$Identifier' is ambiguous. Specify a UID or full path." }
    Write-Host "Select NSF destination '$Identifier':"
    for ($index = 0; $index -lt $matches.Count; $index++) {
        Write-Host ('  {0}. {1} ({2})' -f ($index + 1), (Get-KeeperNSFConversionPath $Vault $matches[$index]), $matches[$index].FolderUid)
    }
    $choice = Read-Host 'Enter number or q to cancel'
    if ($choice -eq 'q') { return '__CANCEL__' }
    [int]$selected = 0
    if (-not [int]::TryParse($choice, [ref]$selected) -or $selected -lt 1 -or $selected -gt $matches.Count) {
        throw 'Invalid destination selection; conversion cancelled.'
    }
    return $matches[$selected - 1].FolderUid
}

function ConvertTo-KeeperNSFFolder {
    <#
    .SYNOPSIS
    Converts a Classic folder tree to Keeper NSF.
    .DESCRIPTION
    Previews the structure, permissions, application shares, record placements and PAM skips.
    The Classic source is deleted only after complete conversion and a separate confirmation.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0)][ValidateNotNullOrEmpty()][string]$Source,
        [Parameter()][Alias('Folder')][string]$FolderUid,
        [Parameter()][switch]$DryRun,
        [Parameter()][switch]$Retry,
        [Parameter()][switch]$Force
    )
    try {
        if ($Retry -and $Force) { throw '-Retry cannot be combined with -Force.' }
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        [KeeperSecurity.Vault.FolderNode]$sourceFolder = $null
        if (-not $vault.TryGetFolder($Source, [ref]$sourceFolder)) {
            if ($Source.Contains('/') -or $Source.Contains('\')) {
                $sourceFolder = tryResolveKeeperFolder -Identifier $Source -Vault $vault -SupportPaths
            }
            else {
                $matches = @($vault.Folders | Where-Object { $_.Name -ieq $Source } | Select-Object -First 2)
                if ($matches.Count -gt 1) { throw "Classic source '$Source' is ambiguous. Specify its UID or full path." }
                if ($matches.Count -eq 1) { $sourceFolder = $matches[0] }
            }
        }
        if (-not $sourceFolder -or -not $sourceFolder.FolderUid) { throw "Classic source '$Source' was not found or is ambiguous." }
        $destinationUid = $null
        if ($PSBoundParameters.ContainsKey('FolderUid')) {
            $destinationUid = Resolve-KeeperNSFConversionDestination -Vault $vault -Identifier $FolderUid -Force $Force.IsPresent
            if ($destinationUid -eq '__CANCEL__') { return }
        }
        Write-Host '[1/6] Planning and checking the Classic source...'
        $plan = $vault.PlanClassicFolderToKeeperNSFForPowerCommander($sourceFolder.FolderUid, $destinationUid, $Retry.IsPresent)
        Write-Host 'Classic-to-NSF folder conversion preview'
        Write-Host ('Source: {0} ({1})' -f (Format-KeeperConversionLabel $sourceFolder.Name), $plan.SourceUid)
        [KeeperSecurity.Vault.FolderNode]$destinationFolder = $null
        $destinationLabel = if ($destinationUid -and $vault.TryGetKeeperNSFFolder($destinationUid, [ref]$destinationFolder)) {
            '{0} ({1})' -f (Get-KeeperNSFConversionPath $vault $destinationFolder), $destinationUid
        }
        else { 'NSF root' }
        Write-Host ('Destination: {0}' -f $destinationLabel)
        Write-Host ('Folders: {0}; records: {1}; PAM skipped: {2}' -f $plan.Folders.Count, $plan.RecordUids.Count, $plan.SkippedPamRecordUids.Count)
        $destinationDepth = $plan.Folders[0].TargetDepth - 1
        foreach ($entry in $plan.Folders) {
            $indent = '  ' * ($entry.TargetDepth - 1)
            $flatten = if ($entry.SourceDepth -gt ($entry.TargetDepth - $destinationDepth)) { ' [flattened]' } else { '' }
            $parentLabel = if ($entry.TargetParentSourceUid) { $entry.TargetParentSourceUid } elseif ($destinationUid) { $destinationUid } else { 'NSF root' }
            Write-Host ('{0}{1} ({2}) -> parent {3}, depth {4}, records {5}{6}' -f $indent, (Format-KeeperConversionLabel $entry.Name), $entry.SourceUid, $parentLabel, $entry.TargetDepth, $entry.RecordUids.Count, $flatten)
        }
        if ($plan.SkippedPamRecordUids.Count -gt 0) {
            Write-Warning ('PAM records will remain in Classic: ' + ($plan.SkippedPamRecordUids -join ', '))
        }
        if ($DryRun) { return $plan }
        if ($Retry) {
            Write-Host 'Reviewing same-name NSF folders for retry...'
            $selected = 0
            $usedCandidates = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($entry in $plan.Folders) {
                $candidates = @($vault.GetClassicFolderRetryCandidates($plan, $entry.SourceUid) | Where-Object { -not $usedCandidates.Contains($_) })
                if ($candidates.Count -eq 0) { continue }
                Write-Host ('Matching folder for {0} ({1}):' -f (Format-KeeperConversionLabel $entry.Name), $entry.SourceUid)
                for ($index = 0; $index -lt $candidates.Count; $index++) {
                    [KeeperSecurity.Vault.FolderNode]$candidate = $null
                    [void]$vault.TryGetKeeperNSFFolder($candidates[$index], [ref]$candidate)
                    $recordMatches = @($entry.RecordUids | Where-Object { $candidate.Records.Contains($_) }).Count
                    Write-Host ('  {0}. {1} ({2}), {3} matching record(s)' -f ($index + 1), (Get-KeeperNSFConversionPath $vault $candidate), $candidates[$index], $recordMatches)
                }
                $choice = Read-Host 'Enter candidate number, n to create new, or q to cancel'
                if ($choice -eq 'q') { return }
                if ($choice -eq 'n') { continue }
                [int]$number = 0
                if (-not [int]::TryParse($choice, [ref]$number) -or $number -lt 1 -or $number -gt $candidates.Count) {
                    throw 'Invalid retry selection; conversion cancelled.'
                }
                $entry.ReuseFolderUid = $candidates[$number - 1]
                [void]$usedCandidates.Add($entry.ReuseFolderUid)
                $selected++
            }
            if ($selected -gt 0) {
                $reuse = Read-Host "Reuse $selected selected NSF folder(s)? [y/N]"
                if ($reuse -ne 'y') { foreach ($entry in $plan.Folders) { $entry.ReuseFolderUid = $null } }
            }
        }
        $oldPreference = $ConfirmPreference
        try {
            if ($Force) { $ConfirmPreference = 'None' }
            if (-not $PSCmdlet.ShouldProcess($plan.SourceUid, 'Convert Classic folder tree to Keeper NSF')) { return }
        }
        finally { $ConfirmPreference = $oldPreference }
        $stageMessages = @{
            2 = 'Creating NSF folder structure...'
            3 = 'Migrating folder permissions and application shares...'
            4 = 'Converting records and preserving placements and record shares...'
            5 = 'Verifying conversion results...'
        }
        $conversionTask = $vault.BeginClassicFolderToKeeperNSFForPowerCommander($plan)
        $lastStage = 1
        while ($true) {
            $currentStage = [Math]::Min([int]$plan.Stage, 5)
            for ($stage = $lastStage + 1; $stage -le $currentStage; $stage++) {
                Write-Host ('[{0}/6] {1}' -f $stage, $stageMessages[$stage])
            }
            $lastStage = $currentStage
            if ($conversionTask.IsCompleted) { break }
            Start-Sleep -Milliseconds 200
        }
        $result = $conversionTask.GetAwaiter().GetResult()
        if (-not $result.Complete) {
            Write-Warning 'Conversion is partial. The Classic source was retained. Review the issues and retry.'
            if ($result.StatusVerified) {
                Write-Host ('Records confirmed in NSF: {0}; records still placed in Classic: {1}; folders created: {2}; folders reused: {3}.' -f $result.ConfirmedRecords, $result.RecordsStillInClassic, ($result.Folders.Count - $result.ReusedFolders), $result.ReusedFolders)
            }
            foreach ($issue in $result.Issues) { Write-Warning (Format-KeeperConversionLabel $issue) }
            Write-Host ('Retry: nsf-convert-folder {0} -Retry{1}' -f $result.SourceUid, $(if ($result.DestinationUid) { ' -FolderUid ' + $result.DestinationUid } else { '' }))
            return $result
        }
        Write-Host ('Converted {0} record(s); created {1} folder(s); reused {2} folder(s).' -f $result.ConvertedRecords, ($result.Folders.Count - $result.ReusedFolders), $result.ReusedFolders)
        if ($result.SkippedPamRecordUids.Count -gt 0) {
            Write-Warning 'Classic source retained because PAM records were skipped.'
            return $result
        }
        $delete = $Force.IsPresent
        if (-not $delete) { $delete = (Read-Host 'Conversion succeeded. Delete the Classic source tree? [y/N]') -eq 'y' }
        if ($delete) {
            Write-Host '[6/6] Deleting the Classic source after final verification...'
            $result = $vault.DeleteClassicFolderAfterKeeperNSFConversionForPowerCommander($plan)
            if (-not $result.SourceDeleted) { Write-Warning 'Classic source was retained; deletion could not be verified.' }
        }
        else { Write-Host '[6/6] Classic source retained.' }
        return $result
    }
    catch { $PSCmdlet.ThrowTerminatingError($_) }
}

New-Alias -Name nsf-convert-folder -Value ConvertTo-KeeperNSFFolder
