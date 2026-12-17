#requires -Version 5.1

. "$PSScriptRoot/NsfConversionHelpers.ps1"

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
        [Parameter()][Alias('Folder')][ValidateNotNullOrEmpty()][string]$FolderUid,
        [Parameter()][switch]$DryRun,
        [Parameter()][switch]$Retry,
        [Parameter()][switch]$Force
    )
    $plan = $null
    $conversionTask = $null
    try {
        if ($Retry -and $Force) { throw '-Retry cannot be combined with -Force.' }
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        $sourceFolder = [KeeperSecurity.Vault.KeeperNSFFolderConversionHelpers]::ResolveClassicFolderReference(
            $vault, $Source, $Script:Context.CurrentFolder)
        $destinationUid = $null
        if ($PSBoundParameters.ContainsKey('FolderUid')) {
            $cancelled = $false
            $destinationUid = Resolve-KeeperNSFConversionDestination -Vault $vault -Identifier $FolderUid -Force $Force.IsPresent -Cancelled ([ref]$cancelled)
            if ($cancelled) { return }
        }
        $plan = $vault.PlanClassicFolderToKeeperNSFForPowerCommander($sourceFolder.FolderUid, $destinationUid, $Retry.IsPresent)
        Write-Host 'Classic-to-NSF folder conversion preview'
        Write-Warning 'Record conversion is permanent. After verification, deleting the Classic source permanently removes its remaining folder tree.'
        Write-Host ('Source: {0} ({1})' -f (Format-KeeperConversionLabel $sourceFolder.Name), $plan.SourceUid)
        [KeeperSecurity.Vault.FolderNode]$destinationFolder = $null
        $destinationLabel = if ($destinationUid -and $vault.TryGetKeeperNSFFolder($destinationUid, [ref]$destinationFolder)) {
            '{0} ({1})' -f (Get-KeeperNSFConversionPath $vault $destinationFolder), $destinationUid
        }
        else { 'NSF root' }
        Write-Host ('Destination: {0}' -f $destinationLabel)
        if ($plan.DestinationAccess.Count -gt 0) {
            Write-Host 'Destination access that converted items may inherit:'
            foreach ($accessor in $plan.DestinationAccess) {
                $origin = if ($accessor.Inherited) { 'inherited' } else { 'direct' }
                Write-Host ('  {0}: {1} - {2} ({3})' -f (Format-KeeperConversionLabel $accessor.Type), (Format-KeeperConversionLabel $accessor.Accessor), (Format-KeeperConversionLabel $accessor.Role), $origin)
            }
        }
        Write-Host ('Folders: {0}; records: {1}; PAM skipped: {2}' -f $plan.Folders.Count, $plan.RecordUids.Count, $plan.SkippedPamRecordUids.Count)
        $destinationDepth = $plan.Folders[0].TargetDepth - 1
        $flattenedCount = @($plan.Folders | Where-Object { $_.SourceDepth -gt ($_.TargetDepth - $destinationDepth) }).Count
        if ($flattenedCount -gt 0) {
            Write-Warning "$flattenedCount folder(s) exceed the available NSF depth and will be moved up to a shallower level. The folder structure will change."
        }
        foreach ($entry in $plan.Folders) {
            $indent = '  ' * ($entry.TargetDepth - 1)
            $flatten = if ($entry.SourceDepth -gt ($entry.TargetDepth - $destinationDepth)) { ' [flattened]' } else { '' }
            $parentLabel = if ($entry.TargetParentSourceUid) { $entry.TargetParentSourceUid } elseif ($destinationUid) { $destinationUid } else { 'NSF root' }
            Write-Host ('{0}{1} ({2}) -> parent {3}, depth {4}, records {5}{6}' -f $indent, (Format-KeeperConversionLabel $entry.Name), $entry.SourceUid, $parentLabel, $entry.TargetDepth, $entry.RecordUids.Count, $flatten)
        }
        if ($plan.SkippedPamRecordUids.Count -gt 0) {
            Write-Warning ('PAM records will remain in Classic: ' + ($plan.SkippedPamRecordUids -join ', '))
        }
        foreach ($warning in $plan.Warnings) { Write-Warning (Format-KeeperConversionLabel $warning) }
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
                    $recordMatches = @($entry.RecordUids | Where-Object { $null -ne $candidate -and @($candidate.Records) -contains $_ }).Count
                    $candidatePath = if ($null -ne $candidate) { Get-KeeperNSFConversionPath $vault $candidate } else { $candidates[$index] }
                    Write-Host ('  {0}. {1} ({2}), {3} matching record(s)' -f ($index + 1), $candidatePath, $candidates[$index], $recordMatches)
                }
                $choice = Read-Host 'Enter number, 0 to create new, or q to cancel'
                if ($choice -eq 'q') { return }
                if ($choice -eq '0') { continue }
                [int]$number = 0
                if (-not [int]::TryParse($choice, [ref]$number) -or $number -lt 1 -or $number -gt $candidates.Count) {
                    throw 'Invalid retry selection; conversion cancelled.'
                }
                $entry.ReuseFolderUid = $candidates[$number - 1]
                [void]$usedCandidates.Add($entry.ReuseFolderUid)
                $selected++
            }
            if ($selected -gt 0) {
                $reuse = Read-Host "Reuse $selected selected NSF folder(s)? (yes/No)"
                if ($reuse -ne 'yes') { foreach ($entry in $plan.Folders) { $entry.ReuseFolderUid = $null } }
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
            4 = "Converting $($plan.RecordUids.Count) supported Classic record(s)..."
            5 = 'Applying record permissions and preserving placements and app shares...'
            6 = 'Verifying conversion results...'
        }
        $conversionTask = $vault.BeginClassicFolderToKeeperNSFForPowerCommander($plan)
        $lastStage = 1
        while ($true) {
            $currentStage = [Math]::Min([int]$plan.Stage, 6)
            for ($stage = $lastStage + 1; $stage -le $currentStage; $stage++) {
                Write-Host ('[{0}/6] {1}' -f ($stage - 1), $stageMessages[$stage])
            }
            $lastStage = $currentStage
            if ($conversionTask.IsCompleted) { break }
            Start-Sleep -Milliseconds 200
        }
        $result = $conversionTask.GetAwaiter().GetResult()
        foreach ($warning in $result.Warnings) { Write-Warning (Format-KeeperConversionLabel $warning) }
        if (-not $result.Complete) {
            Write-Warning 'Conversion is partial. The Classic source was retained. Review the issues and retry.'
            Write-Host ('Records confirmed in NSF: {0}' -f $result.ConfirmedRecordUids.Count)
            foreach ($uid in $result.ConfirmedRecordUids) { Write-Host "  $uid" }
            Write-Host ('Records still placed in Classic: {0}' -f $result.ClassicRecordUids.Count)
            foreach ($uid in $result.ClassicRecordUids) { Write-Host "  $uid" }
            Write-Host ('Records with unconfirmed conversion result: {0}' -f $result.UnconfirmedRecordUids.Count)
            foreach ($uid in $result.UnconfirmedRecordUids) { Write-Host "  $uid" }
            if (-not $result.StatusVerified) {
                Write-Host 'Record status was read from the current cache; final sync verification did not complete.'
            }
            $createdCount = @($result.Folders | Where-Object { $_.TargetUid -and -not $_.ReuseFolderUid }).Count
            Write-Host ('Folders created: {0}; folders reused: {1}. No rollback was attempted.' -f $createdCount, $result.ReusedFolders)
            foreach ($issue in $result.Issues) { Write-Warning (Format-KeeperConversionLabel $issue) }
            Write-Host ('Retry: ConvertTo-KeeperNSFFolder "{0}" -Retry{1}' -f $result.SourceUid, $(if ($result.DestinationUid) { ' -FolderUid "' + $result.DestinationUid + '"' } else { '' }))
            Write-Host 'Verify the Classic and NSF trees before deleting the source.'
            return $result
        }
        Write-Host ('Converted {0} record(s); created {1} folder(s); reused {2} folder(s).' -f $result.ConvertedRecords, ($result.Folders.Count - $result.ReusedFolders), $result.ReusedFolders)
        if ($result.SkippedPamRecordUids.Count -gt 0) {
            Write-Warning 'Classic source retained because PAM records were skipped.'
            return $result
        }
        $delete = (Read-Host 'Conversion succeeded. Delete the Classic source tree? (yes/No)') -eq 'yes'
        if ($delete) {
            Write-Host '[6/6] Deleting the Classic source after final verification...'
            $result = $vault.DeleteClassicFolderAfterKeeperNSFConversionForPowerCommander($plan)
            if (-not $result.SourceDeleted) { Write-Warning 'Classic source was retained; deletion could not be verified.' }
        }
        else { Write-Host '[6/6] Classic source retained.' }
        return $result
    }
    catch {
        if ($null -ne $plan -and $null -ne $conversionTask -and $plan.Stage -ge 2) {
            Write-Warning 'Conversion stopped before final verification. The Classic source was retained.'
            Write-Host ('Records confirmed in NSF: {0}; still placed in Classic: {1}; unconfirmed: {2}.' -f
                $plan.ConfirmedRecordUids.Count, $plan.ClassicRecordUids.Count, $plan.UnconfirmedRecordUids.Count)
            $createdCount = @($plan.Folders | Where-Object { $_.TargetUid -and -not $_.ReuseFolderUid }).Count
            Write-Host ('Folders created: {0}; folders reused: {1}.' -f $createdCount, $plan.ReusedFolders)
            foreach ($warning in $plan.Warnings) { Write-Warning (Format-KeeperConversionLabel $warning) }
            foreach ($issue in $plan.Issues) { Write-Warning (Format-KeeperConversionLabel $issue) }
            Write-Host ('Retry: ConvertTo-KeeperNSFFolder "{0}" -Retry{1}' -f $plan.SourceUid, $(if ($plan.DestinationUid) { ' -FolderUid "' + $plan.DestinationUid + '"' } else { '' }))
        }
        $PSCmdlet.ThrowTerminatingError($_)
    }
    finally {
        if ($null -ne $plan -and ($null -eq $conversionTask -or $conversionTask.IsCompleted)) {
            $plan.Dispose()
        }
    }
}

New-Alias -Name nsf-convert-folder -Value ConvertTo-KeeperNSFFolder
