#requires -Version 5.1


function Copy-KeeperFileAttachment {
    <#
	.Synopsis
	Download record attachments (classic and NSF records)

    .Folder
    Keeper Folder

    .Record
    Keeper Record

	.Parameter Name
	Attachment name or title. If several attachments share the name, all of them are downloaded;
	use -FileUid to download exactly one.

	.Parameter FileUid
	Attachment ID. Downloads only that attachment (exact, case-sensitive match). Attachment IDs are
	listed by Remove-KeeperFileAttachment when a name is not found, and are available as the Id property
	of $vault.RecordAttachments($record).

	.Parameter Path
	Download folder path

	.Example
	Copy-KeeperFileAttachment -Record "My Record" -FileUid "<attachment-id>" C:\Downloads
#>

    [CmdletBinding()]
    Param (
        [Parameter(ParameterSetName = 'folder', Mandatory = $true)][string] $Folder,
        [Parameter(ParameterSetName = 'folder')][Switch] $Recursive,
        [Parameter(ParameterSetName = 'record', Mandatory = $true)][string] $Record,
        [Parameter()][string] $Name,
        [Parameter()][string] $FileUid,
        [Parameter(Position = 0)][string] $Path
    )

    Begin {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        if ($Name -and $FileUid) {
            Write-Error "Use either -Name or -FileUid, not both." -ErrorAction Stop
        }
        $fileUidFound = $false

        if (-not $Path) {
            $Path = '.'
        }
        $records = $null
        if ($Record) {
            $r = Get-KeeperRecordByUid -Uid $record -Vault $vault
            if (-not $r) {
                $r = resolveKeeperNSFRecord -Identifier $Record -Vault $vault
            }
            if (-not $r) {
                $r = @(Get-KeeperRecord -Filter $Record -AsObject | Select-Object -First 1)
                if ($r.Count -eq 0) {
                    $r = $null
                }
            }
            if ($r) {
                $records = @()
                # Classic records expose Uid, Keeper Drive (NSF) records expose RecordUid.
                $records += $(if ($r.Uid) { $r.Uid } else { $r.RecordUid })
            }

        } elseif ($Folder) {
            if ($Recursive.IsPresent) {
                $records = Get-KeeperChildItem $Folder -Recursive -SkipGrouping -ObjectType Record | Select-Object -ExpandProperty "Uid"
            } else {
                $records = Get-KeeperChildItem $Folder -SkipGrouping -ObjectType Record | Select-Object -ExpandProperty "Uid"
            }
        }
        if (-not $records) {
            Write-Error "No records were found" -ErrorAction Stop
        }
    }

    Process {
        if (-not (Test-Path $Path -PathType Container)) {
            New-Item -ItemType Directory -Path $Path | Out-Null
        }
        [KeeperSecurity.Vault.KeeperRecord]$keeperRecord
        [KeeperSecurity.Vault.IAttachment]$atta
        foreach($recordUid in $records) {
            $keeperRecord = Get-KeeperRecordByUid -Uid $recordUid -Vault $vault
            if (-not $keeperRecord) {
                # Not a classic record: try Keeper Drive (NSF) records.
                try {
                    $keeperRecord = resolveKeeperNSFRecord -Identifier $recordUid -Vault $vault
                }
                catch {
                    # An ambiguous title must not stop the remaining records.
                    Write-Warning "Skipping record `"$recordUid`": $($_.Exception.Message)"
                    continue
                }
            }
            if (-not $keeperRecord) {
                continue
            }
            foreach ($atta in $vault.RecordAttachments($keeperRecord)) {
                if ($FileUid) {
                    if ($atta.Id -cne $FileUid) {
                        continue
                    }
                    $fileUidFound = $true
                }
                elseif ($Name) {
                    if (-not (($atta.Name, $atta.Title) -contains $Name)) {
                        continue
                    }
                }
                $fileName = $atta.Id
                if ($atta.Title) {
                    $fileName = $atta.Title
                } elseif ($atta.Name) {
                    $fileName = $atta.Name
                }
                try {
                    # Clean the name and keep the download under $Path (shared names aren't trusted).
                    $safeName = [KeeperSecurity.Utils.PathUtils]::SanitizeFileName($fileName)
                    $filePath = [KeeperSecurity.Utils.PathUtils]::GetSafeDownloadPath($Path, $safeName)
                } catch {
                    Write-Warning "Skipping attachment `"$fileName`": $($_.Exception.Message)"
                    continue
                }
                if (Test-Path -LiteralPath $filePath -PathType Leaf) {
                    $safeId = $atta.Id -replace '[/\\]', '_'
                    $altName = "$safeId - $safeName"
                    try {
                        # Same folder check when we fall back to an id-prefixed name.
                        $filePath = [KeeperSecurity.Utils.PathUtils]::GetSafeDownloadPath($Path, $altName)
                    } catch {
                        Write-Warning "Skipping attachment `"$fileName`": $($_.Exception.Message)"
                        continue
                    }
                    if (Test-Path -LiteralPath $filePath -PathType Leaf) {
                        Write-Information -MessageData "File `"$filePath`" already exists"
                        continue
                    }
                }
                Write-Information -MessageData "Downloading `"$safeName`" into `"$filePath`""
                try {
                    $newFile = New-Item -Path $filePath -ItemType File -ErrorAction Stop
                } catch {
                    Write-Warning "Skipping attachment `"$safeName`": $($_.Exception.Message)"
                    continue
                }
                $fileStream = $newFile.OpenWrite()
                try {
                    $vault.DownloadAttachment($keeperRecord, $atta.Id, $fileStream).GetAwaiter().GetResult() | Out-Null
                }
                finally {
                    $fileStream.Dispose()
                }
            }
        }
        if ($FileUid -and -not $fileUidFound) {
            Write-Error "Attachment with ID `"$FileUid`" was not found" -ErrorAction Stop
        }
    }
}
New-Alias -Name kda -Value Copy-KeeperFileAttachment

function Copy-KeeperFileAttachmentToStream {
    <#
    .Synopsis
    Downloads an attachment to a stream or file path.

    .Description
    Use -Path to download to a file (e.g. -Path "C:\Downloads\file.png").
    Use -Stream to write to an existing Stream object for advanced scenarios.

    .Parameter Record
    Keeper record UID or title.

    .Parameter Name
    Attachment file name, title or ID. Omit if the record has only one attachment.
    If several attachments share the name, the command stops and lists their IDs; pass -FileUid.

    .Parameter FileUid
    Attachment ID. Selects exactly one attachment, even when names are duplicated.

    .Parameter Path
    File path to save the attachment. Creates the directory if needed.

    .Parameter Stream
    A System.IO.Stream to write the attachment data to.

    .Example
    Copy-KeeperFileAttachmentToStream -Record "ABxzAJFeEd_pRAFbcqGCJA" -Name "download.png" -Path "C:\Downloads\file.png"

    .Example
    $ms = [System.IO.MemoryStream]::new()                                       
    Copy-KeeperFileAttachmentToStream -Record <Record ID> -Stream $ms
    $ms.Position = 0
    $reader = [System.IO.StreamReader]::new($ms)
    $reader.ReadToEnd()
    $reader.Dispose()
    $ms.Dispose()
    #>

    [CmdletBinding(DefaultParameterSetName = 'Path')]
    Param (
        [Parameter(Mandatory = $true)][string] $Record,
        [Parameter()][string] $Name,
        [Parameter()][string] $FileUid,
        [Parameter(ParameterSetName = 'Path', Mandatory = $true, Position = 0)][string] $Path,
        [Parameter(ParameterSetName = 'Stream', Mandatory = $true)][System.IO.Stream] $Stream
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    $keeperRecord = Get-KeeperRecordByUid -Uid $Record -Vault $vault
    if ($null -eq $keeperRecord) {
        $keeperRecord = resolveKeeperNSFRecord -Identifier $Record -Vault $vault
    }
    if ($null -eq $keeperRecord) {
        $keeperRecord = Get-KeeperRecord -Filter $Record
    }
    if ($null -eq $keeperRecord -or (@($keeperRecord).Count -ne 1)) {
        Write-Error "Record `"$Record`" was not found" -ErrorAction Stop
    }
    $keeperRecord = @($keeperRecord)[0]
    $attachments = @($vault.RecordAttachments($keeperRecord))
    if ($attachments.Count -eq 0) {
        Write-Error "Record has no attachments" -ErrorAction Stop
    }

    [KeeperSecurity.Vault.IAttachment]$atta = $null
    if ($Name -and $FileUid) {
        Write-Error "Use either -Name or -FileUid, not both." -ErrorAction Stop
    }
    if ($FileUid) {
        $atta = $attachments | Where-Object { $_.Id -ceq $FileUid } | Select-Object -First 1
        if (-not $atta) {
            Write-Error "Attachment with ID `"$FileUid`" not found on record" -ErrorAction Stop
        }
    } elseif ($Name) {
        $found = @($attachments | Where-Object { $_.Id -ceq $Name })
        if ($found.Count -eq 0) {
            $found = @($attachments | Where-Object { $_.Name -eq $Name -or $_.Title -eq $Name -or $_.Id -eq $Name })
        }
        if ($found.Count -eq 0) {
            Write-Error "Attachment `"$Name`" not found on record" -ErrorAction Stop
        }
        if ($found.Count -gt 1) {
            $ids = ($found | ForEach-Object { $_.Id }) -join ', '
            Write-Error "Multiple attachments match `"$Name`" (IDs: $ids). Use -FileUid." -ErrorAction Stop
        }
        $atta = $found[0]
    } else {
        $atta = $attachments[0]
    }

    $streamToUse = $Stream
    $ownsStream = $false
    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $dir = [System.IO.Path]::GetDirectoryName($fullPath)
        if (-not [string]::IsNullOrEmpty($dir) -and -not (Test-Path -LiteralPath $dir -PathType Container)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        $streamToUse = [System.IO.File]::Create($fullPath)
        $ownsStream = $true
    }

    try {
        $vault.DownloadAttachment($keeperRecord, $atta.Id, $streamToUse).GetAwaiter().GetResult() | Out-Null
    }
    finally {
        if ($ownsStream) {
            $streamToUse.Dispose()
        }
    }
}

function Copy-FileToKeeperRecord {
    <#
    .Synopsis
    Upload file attachment to a record (classic or Keeper Drive record)

    .Record
    Keeper Record Uid

    .Filename
    File path

    .Parameter FileUid
    Optional. ID of an existing attachment to replace. The new file is uploaded first and the old attachment
    is removed only after the upload succeeds (the replacement gets a new attachment ID).
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)][string] $Record,
        [Parameter(Position = 0, Mandatory = $true)][string] $Filename,
        [Parameter()][string] $FileUid
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    $keeperRecord = Get-KeeperRecordByUid -Uid $Record -Vault $vault
    if ($null -eq $keeperRecord) {
        $keeperRecord = resolveKeeperNSFRecord -Identifier $Record -Vault $vault
    }
    if ($null -eq $keeperRecord) {
        $keeperRecord = Get-KeeperRecord -Filter $Record
    }
    if ($null -eq $keeperRecord -or (@($keeperRecord).Count -ne 1)) {
        Write-Error "Record `"$Record`" was not found" -ErrorAction Stop
    }
    $keeperRecord = @($keeperRecord)[0]

    $path = Resolve-Path $Filename -ErrorAction Stop
    if ($FileUid) {
        $oldAttachment = @($vault.RecordAttachments($keeperRecord)) | Where-Object { $_.Id -ceq $FileUid } | Select-Object -First 1
        if (-not $oldAttachment) {
            Write-Error "Attachment with ID `"$FileUid`" not found on record `"$($keeperRecord.Title)`"" -ErrorAction Stop
        }
    }
    $uploadTask  = New-Object -TypeName KeeperSecurity.Vault.FileAttachmentUploadTask -ArgumentList $path.Path, $null
    try {
        # Classic and Keeper Drive (NSF) records have separate UploadAttachment overloads; PowerShell picks by type.
        $vault.UploadAttachment($keeperRecord, $uploadTask).GetAwaiter().GetResult() | Out-Null
        Write-Host "Uploaded '$([System.IO.Path]::GetFileName($path.Path))' to record '$($keeperRecord.Title)'" -ForegroundColor Green
        if ($FileUid) {
            if ($vault.DeleteAttachment($keeperRecord, $FileUid).GetAwaiter().GetResult()) {
                Write-Host "Replaced attachment (ID: $FileUid)" -ForegroundColor Green
            }
            else {
                Write-Warning "The new file was uploaded, but the old attachment (ID: $FileUid) could not be removed."
            }
        }
    }
    catch {
        Write-Error "Failed to upload '$([System.IO.Path]::GetFileName($path.Path))' to record '$($keeperRecord.Title)': $($_.Exception.Message)" -ErrorAction Stop
    }
    finally {
        $uploadTask.Dispose()
    }
}

function Remove-KeeperFileAttachment {
    <#
    .Synopsis
    Remove file attachments from a record (classic or Keeper Drive record)

    .Parameter Record
    Keeper Record Uid or Name

    .Parameter FileName
    Attachment filename(s) to delete. Can be used multiple times to delete multiple filenames.
    A name deletes every attachment with that name or title; use -FileUid to delete exactly one.

    .Parameter FileUid
    Attachment ID(s) to delete (exact, case-sensitive match). Unambiguous when file names are duplicated.

    .Example
    Remove-KeeperFileAttachment -Record "My Record" -FileName "document.pdf"

    .Example
    Remove-KeeperFileAttachment -Record "My Record" -FileName "document.pdf", "image.jpg", "report.docx"

    .Example
    Remove-KeeperFileAttachment -Record "record-uid" -FileName "attachment-id"

    .Example
    Remove-KeeperFileAttachment -Record "My Record" -FileUid "attachment-id"
    #>

    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'ByName')]
    Param (
        [Parameter(Mandatory = $true)]
        [string] $Record,
        
        [Parameter(ParameterSetName = 'ByName', Mandatory = $true)]
        [Alias('f')]
        [string[]] $FileName,

        [Parameter(ParameterSetName = 'ById', Mandatory = $true)]
        [string[]] $FileUid
    )

    Begin {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }

    Process {
        $keeperRecord = Get-KeeperRecordByUid -Uid $Record -Vault $vault
        if (-not $keeperRecord) {
            $keeperRecord = resolveKeeperNSFRecord -Identifier $Record -Vault $vault
        }
        if (-not $keeperRecord) {
            $keeperRecord = Get-KeeperRecord -Filter $Record
        }
        if (-not $keeperRecord) {
            Write-Error "Record `"$Record`" was not found" -ErrorAction Stop
        }

        $attachments = @($vault.RecordAttachments($keeperRecord))
        
        if ($attachments.Count -eq 0) {
            Write-Warning "Record `"$($keeperRecord.Title)`" has no attachments"
            return
        }

        $allAttachmentsToDelete = @()
        $notFoundFiles = @()

        $byId = $PSCmdlet.ParameterSetName -eq 'ById'
        foreach ($file in $(if ($byId) { $FileUid } else { $FileName })) {
            if ($byId) {
                $matchingAttachments = @($attachments | Where-Object { $_.Id -ceq $file })
            }
            else {
                $matchingAttachments = @($attachments | Where-Object {
                    ($_.Id -eq $file) -or
                    ($_.Title -eq $file) -or
                    ($_.Name -eq $file) -or
                    ($_.Title -and ($_.Title.ToLower().Trim() -eq $file.ToLower().Trim())) -or
                    ($_.Name -and ($_.Name.ToLower().Trim() -eq $file.ToLower().Trim()))
                })
                if ($matchingAttachments.Count -gt 1) {
                    Write-Warning "$($matchingAttachments.Count) attachments match '$file' (IDs: $(($matchingAttachments | ForEach-Object { $_.Id }) -join ', ')). Use -FileUid to remove only one."
                }
            }

            if (-not $matchingAttachments) {
                $notFoundFiles += $file
            }
            else {
                Write-Host "Found $($matchingAttachments.Count) attachment(s) matching '$file'"
                $allAttachmentsToDelete += $matchingAttachments
            }
        }

        if ($allAttachmentsToDelete.Count -eq 0) {
            Write-Warning "No matching attachments found to delete."
            if ($notFoundFiles.Count -gt 0) {
                Write-Host "Files not found: $($notFoundFiles -join ', ')" -ForegroundColor Yellow
                Write-Host "Available attachments:"
                foreach ($attachment in $attachments) {
                    $displayName = if ($attachment.Title) { $attachment.Title } elseif ($attachment.Name) { $attachment.Name } else { $attachment.Id }
                    Write-Host "  - $displayName (ID: $($attachment.Id))"
                }
            }
            return
        }

        $confirmMessage = "Delete $($allAttachmentsToDelete.Count) attachment(s) from record '$($keeperRecord.Title)'"
        
        if ($PSCmdlet.ShouldProcess($confirmMessage, "Remove Attachments")) {
            $deletedCount = 0
            $failedCount = 0

            foreach ($attachment in $allAttachmentsToDelete) {
                $displayName = if ($attachment.Title) { $attachment.Title } 
                              elseif ($attachment.Name) { $attachment.Name } 
                              else { $attachment.Id }

                try {
                    $success = $vault.DeleteAttachment($keeperRecord, $attachment.Id).GetAwaiter().GetResult()
                    
                    if ($success) {
                        Write-Host "Deleted '$displayName' (ID: $($attachment.Id))" -ForegroundColor Green
                        $deletedCount++
                    }
                    else {
                        Write-Host "Failed to delete '$displayName' (ID: $($attachment.Id))" -ForegroundColor Red
                        $failedCount++
                    }
                }
                catch {
                    Write-Host "Error deleting '$displayName': $($_.Exception.Message)" -ForegroundColor Red
                    $failedCount++
                }
            }

            Write-Host "Summary: $deletedCount deleted, $failedCount failed" -ForegroundColor Cyan
            
            if ($notFoundFiles.Count -gt 0) {
                Write-Host "Files not found: $($notFoundFiles -join ', ')" -ForegroundColor Yellow
                Write-Host "Available attachments:"
                foreach ($attachment in $attachments) {
                    $displayName = if ($attachment.Title) { $attachment.Title } elseif ($attachment.Name) { $attachment.Name } else { $attachment.Id }
                    Write-Host "  - $displayName (ID: $($attachment.Id))"
                }
            }
        }
    }
}
New-Alias -Name krfa -Value Remove-KeeperFileAttachment

function Get-KeeperFileReport {
    <#
    .SYNOPSIS
    List records with file attachments.

    .DESCRIPTION
    Generates a report of all records in the vault that have file attachments.
    Supports both legacy PasswordRecord (v2) and modern TypedRecord (v3) with fileRef fields.
    Optionally tests download accessibility for each attachment using HTTP Range requests.

    .PARAMETER TryDownload
    Try downloading every attachment you have access to. Tests accessibility by making
    an HTTP Range request (bytes=0-1) for each file and reports OK or the HTTP status code.

    .PARAMETER Format
    Output format: table (default), csv, json.

    .PARAMETER Output
    Export report results to a file path.

    .EXAMPLE
    Get-KeeperFileReport
    List all records with file attachments in table format.

    .EXAMPLE
    Get-KeeperFileReport -TryDownload
    List all file attachments and verify each one is downloadable.

    .EXAMPLE
    Get-KeeperFileReport -Format csv -Output "file_report.csv"
    Export the file attachment report to a CSV file.

    .EXAMPLE
    Get-KeeperFileReport -Format json
    Output the file attachment report as JSON.

    .EXAMPLE
    Get-KeeperFileReport -TryDownload -Format csv -Output "downloads.csv"
    Verify download accessibility and export results to CSV.
    #>
    [CmdletBinding()]
    Param (
        [Alias('dl')]
        [switch] $TryDownload,

        [ValidateSet('table', 'csv', 'json')]
        [string] $Format = 'table',

        [string] $Output
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    }
    catch {
        Write-Error "Failed to connect to vault"
        return
    }

    $options = New-Object KeeperSecurity.Vault.FileReportOptions
    $options.TryDownload = $TryDownload.IsPresent

    if ($TryDownload.IsPresent) {
        Write-Host "Scanning vault for file attachments and verifying download accessibility..."
    }
    else {
        Write-Host "Scanning vault for file attachments..."
    }

    try {
        $report = [KeeperSecurity.Vault.KeeperFileReport]::GenerateFileReport($vault, $options, $null).GetAwaiter().GetResult()
    }
    catch {
        Write-Error "Failed to generate file report: $($_.Exception.Message)"
        return
    }

    if ($report.Count -eq 0) {
        Write-Host "No records with file attachments found."
        return
    }

    $result = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($item in $report) {
        $title = $item.RecordTitle; if ($null -eq $title) { $title = '' }
        $recUid = $item.RecordUid; if ($null -eq $recUid) { $recUid = '' }
        $recType = $item.RecordType; if ($null -eq $recType) { $recType = '' }
        $fileId = $item.FileId; if ($null -eq $fileId) { $fileId = '' }
        $fileName = $item.FileName; if ($null -eq $fileName) { $fileName = '' }
        $row = [ordered]@{
            'Title'       = $title
            'Record UID'  = $recUid
            'Record Type' = $recType
            'File ID'     = $fileId
            'File Name'   = $fileName
            'File Size'   = $item.FileSize
        }
        if ($TryDownload.IsPresent) {
            $dl = $item.Downloadable; if ($null -eq $dl) { $dl = '' }; $row['Downloadable'] = $dl
        }
        $result.Add([PSCustomObject]$row)
    }

    if ($Output) {
        switch ($Format) {
            'json' { Set-Content -Path $Output -Value ($result | ConvertTo-Json -Depth 5) -Encoding utf8 }
            'csv'  { $result | Export-Csv -Path $Output -NoTypeInformation -Encoding utf8 }
            default { $result | Format-Table -AutoSize | Out-String | Set-Content -Path $Output -Encoding utf8 }
        }
        Write-Host "Report exported to $Output ($($result.Count) file(s) found)"
    }
    else {
        switch ($Format) {
            'json' { $result | ConvertTo-Json -Depth 5 }
            'csv'  { $result | ConvertTo-Csv -NoTypeInformation }
            default {
                Write-Host ""
                $result | Format-Table -AutoSize
            }
        }
    }
}
New-Alias -Name file-report -Value Get-KeeperFileReport