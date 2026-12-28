#requires -Version 5.1

function Resolve-KeeperReportOutputPath {
    param([string]$Output, [string]$Format)
    if ([string]::IsNullOrWhiteSpace($Output) -or $Format -eq 'table') { return $null }
    $path = [System.IO.Path]::GetFullPath($Output)
    if ([string]::IsNullOrWhiteSpace([System.IO.Path]::GetFileName($path)) -or
        -not [System.IO.Directory]::Exists([System.IO.Path]::GetDirectoryName($path)) -or
        [System.IO.Directory]::Exists($path)) {
        throw [System.ArgumentException]::new('Output must name a file in an existing directory.')
    }
    return $path
}

function Write-KeeperReportOutput {
    param(
        [Parameter(Mandatory = $true)]$Rows,
        [Parameter()]$DisplayRows,
        [Parameter()][ValidateSet('table', 'json', 'csv')][string]$Format = 'table',
        [Parameter()][string]$Output,
        [Parameter()][int]$JsonDepth = 6,
        [Parameter()][string[]]$TableColumns
    )

    if ($null -eq $DisplayRows) {
        $DisplayRows = $Rows
    }

    $outPath = Resolve-KeeperReportOutputPath -Output $Output -Format $Format
    if ($outPath) {
        switch ($Format) {
            'json' {
                $content = if (@($DisplayRows).Count -eq 0) { '[]' }
                    else { ConvertTo-Json -InputObject @($DisplayRows) -Depth $JsonDepth }
                Set-Content -Path $outPath -Value $content -Encoding utf8
            }
            'csv'  {
                if (@($DisplayRows).Count -eq 0) {
                    $header = @($TableColumns | ForEach-Object { '"' + $_.Replace('"','""') + '"' }) -join ','
                    Set-Content -Path $outPath -Value $header -Encoding utf8
                }
                else { $DisplayRows | Export-Csv -Path $outPath -NoTypeInformation -Encoding utf8 }
            }
        }
        Write-Host "Report exported to $outPath ($($Rows.Count) row(s) found)"
        return
    }

    switch ($Format) {
        'json' {
            if (@($DisplayRows).Count -eq 0) { '[]' }
            else { ConvertTo-Json -InputObject @($DisplayRows) -Depth $JsonDepth }
        }
        'csv'  {
            if (@($DisplayRows).Count -eq 0) {
                @($TableColumns | ForEach-Object { '"' + $_.Replace('"','""') + '"' }) -join ','
            }
            else { $DisplayRows | ConvertTo-Csv -NoTypeInformation }
        }
        default {
            Write-Host ""
            $resolvedTableColumns = @(
                @($TableColumns) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
            )
            if ($resolvedTableColumns.Count -eq 0 -and $DisplayRows.Count -gt 0) {
                $resolvedTableColumns = @($DisplayRows[0].PSObject.Properties.Name)
            }
            if ($resolvedTableColumns.Count -gt 0) {
                $DisplayRows | Format-Table -Property $resolvedTableColumns -AutoSize
            }
            else {
                $DisplayRows | Format-Table -AutoSize
            }
        }
    }
}

function Get-KeeperComplianceDiskCacheRoot {
    return [System.IO.Path]::Combine(
        [Environment]::GetFolderPath('UserProfile'),
        '.keeper',
        'powercommander',
        'compliance_cache'
    )
}

function Get-KeeperComplianceSqliteDbPath {
    param(
        [Parameter(Mandatory = $true)]$Enterprise,
        [Parameter(Mandatory = $true)]$Auth,
        [Parameter()][string]$CacheKey
    )

    $server = [string]$Auth.Endpoint.Server
    if ([string]::IsNullOrWhiteSpace($server)) {
        $server = 'keepersecurity.com'
    }
    $safeServer = [System.Text.RegularExpressions.Regex]::Replace($server, '[^\w\-\.]', '_')
    $entId = 0L
    if ($Enterprise.enterpriseData -and $Enterprise.enterpriseData.EnterpriseLicense) {
        $entId = [long]$Enterprise.enterpriseData.EnterpriseLicense.EnterpriseLicenseId
    }
    $mc = 0
    if ($Script:Context.ManagedCompanyId) {
        $mc = [int]$Script:Context.ManagedCompanyId
    }
    $suffix = if ($mc -gt 0) { "_mc$mc" } else { '' }
    $scopeSuffix = ''
    if (-not [string]::IsNullOrWhiteSpace($CacheKey)) {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($CacheKey))
            $scopeHash = ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant().Substring(0, 16)
            $scopeSuffix = "_snapshot_$scopeHash"
        }
        finally {
            $sha256.Dispose()
        }
    }
    $cacheRoot = Get-KeeperComplianceDiskCacheRoot
    $serverDir = [System.IO.Path]::Combine($cacheRoot, $safeServer)
    if (-not (Test-Path -LiteralPath $serverDir)) {
        [void][System.IO.Directory]::CreateDirectory($serverDir)
    }
    return [System.IO.Path]::Combine($serverDir, "compliance_${entId}${suffix}${scopeSuffix}.db")
}

function Get-KeeperComplianceSqliteStorage {
    param(
        [Parameter(Mandatory = $true)]$Enterprise,
        [Parameter(Mandatory = $true)]$Auth,
        [Parameter()][string]$CacheKey
    )

    $dbPath = Get-KeeperComplianceSqliteDbPath -Enterprise $Enterprise -Auth $Auth -CacheKey $CacheKey
    if ($script:ComplianceSqliteStorage -and $script:ComplianceSqliteDbPath -eq $dbPath) {
        return $script:ComplianceSqliteStorage
    }

    $script:ComplianceSqliteStorage = $null
    $script:ComplianceSqliteDbPath = $null

    $connectionString = "Data Source=$dbPath;Pooling=True;"
    try {
        $storage = Get-SqliteComplianceStorageFromHelper -ConnectionString $connectionString
        $script:ComplianceSqliteStorage = $storage
        $script:ComplianceSqliteDbPath = $dbPath
        return $storage
    }
    catch {
        throw [System.InvalidOperationException]::new('Failed to initialize SQLite compliance storage.', $_.Exception)
    }
}
