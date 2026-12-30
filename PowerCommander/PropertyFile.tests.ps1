# Offline checks of the property file cmdlets (PropertyFile.ps1) against a stubbed vault.
# Usage: pwsh -File PropertyFile.tests.ps1 -SdkDirectory <folder with the freshly built KeeperSdk.dll and its dependencies>
param([Parameter(Mandatory = $true)] [string] $SdkDirectory)
$Root = Split-Path -Parent $PSScriptRoot
$ErrorActionPreference = 'Stop'
$bin = $SdkDirectory
[System.Reflection.Assembly]::LoadFrom((Join-Path $bin 'KeeperSdk.dll')) | Out-Null
foreach ($d in 'Newtonsoft.Json.dll','YamlDotNet.dll','Tomlyn.dll','Google.Protobuf.dll') { $p = Join-Path $bin $d; if (Test-Path $p) { try { [System.Reflection.Assembly]::LoadFrom($p) | Out-Null } catch {} } }
function getVault { $null }
$script:Saved = 0
. (Join-Path $PSScriptRoot 'PropertyFile.ps1')
$script:Rec = New-Object KeeperSecurity.Vault.TypedRecord 'propertyFile'
$script:Rec.Title = 'App'
[void][KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($script:Rec)
function script:Resolve-KeeperPropertyFileRecord { param($Vault, $Identifier) @{ Record = $script:Rec; Revision = 7 } }
function script:Save-KeeperPropertyFileRecord { param($Vault, $Record) $script:Saved++ }
function Check($name, $cond) { if (-not $cond) { throw "FAILED: $name" } else { Write-Host "ok  $name" } }
$g = { [KeeperSecurity.Vault.PropertyFileEditor]::RequireGroups($script:Rec) }

Set-KeeperPropertyFileVariable app 'A=1' 'B=x;y' -Note 'A=first' 6>$null
Check 'set adds' ((& $g)[0].Pairs.Count -eq 2 -and (& $g)[0].Pairs[1].Value -eq 'x;y' -and (& $g)[0].Pairs[0].Notes -eq 'first')
Set-KeeperPropertyFileVariable app -Note 'A=changed' 6>$null
Check 'note only keeps value' ((& $g)[0].Pairs[0].Value -eq '1' -and (& $g)[0].Pairs[0].Notes -eq 'changed')
Set-KeeperPropertyFileVariable app ('C=' + '$BASE64:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("a b`n"))) 6>$null
Check 'base64 value' ((& $g)[0].Pairs[2].Value -eq "a b`n")
Rename-KeeperPropertyFileVariable app C D 6>$null
Remove-KeeperPropertyFileVariable app B 6>$null
Check 'rename+remove' (((& $g)[0].Pairs | % Key) -join ',' -eq 'A,D')
$before = $script:Saved
try { Set-KeeperPropertyFileVariable app 'A=1' -ExpectedRevision 5 6>$null; Check 'revision guard' $false } catch { Check 'revision guard' ($_.Exception.Message -like '*revision is 7, not 5*' -and $script:Saved -eq $before) }
try { Set-KeeperPropertyFileVariable app 'E=1' 'E=2' 6>$null; Check 'dup arg' $false } catch { Check 'dup arg refused' ($_.Exception.Message -like '*more than once*') }
Add-KeeperPropertyFileGroup app 'X=1' -Name staging 6>$null
Check 'group-add' ((& $g).Count -eq 2 -and (& $g)[1].Name -eq 'staging')
$id = (& $g)[1].Id
Rename-KeeperPropertyFileGroup app -Group $id -Name stage 6>$null
Check 'group-rename keeps id' ((& $g)[1].Name -eq 'stage' -and (& $g)[1].Id -eq $id)
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('pf' + [guid]::NewGuid().ToString('N') + '.env')
Set-Content $tmp "# n`nA=9`nNEW=1`n"
Import-KeeperPropertyFile app -File $tmp -Mode Merge -Group stage 6>$null
Check 'import merge' (((& $g)[1].Pairs | % Key) -join ',' -eq 'X,A,NEW')
try { Import-KeeperPropertyFile app -File $tmp -Mode Append -Group stage 6>$null; Check 'append conflict' $false } catch { Check 'append conflict fails without values' ($_.Exception.Message -like '*A*' -and $_.Exception.Message -notlike '*=9*') }
Import-KeeperPropertyFile app -File $tmp -Mode Append -Group stage -OnConflict KeepImported 6>$null
Check 'append keep imported' ((& $g)[1].Pairs | ? Key -eq 'A' | % Value) -eq '9'
$rows = @(Get-KeeperPropertyFile app)
Check 'get table masks' (($rows | ? Key -eq 'A').Value -eq '********' -and $rows.Count -ge 4)
$out = Get-KeeperPropertyFile app -Group stage -Format Env
Check 'get env' ($out -match 'A=9' -and $out -match '# n')
$json = Get-KeeperPropertyFile app -Format Json
Check 'get json' ($json | ConvertFrom-Json).groups.Count -eq 2
Remove-KeeperPropertyFileGroup app -All 6>$null
Check 'remove all keeps one group' ((& $g).Count -eq 1 -and (& $g)[0].Pairs.Count -eq 0)
Remove-Item $tmp
Write-Host 'ALL OK'
