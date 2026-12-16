#requires -Version 5.1

class KeeperRecordListItem {
    [string]$RecordUid
    [string]$Name
    [string]$Type
    [string]$Category
    [string]$Description
    [int]$Version
    [long]$Revision
    [bool]$Shared
}

function script:Get-KeeperRecordPolicyValue {
    param([KeeperSecurity.Vault.VaultOnline] $Vault, [string] $Name)

    $enforcements = $Vault.Auth.AuthContext.Enforcements
    if ($enforcements -and $enforcements.ContainsKey($Name)) {
        if ($enforcements[$Name] -isnot [string]) {
            throw "Cannot read $Name enterprise policy; the value is not text."
        }
        return [string]$enforcements[$Name]
    }
    return $null
}

function script:Get-KeeperGeneratedPasswordPolicy {
    param([KeeperSecurity.Vault.VaultOnline] $Vault, [string] $Url)

    $raw = Get-KeeperRecordPolicyValue -Vault $Vault -Name 'generated_password_complexity'
    return ConvertFrom-KeeperGeneratedPasswordPolicy -Json $raw -AccountEmail $Vault.Auth.Username -Url $Url
}

function script:ConvertFrom-KeeperGeneratedPasswordPolicy {
    param([AllowNull()][string] $Json, [string] $AccountEmail, [string] $Url)

    if ([string]::IsNullOrWhiteSpace($Json)) { return $null }
    try {
        $decoded = ConvertFrom-Json -InputObject $Json -ErrorAction Stop
    } catch {
        throw 'Cannot read generated_password_complexity enterprise policy; password generation is blocked.'
    }

    $policies = @($decoded) | Where-Object { $_ -is [pscustomobject] }
    foreach ($policy in $policies) {
        $known = @('length', 'lower-use', 'upper-use', 'digit-use', 'special-use',
            'passphrase-allow', 'passphrase-length', 'passphrase-separator', 'passphrase-capitalize', 'passphrase-number') |
            Where-Object { $null -ne (Get-KeeperPolicyProperty -Policy $policy -Name $_) }
        if ($known.Count -eq 0) {
            throw 'Invalid generated_password_complexity policy shape; password generation is blocked.'
        }
        foreach ($name in @('length', 'lower-min', 'upper-min', 'digit-min', 'special-min')) {
            $value = Get-KeeperPolicyProperty -Policy $policy -Name $name
            if ($null -ne $value) {
                $parsed = 0
                if (-not [int]::TryParse([string]$value, [ref]$parsed) -or $parsed -lt 0) {
                    throw "Invalid $name in generated_password_complexity policy; password generation is blocked."
                }
            }
        }
        foreach ($name in @('lower-use', 'upper-use', 'digit-use', 'special-use',
            'passphrase-allow', 'passphrase-capitalize', 'passphrase-number')) {
            $value = Get-KeeperPolicyProperty -Policy $policy -Name $name
            if ($null -ne $value -and $value -isnot [bool]) {
                throw "Invalid $name in generated_password_complexity policy; password generation is blocked."
            }
        }
        $special = Get-KeeperPolicyProperty -Policy $policy -Name 'special'
        if ($null -ne $special -and $special -isnot [string]) {
            throw 'Invalid special characters in generated_password_complexity policy; password generation is blocked.'
        }
        $domains = Get-KeeperPolicyProperty -Policy $policy -Name 'domains'
        if ($null -ne $domains -and ($domains -isnot [array] -or
            @($domains | Where-Object { $_ -isnot [string] }).Count -gt 0)) {
            throw 'Invalid domains in generated_password_complexity policy; password generation is blocked.'
        }
    }
    if ($policies.Count -eq 0) {
        throw 'Invalid generated_password_complexity policy shape; password generation is blocked.'
    }
    $defaults = @($policies | Where-Object {
        -not $_.PSObject.Properties['domains'] -or $null -eq $_.domains -or
        @($_.domains) -contains '_default_'
    })
    $default = if ($defaults.Count -gt 0) { $defaults[0] } else { $null }
    for ($index = 1; $index -lt $defaults.Count; $index++) {
        $default = Merge-KeeperRolePasswordPolicy -First $default -Second $defaults[$index]
    }
    $policyHost = Get-KeeperPolicyHost -Value $Url
    $selected = $null
    $longest = -1
    if ($policyHost) {
        foreach ($entry in $policies) {
            foreach ($domain in @(Get-KeeperPolicyProperty -Policy $entry -Name 'domains')) {
                $candidate = Get-KeeperPolicyHost -Value ([string]$domain)
                if ($candidate -and $candidate.Length -gt $longest -and
                    ($policyHost -eq $candidate -or $policyHost.EndsWith(".$candidate", [StringComparison]::Ordinal))) {
                    $selected = $entry
                    $longest = $candidate.Length
                }
            }
        }
    }
    $accountDomain = if ($AccountEmail -and $AccountEmail.Contains('@')) {
        $AccountEmail.Substring($AccountEmail.LastIndexOf('@') + 1).Trim().ToLowerInvariant()
    } else { $null }
    if (-not $selected -and $accountDomain) {
        $selected = $policies | Where-Object {
            @((Get-KeeperPolicyProperty -Policy $_ -Name 'domains')) |
                Where-Object { $_ -and $_.ToString().Trim().ToLowerInvariant() -eq $accountDomain }
        } | Select-Object -First 1
    }
    if ($selected) {
        if (-not $default -or $selected -eq $default) { return $selected }
        $merged = @{}
        foreach ($property in $default.PSObject.Properties) { $merged[$property.Name] = $property.Value }
        foreach ($property in $selected.PSObject.Properties) { $merged[$property.Name] = $property.Value }
        return [pscustomobject]$merged
    }
    if ($default) { return $default }
    if ($policies.Count -eq 1 -and -not (Get-KeeperPolicyProperty -Policy $policies[0] -Name 'domains')) {
        return $policies[0]
    }
    throw "No generated password policy matches account domain '$accountDomain' and no _default_ policy is defined."
}

function script:Get-KeeperPolicyHost {
    param([string] $Value)
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Trim() -ieq '_default_') { return $null }
    $value = $Value.Trim().TrimEnd('.')
    if ($value.StartsWith('*.')) { $value = $value.Substring(2) }
    try {
        $candidate = if ($value.Contains('://')) { $value } else { "https://$value" }
        $uri = [uri]$candidate
        if ($uri.Host) { return $uri.IdnHost.TrimEnd('.').ToLowerInvariant() }
    } catch { }
    return $null
}

function script:Get-KeeperPolicyUrl {
    param($Fields, $Record)
    if ($Fields) {
        foreach ($key in @($Fields.Keys)) {
            $name = ([string]$key).TrimStart('$').Split('.')[0]
            if ($name -in @('url', 'link', 'login_url') -and $Fields[$key] -is [string] -and $Fields[$key]) {
                return [string]$Fields[$key]
            }
        }
    }
    if ($Record) {
        if ($Record -is [KeeperSecurity.Vault.PasswordRecord]) { return $Record.Link }
        if ($Record.Fields) {
            foreach ($field in $Record.Fields) {
                if (($field.FieldName -ieq 'url' -or $field.Type -ieq 'url') -and $field.ObjectValue) {
                    return [string]$field.ObjectValue
                }
                if ($field.Type -ieq 'url' -and $field.Value) { return [string]$field.Value[0] }
            }
        }
    }
    return $null
}

function script:Get-KeeperPolicyProperty {
    param($Policy, [string] $Name)

    $property = $Policy.PSObject.Properties[$Name]
    if ($property) { return ,$property.Value }
    return $null
}

function script:Merge-KeeperRolePasswordPolicy {
    param($First, $Second)

    $merged = @{}
    foreach ($property in $First.PSObject.Properties) { $merged[$property.Name] = $property.Value }
    foreach ($property in $Second.PSObject.Properties) {
        if (-not $merged.ContainsKey($property.Name)) { $merged[$property.Name] = $property.Value }
    }
    foreach ($entry in @(@('lower-use', 'lowercase'), @('upper-use', 'uppercase'),
            @('digit-use', 'digit'), @('special-use', 'special'))) {
        $firstUse = Get-KeeperPolicyProperty -Policy $First -Name $entry[0]
        $secondUse = Get-KeeperPolicyProperty -Policy $Second -Name $entry[0]
        if ($firstUse -eq $true -or $secondUse -eq $true) { $merged[$entry[0]] = $true }
        elseif ($null -ne $secondUse) { $merged[$entry[0]] = $secondUse }
    }
    foreach ($name in @('length', 'lower-min', 'upper-min', 'digit-min', 'special-min', 'passphrase-length')) {
        $firstValue = Get-KeeperPolicyProperty -Policy $First -Name $name
        $secondValue = Get-KeeperPolicyProperty -Policy $Second -Name $name
        if ($null -ne $secondValue) {
            $merged[$name] = if ($null -ne $firstValue) { [Math]::Max([int]$firstValue, [int]$secondValue) }
                else { $secondValue }
        }
    }
    $firstSpecial = Get-KeeperPolicyProperty -Policy $First -Name 'special'
    $secondSpecial = Get-KeeperPolicyProperty -Policy $Second -Name 'special'
    if ($null -ne $firstSpecial -and $null -ne $secondSpecial) {
        $shared = -join @($firstSpecial.ToCharArray() |
            Where-Object { $secondSpecial.Contains([string]$_) } | Select-Object -Unique)
        if (-not $shared) {
            if ($merged['special-use'] -eq $true) {
                throw 'Enterprise roles have no common allowed special characters.'
            }
            $merged['special-use'] = $false
            $merged['special'] = ''
        } else { $merged['special'] = $shared }
    } elseif ($null -ne $secondSpecial) { $merged['special'] = $secondSpecial }
    if (-not $merged['passphrase-separator']) {
        $merged['passphrase-separator'] = Get-KeeperPolicyProperty -Policy $Second -Name 'passphrase-separator'
    }
    foreach ($name in @('passphrase-capitalize', 'passphrase-number')) {
        $firstValue = Get-KeeperPolicyProperty -Policy $First -Name $name
        $secondValue = Get-KeeperPolicyProperty -Policy $Second -Name $name
        if ($firstValue -eq $true -or $secondValue -eq $true) { $merged[$name] = $true }
        elseif ($null -ne $secondValue) { $merged[$name] = $secondValue }
    }
    $firstAllow = Get-KeeperPolicyProperty -Policy $First -Name 'passphrase-allow'
    $secondAllow = Get-KeeperPolicyProperty -Policy $Second -Name 'passphrase-allow'
    if ($firstAllow -eq $false -or $secondAllow -eq $false) { $merged['passphrase-allow'] = $false }
    elseif ($null -ne $secondAllow) { $merged['passphrase-allow'] = $secondAllow }
    return [pscustomobject]$merged
}

function script:Remove-KeeperPasswordFields {
    param($Fields)

    if (-not $Fields) { return }
    foreach ($key in @($Fields.Keys)) {
        $fieldType = ([string]$key).Trim().TrimStart('$').Split('.')[0].Split(':')[0]
        if ($fieldType -ieq 'password') { [void]$Fields.Remove($key) }
    }
}

function script:New-KeeperPolicyPasswordOptions {
    param($Policy)

    if (-not $Policy) { return $null }
    $options = New-Object KeeperSecurity.Utils.PasswordGenerationOptions
    foreach ($class in @('Lower', 'Upper', 'Digit', 'Special')) {
        $use = Get-KeeperPolicyProperty $Policy ($class.ToLowerInvariant() + '-use')
        $minimum = Get-KeeperPolicyProperty $Policy ($class.ToLowerInvariant() + '-min')
        $options.$class = if ($use -eq $true) {
            [Math]::Max([int]$minimum, 1)
        } else { 0 }
    }
    $minimumLength = 0
    foreach ($required in @($options.Lower, $options.Upper, $options.Digit, $options.Special)) {
        if ($required -gt 0) { $minimumLength += $required }
    }
    $policyLength = [int](Get-KeeperPolicyProperty $Policy 'length')
    $options.Length = [Math]::Max([Math]::Max($policyLength, $minimumLength), 20)
    $options.SpecialCharacters = Get-KeeperPolicyProperty $Policy 'special'
    return $options
}

function script:Test-KeeperPasswordRulesLength {
    param([int]$Length)

    if ($Length -lt 8) {
        Write-Error "Password minimum length should be 8 characters or more (requested $Length)."
        return $false
    }
    if ($Length -gt 99) {
        Write-Error "Password maximum length should be 99 characters or less (requested $Length)."
        return $false
    }
    return $true
}

function script:New-KeeperGeneratedPassword {
    param($Policy, [int[]]$PasswordRules, [string]$SpecialChars,
        [Alias('Options')][AllowNull()][KeeperSecurity.Utils.PasswordGenerationOptions]$GenerationOptions)

    $options = if ($GenerationOptions) { $GenerationOptions } else { New-KeeperPolicyPasswordOptions -Policy $Policy }
    if ($PasswordRules -and $PasswordRules.Length -ne 5) {
        Write-Error "PasswordRules requires exactly 5 values: Length,Upper,Lower,Digit,Special. Got $($PasswordRules.Length)."
        return $null
    }
    if ($PasswordRules -and -not (Test-KeeperPasswordRulesLength -Length $PasswordRules[0])) { return $null }
    if ($PasswordRules -or $SpecialChars) {
        if (-not $options) { $options = New-Object KeeperSecurity.Utils.PasswordGenerationOptions }
        if ($PasswordRules) {
            $options.Length, $options.Upper, $options.Lower, $options.Digit, $options.Special = $PasswordRules
            if ($Policy) {
                $options.Length = [Math]::Max($options.Length, [Math]::Max(20, [int](Get-KeeperPolicyProperty $Policy 'length')))
                foreach ($entry in @(@('Upper','upper'), @('Lower','lower'), @('Digit','digit'), @('Special','special'))) {
                    $use = Get-KeeperPolicyProperty $Policy ($entry[1] + '-use')
                    if ($use -eq $true) {
                        $options.($entry[0]) = [Math]::Max($options.($entry[0]), [Math]::Max([int](Get-KeeperPolicyProperty $Policy ($entry[1] + '-min')), 1))
                    }
                }
                $required = 0
                foreach ($count in @($options.Upper,$options.Lower,$options.Digit,$options.Special)) { if ($count -gt 0) { $required += $count } }
                $options.Length = [Math]::Max($options.Length, $required)
            }
        }
        if ($SpecialChars) {
            if ($Policy) { Write-Warning '-SpecialChars is ignored while enterprise password policy is active.' }
            else {
                $options.SpecialCharacters = $SpecialChars
                if ($options.Special -le 0) { $options.Special = 2 }
            }
        }
    }
    if ($Policy) {
        $policyOptions = New-Object KeeperSecurity.Utils.PasswordGenerationOptions
        foreach ($name in @('Length', 'Upper', 'Lower', 'Digit', 'Special', 'SpecialCharacters')) {
            $policyOptions.$name = $options.$name
        }
        $options = $policyOptions
        $allowed = Get-KeeperPolicyProperty -Policy $Policy -Name 'special'
        if ($null -ne $allowed) {
            $symbols = -join @($allowed.ToCharArray() |
                Where-Object { -not [char]::IsLetterOrDigit($_) } | Select-Object -Unique)
            if (-not $symbols -and (Get-KeeperPolicyProperty -Policy $Policy -Name 'special-use') -eq $true) {
                throw 'Enterprise password policy requires special characters, but its allowed set contains none.'
            }
            if ($symbols) { $options.SpecialCharacters = $symbols }
            else { $options.Special = -1 }
        }
        if ($options.Lower -lt 0 -and $options.Upper -lt 0 -and
            $options.Digit -lt 0 -and $options.Special -lt 0) {
            throw 'Password generation rules exclude every character type.'
        }
        Assert-KeeperPasswordPolicyFeasible -Policy $Policy -Options $options
    }
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $password = [KeeperSecurity.Utils.CryptoUtils]::GeneratePassword($options)
        if (-not $Policy -or (Test-KeeperGeneratedPasswordPolicy -Password $password -Policy $Policy)) {
            return $password
        }
    }
    throw 'Could not generate a password that satisfies the enterprise password policy.'
}

function script:Assert-KeeperPasswordPolicyFeasible {
    param($Policy, [KeeperSecurity.Utils.PasswordGenerationOptions] $Options)

    $enabled = @($Options.Lower, $Options.Upper, $Options.Digit, $Options.Special) |
        Where-Object { $_ -ge 0 }
    if ($enabled.Count -eq 0) {
        throw 'Enterprise password policy disables every character category; password generation is impossible.'
    }
    $required = 0
    foreach ($name in @('lower', 'upper', 'digit', 'special')) {
        if ((Get-KeeperPolicyProperty -Policy $Policy -Name ($name + '-use')) -eq $true) {
            $minimum = [Math]::Max([int](Get-KeeperPolicyProperty -Policy $Policy -Name ($name + '-min')), 1)
            $required += $minimum
            if ($Options.$name -lt $minimum) {
                throw "Enterprise password policy requires $minimum $name characters, but generation cannot provide them."
            }
        }
    }
    if ($required -gt $Options.Length) {
        throw "Enterprise password policy requires $required characters in a password of length $($Options.Length)."
    }
    if ($Options.Special -gt 0 -and (Get-KeeperPolicyProperty -Policy $Policy -Name 'special-use') -eq $true) {
        $allowed = Get-KeeperPolicyProperty -Policy $Policy -Name 'special'
        if ($allowed -and -not ($allowed.ToCharArray() | Where-Object { -not [char]::IsLetterOrDigit($_) } | Select-Object -First 1)) {
            throw 'Enterprise password policy requires special characters but its allowed character set contains none.'
        }
    }
}

function script:Test-KeeperGeneratedPasswordPolicy {
    param([string] $Password, $Policy)

    $length = Get-KeeperPolicyProperty $Policy 'length'
    if ($length -and $Password.Length -lt [int]$length) { return $false }
    foreach ($entry in @(
        @('lower', [func[char,bool]]{ param($c) [char]::IsLower($c) }),
        @('upper', [func[char,bool]]{ param($c) [char]::IsUpper($c) }),
        @('digit', [func[char,bool]]{ param($c) [char]::IsDigit($c) })
    )) {
        $use = Get-KeeperPolicyProperty $Policy ($entry[0] + '-use')
        $count = @($Password.ToCharArray() | Where-Object { $entry[1].Invoke($_) }).Count
        if ($use -eq $true -and $count -lt [Math]::Max([int](Get-KeeperPolicyProperty $Policy ($entry[0] + '-min')), 1)) { return $false }
    }
    $allowed = Get-KeeperPolicyProperty $Policy 'special'
    $specials = @($Password.ToCharArray() | Where-Object { -not [char]::IsLetterOrDigit($_) })
    $specialUse = Get-KeeperPolicyProperty $Policy 'special-use'
    if ($specialUse -eq $true -and $specials.Count -lt [Math]::Max([int](Get-KeeperPolicyProperty $Policy 'special-min'), 1)) { return $false }
    if ($null -ne $allowed -and @($specials | Where-Object { $allowed.IndexOf($_) -lt 0 }).Count -gt 0) { return $false }
    return $true
}


function script:Test-KeeperPassphrasePolicy {
    param([string] $Passphrase, $Policy)

    if (-not $Passphrase -or -not $Policy) { return @() }
    if ((Get-KeeperPolicyProperty $Policy 'passphrase-allow') -eq $false) {
        return @('Passphrase generation is disabled by enterprise policy.')
    }
    $configured = Get-KeeperPolicyProperty $Policy 'passphrase-separator'
    if ($configured) { $configured = ([string]$configured).Replace([char]0x2423, ' ') }
    $supported = '-._?! '
    $separators = if ($configured) {
        -join @($supported.ToCharArray() | Where-Object { $configured.IndexOf($_) -ge 0 })
    } else { $supported }
    if (-not $separators) { return @('Passphrase policy has no supported separator.') }
    $separator = $separators.ToCharArray() | Where-Object { $Passphrase.IndexOf($_) -ge 0 } | Select-Object -First 1
    if (-not $separator) { return @('Passphrase must contain an allowed separator character.') }
    $words = $Passphrase.Split([char]$separator)
    if (@($words | Where-Object { -not $_ }).Count -gt 0) { return @('Passphrase contains an empty word.') }
    $minimumWords = Get-KeeperPolicyProperty $Policy 'passphrase-length'
    if (-not $minimumWords) { $minimumWords = 5 }
    if ($words.Count -lt [int]$minimumWords) {
        return @("Passphrase must contain at least $minimumWords words (got $($words.Count)).")
    }
    if ($words.Count -gt 9) { return @('Passphrase must contain at most 9 words.') }
    $capitalize = Get-KeeperPolicyProperty $Policy 'passphrase-capitalize'
    if ($null -eq $capitalize) { $capitalize = $true }
    $number = Get-KeeperPolicyProperty $Policy 'passphrase-number'
    if ($null -eq $number) { $number = $true }
    for ($i = 0; $i -lt $words.Count; $i++) {
        $word = $words[$i].Normalize([Text.NormalizationForm]::FormC)
        $hasNumber = $word -match '[0-9]$'
        if ($i -eq 0 -and $number -and -not $hasNumber) {
            return @('First passphrase word must end with a digit (0-9).')
        }
        if ($i -eq 0 -and $hasNumber) { $word = $word.Substring(0, $word.Length - 1) }
        if ($word.Length -lt 3 -or @($word.ToCharArray() | Where-Object { -not [char]::IsLetter($_) }).Count -gt 0 -or
            ($capitalize -and (-not [char]::IsUpper($word[0]) -or @($word.Substring(1).ToCharArray() | Where-Object { -not [char]::IsLower($_) }).Count -gt 0))) {
            if ($capitalize) { return @('Each passphrase word must start with a capital letter and contain at least 3 letters.') }
            return @('Each passphrase word must contain at least 3 letters.')
        }
    }
    return @()
}

function script:Test-KeeperGeneratedFieldToken {
    param($Fields)

    if (-not $Fields) { return $false }
    foreach ($key in $Fields.Keys) {
        $name = ([string]$key).Trim().TrimStart('$').Split('.')[0].Split(':')[0]
        if ($name -ieq 'password' -and $Fields[$key] -is [string] -and
            $Fields[$key] -match '^\$GEN(?::(.*))?$') { return $true }
    }
    return $false
}

function script:Resolve-KeeperGeneratedFieldValues {
    param($Fields, $Policy)

    if (-not $Fields) { return $true }
    foreach ($key in @($Fields.Keys)) {
        $name = ([string]$key).Trim().TrimStart('$').Split('.')[0].Split(':')[0]
        if ($name -ine 'password' -or $Fields[$key] -isnot [string]) { continue }
        $value = [string]$Fields[$key]
        if ($value -notmatch '^\$GEN(?::(.*))?$') { continue }
        $parts = if ($Matches[1]) { @($Matches[1].Split(',')) } else { @() }
        $algorithm = if ($parts.Count -eq 0 -or -not $parts[0]) { 'rand' } else { $parts[0].Trim().ToLowerInvariant() }
        if ($algorithm -eq 'rand') {
            if ($parts.Count -ne 0 -and $parts.Count -ne 1 -and $parts.Count -ne 2 -and $parts.Count -ne 6) {
                throw '$GEN:rand accepts a length or five rules: Length,Upper,Lower,Digit,Special.'
            }
            $rules = $null
            if ($parts.Count -gt 1) {
                $length = 0
                if (-not [int]::TryParse($parts[1], [ref]$length) -or $length -le 0) {
                    throw '$GEN:rand length must be a positive integer.'
                }
                if ($parts.Count -eq 6) {
                    $rules = @($length)
                    foreach ($part in $parts[2..5]) {
                        $count = 0
                        if (-not [int]::TryParse($part, [ref]$count)) {
                            throw '$GEN:rand rules must be integers: Length,Upper,Lower,Digit,Special.'
                        }
                        $rules += $count
                    }
                } else { $rules = @($length, 4, 4, 2, -1) }
            }
            $generatedPassword = New-KeeperGeneratedPassword -Policy $Policy -PasswordRules $rules
            if (-not $generatedPassword) { return $false }
            $Fields[$key] = $generatedPassword
        }
        elseif ($algorithm -eq 'passphrase') {
            if ($parts.Count -gt 5) { throw '$GEN:passphrase accepts at most four options.' }
            $rules = if ($parts.Count -gt 1) { @($parts[1..($parts.Count - 1)]) } else { @() }
            $generated = @{}
            if (-not (Set-KeeperPassphraseField -FieldDict $generated -PassphraseRuleValues $rules -Policy $Policy)) { return $false }
            $Fields[$key] = $generated['password']
        }
        else { throw "Unknown `$GEN algorithm '$algorithm'. Use rand or passphrase." }
    }
    return $true
}

function script:Test-KeeperRestrictedRecordType {
    param([KeeperSecurity.Vault.VaultOnline] $Vault, [string] $RecordType)

    if (-not $RecordType -or $RecordType -in @('legacy', 'general')) { return $false }
    [KeeperSecurity.Vault.RecordType] $type = $null
    if (-not $Vault.TryGetRecordTypeByName($RecordType, [ref]$type)) { return $false }
    try { $raw = Get-KeeperRecordPolicyValue -Vault $Vault -Name 'restrict_record_types' }
    catch {
        Write-Warning 'Cannot read restrict_record_types enterprise policy; record type changes are blocked.'
        return $true
    }
    if ($null -eq $raw) { return $false }
    try { $policy = $raw | ConvertFrom-Json -ErrorAction Stop } catch {
        Write-Warning 'Cannot read restrict_record_types enterprise policy; record type changes are blocked.'
        return $true
    }
    if ($policy -isnot [pscustomobject] -or (-not $policy.PSObject.Properties['std'] -and -not $policy.PSObject.Properties['ent'])) {
        Write-Warning 'Invalid restrict_record_types enterprise policy; record type changes are blocked.'
        return $true
    }
    if ($type.Scope -eq [KeeperSecurity.Vault.RecordTypeScope]::Standard) {
        $ids = $policy.std
    }
    elseif ($type.Scope -eq [KeeperSecurity.Vault.RecordTypeScope]::Enterprise) {
        $ids = $policy.ent
    }
    else {
        $ids = $null
    }
    try { return [bool]($ids | Where-Object { [int]$_ -eq $type.Id }) }
    catch {
        Write-Warning 'Invalid restrict_record_types enterprise policy; record type changes are blocked.'
        return $true
    }
}

# ---- propertyFile record type: "keyValuePairs" field support ----------------------------------

function script:Test-KeeperKeyValuePairsFieldKey {
    param([string] $FieldKey)
    return $FieldKey -match '^(?i:[fc]\.)?keyValuePairs(?:[.=]|$)'
}

function script:ConvertTo-KeeperPairString {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [System.Collections.IDictionary] -or ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string])) {
        return (ConvertTo-Json -InputObject $Value -Depth 100 -Compress)
    }
    if ($Value -is [System.IFormattable]) {
        return $Value.ToString($null, [System.Globalization.CultureInfo]::InvariantCulture)
    }
    return [string]$Value
}

# Normalizes parsed JSON/YAML/TOML content into ordered dictionaries and object[] lists.
function script:ConvertTo-KeeperPairObject {
    param($Value)
    if ($null -eq $Value -or $Value -is [string] -or $Value.GetType().IsPrimitive -or $Value -is [decimal]) { return $Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $map = [ordered]@{}
        foreach ($entry in $Value.GetEnumerator()) { $map[[string]$entry.Key] = ConvertTo-KeeperPairObject $entry.Value }
        return $map
    }
    if ($Value -is [System.Collections.Generic.IDictionary[string, object]]) {
        $map = [ordered]@{}
        foreach ($entry in $Value.GetEnumerator()) { $map[$entry.Key] = ConvertTo-KeeperPairObject $entry.Value }
        return $map
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $map = [ordered]@{}
        foreach ($property in $Value.PSObject.Properties) { $map[$property.Name] = ConvertTo-KeeperPairObject $property.Value }
        return $map
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) { $items.Add((ConvertTo-KeeperPairObject $item)) }
        return , $items.ToArray()
    }
    return $Value
}

function script:Test-KeeperPairObject {
    param($Value)
    if ($Value -isnot [System.Collections.IDictionary] -or -not $Value.Contains('key')) { return $false }
    foreach ($key in $Value.Keys) { if ([string]$key -cnotin @('key', 'value', 'notes')) { return $false } }
    return $true
}

function script:Test-KeeperPairGroupObject {
    param($Value)
    if ($Value -isnot [System.Collections.IDictionary] -or -not $Value.Contains('pairs') -or
        $Value['pairs'] -isnot [System.Collections.IList]) { return $false }
    foreach ($key in $Value.Keys) { if ([string]$key -cnotin @('id', 'name', 'pairs')) { return $false } }
    return $true
}

function script:Add-KeeperFlattenedPairs {
    param([string] $Prefix, $Value, $Pairs)
    if ($Value -is [System.Collections.IDictionary] -and $Value.Count -gt 0) {
        foreach ($key in $Value.Keys) {
            Add-KeeperFlattenedPairs $(if ($Prefix) { "$Prefix.$key" } else { [string]$key }) $Value[$key] $Pairs
        }
    }
    elseif ($Value -is [System.Collections.IList] -and $Value.Count -gt 0) {
        for ($i = 0; $i -lt $Value.Count; $i++) { Add-KeeperFlattenedPairs "$Prefix[$i]" $Value[$i] $Pairs }
    }
    elseif ($Prefix) {
        $text = if ($null -eq $Value -or $Value -is [System.Collections.IDictionary] -or
            ($Value -is [System.Collections.IList])) { '' } else { ConvertTo-KeeperPairString $Value }
        $Pairs.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewPair($Prefix, $text))
    }
}

function script:ConvertTo-KeeperKeyValuePairs {
    param($Value)
    $pairs = [System.Collections.Generic.List[KeeperSecurity.Vault.KeyValuePairEntry]]::new()
    if (Test-KeeperPairObject $Value) { $Value = @(, $Value) }
    if ($Value -is [System.Collections.IList]) {
        foreach ($item in $Value) {
            if (-not (Test-KeeperPairObject $item)) {
                throw 'Invalid key/value pair. Expected an object like {"key": "...", "value": "..."}'
            }
            $text = if ($item.Contains('value')) { ConvertTo-KeeperPairString $item['value'] } else { '' }
            $notes = if ($item.Contains('notes')) { ConvertTo-KeeperPairString $item['notes'] } else { '' }
            $pairs.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewPair((ConvertTo-KeeperPairString $item['key']), $text, $notes))
        }
        return , $pairs
    }
    if ($Value -is [System.Collections.IDictionary]) {
        Add-KeeperFlattenedPairs '' $Value $pairs
        return , $pairs
    }
    throw 'Expected an object or an array of {"key": "...", "value": "..."} objects'
}

function script:ConvertTo-KeeperKeyValuePairGroups {
    param($Value, [string] $GroupName)
    $Value = ConvertTo-KeeperPairObject $Value
    $groups = [System.Collections.Generic.List[KeeperSecurity.Vault.FieldTypeKeyValuePairs]]::new()
    if (Test-KeeperPairGroupObject $Value) { $Value = @(, $Value) }
    if ($Value -is [System.Collections.IList] -and $Value.Count -gt 0 -and
        -not @($Value | Where-Object { -not (Test-KeeperPairGroupObject $_) })) {
        foreach ($item in $Value) {
            $id = if ($item.Contains('id')) { ConvertTo-KeeperPairString $item['id'] } else { $null }
            $name = if ($item.Contains('name')) { ConvertTo-KeeperPairString $item['name'] } else { '' }
            $groups.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewGroup((ConvertTo-KeeperKeyValuePairs $item['pairs']), $name, $id))
        }
    }
    else {
        $groups.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewGroup((ConvertTo-KeeperKeyValuePairs $Value), $GroupName))
    }
    return , $groups
}

function script:ConvertFrom-KeeperJsonText {
    param([string] $Json)
    try {
        $data = ConvertFrom-Json -InputObject $Json -ErrorAction Stop
    }
    catch {
        throw "Invalid JSON: $($_.Exception.Message)"
    }
    # Windows PowerShell unrolls top-level arrays; keep them as a list
    if ($Json.TrimStart().StartsWith('[')) { return , (ConvertTo-KeeperPairObject @($data)) }
    return ConvertTo-KeeperPairObject $data
}

function script:Split-KeeperTextLines {
    param([string] $Text)
    return $Text.Replace("`r`n", "`n").Replace("`r", "`n").Split("`n")
}

function script:ConvertFrom-KeeperEnvText {
    param([string] $Text)
    $pairs = [System.Collections.Generic.List[KeeperSecurity.Vault.KeyValuePairEntry]]::new()
    foreach ($raw in (Split-KeeperTextLines $Text)) {
        $line = $raw.Trim()
        if ($line.Length -eq 0 -or $line[0] -eq '#') { continue }
        if ($line.StartsWith('export ', [System.StringComparison]::Ordinal)) { $line = $line.Substring(7).TrimStart() }
        $eq = $line.IndexOf('=')
        if ($eq -lt 0) { continue }
        $key = $line.Substring(0, $eq)
        if ($key.Trim().Length -eq 0) { continue }
        $value = $line.Substring($eq + 1).Trim()
        if ($value.Length -gt 0 -and ($value[0] -eq '"' -or $value[0] -eq "'")) {
            $quote = $value[0]
            $end = $value.IndexOf($quote, 1)
            while ($end -gt 0 -and $quote -eq '"' -and $value[$end - 1] -eq '\') { $end = $value.IndexOf($quote, $end + 1) }
            if ($end -gt 0) {
                $value = $value.Substring(1, $end - 1)
                if ($quote -eq '"') { $value = $value.Replace('\n', "`n").Replace('\"', '"').Replace('\\', '\') }
            }
        }
        else {
            for ($i = 1; $i -lt $value.Length; $i++) {
                if ($value[$i] -eq '#' -and [char]::IsWhiteSpace($value[$i - 1])) { $value = $value.Substring(0, $i).TrimEnd(); break }
            }
        }
        $pairs.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewPair($key, $value))
    }
    return , $pairs
}

function script:ConvertFrom-KeeperPropertyEscape {
    param([string] $Text)
    $sb = [System.Text.StringBuilder]::new()
    $i = 0
    while ($i -lt $Text.Length) {
        $ch = $Text[$i]
        if ($ch -ne '\' -or $i + 1 -ge $Text.Length) { [void]$sb.Append($ch); $i++; continue }
        $escaped = $Text[$i + 1]
        if ($escaped -eq 'u' -and $i + 6 -le $Text.Length -and $Text.Substring($i + 2, 4) -match '^[0-9a-fA-F]{4}$') {
            [void]$sb.Append([char][Convert]::ToInt32($Text.Substring($i + 2, 4), 16))
            $i += 6
            continue
        }
        switch -CaseSensitive ($escaped) {
            't' { [void]$sb.Append("`t") }
            'n' { [void]$sb.Append("`n") }
            'r' { [void]$sb.Append("`r") }
            'f' { [void]$sb.Append([char]12) }
            default { [void]$sb.Append($escaped) }
        }
        $i += 2
    }
    return $sb.ToString()
}

function script:ConvertFrom-KeeperPropertiesText {
    param([string] $Text)
    # join continued lines (odd number of trailing backslashes), skip comments
    $lines = [System.Collections.Generic.List[string]]::new()
    $buffer = [System.Text.StringBuilder]::new()
    $continued = $false
    foreach ($raw in (Split-KeeperTextLines $Text)) {
        $line = if ($continued) { $raw.Trim() } else { $raw.TrimStart() }
        if (-not $continued -and ($line.Length -eq 0 -or $line[0] -eq '#' -or $line[0] -eq '!')) { continue }
        $trailing = $line.Length - $line.TrimEnd('\').Length
        if ($trailing % 2 -eq 1) { [void]$buffer.Append($line.Substring(0, $line.Length - 1)); $continued = $true; continue }
        $lines.Add($buffer.ToString() + $line)
        [void]$buffer.Clear()
        $continued = $false
    }
    if ($continued) { $lines.Add($buffer.ToString()) }

    $pairs = [System.Collections.Generic.List[KeeperSecurity.Vault.KeyValuePairEntry]]::new()
    foreach ($line in $lines) {
        $keyEnd = $line.Length
        $i = 0
        while ($i -lt $line.Length) {
            $ch = $line[$i]
            if ($ch -eq '\') { $i += 2; continue }
            if ($ch -eq '=' -or $ch -eq ':' -or [char]::IsWhiteSpace($ch)) { $keyEnd = $i; break }
            $i++
        }
        $keyEnd = [Math]::Min($keyEnd, $line.Length)
        $rest = $line.Substring($keyEnd).TrimStart()
        if ($rest.Length -gt 0 -and ($rest[0] -eq '=' -or $rest[0] -eq ':')) { $rest = $rest.Substring(1).TrimStart() }
        $key = ConvertFrom-KeeperPropertyEscape $line.Substring(0, $keyEnd)
        if ($key.Length -gt 0) {
            $pairs.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewPair($key, (ConvertFrom-KeeperPropertyEscape $rest)))
        }
    }
    return , $pairs
}

# YAML/TOML parsing needs the optional YamlDotNet / Tomlyn assemblies next to the module.
function script:Import-KeeperOptionalAssembly {
    param([string] $TypeName, [string] $AssemblyFile)
    if ($TypeName -as [type]) { return }
    $path = Join-Path $PSScriptRoot $AssemblyFile
    if (Test-Path -LiteralPath $path) { Add-Type -Path $path -ErrorAction Stop }
    if (-not ($TypeName -as [type])) {
        throw "$AssemblyFile is required to read this file type but was not found in the module folder."
    }
}

function script:Read-KeeperKeyValuePairFile {
    param([string] $Path, [string] $GroupName)
    $fullPath = $Path
    if ($Path -eq '~' -or $Path.StartsWith('~/', [System.StringComparison]::Ordinal) -or $Path.StartsWith('~\', [System.StringComparison]::Ordinal)) {
        $fullPath = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)) $Path.Substring(1).TrimStart('/', '\')
    }
    elseif ($Path.StartsWith('~', [System.StringComparison]::Ordinal)) {
        throw "Property file `"$Path`": named-user home expansion (~username) is not supported."
    }
    if (-not [System.IO.File]::Exists($fullPath)) { throw "Property file `"$Path`" not found" }

    $extension = [System.IO.Path]::GetExtension($fullPath).ToLowerInvariant()
    if (-not $extension -and [System.IO.Path]::GetFileName($fullPath) -ieq '.env') { $extension = '.env' }
    $name = if ($null -ne $GroupName -and $GroupName.Length -gt 0) { $GroupName } else { [System.IO.Path]::GetFileName($fullPath) }
    $content = [System.IO.File]::ReadAllText($fullPath, (New-Object System.Text.UTF8Encoding $false))

    try {
        switch ($extension) {
            '.env' { $pairs = ConvertFrom-KeeperEnvText $content }
            '.properties' { $pairs = ConvertFrom-KeeperPropertiesText $content }
            '.json' { return ConvertTo-KeeperKeyValuePairGroups (ConvertFrom-KeeperJsonText $content) $name }
            { $_ -in '.yaml', '.yml' } {
                Import-KeeperOptionalAssembly 'YamlDotNet.Serialization.DeserializerBuilder' 'YamlDotNet.dll'
                $data = (New-Object YamlDotNet.Serialization.DeserializerBuilder).Build().Deserialize($content, [object])
                if ($null -eq $data) { $data = @() }
                return ConvertTo-KeeperKeyValuePairGroups $data $name
            }
            '.toml' {
                Import-KeeperOptionalAssembly 'Tomlyn.TomlSerializer' 'Tomlyn.dll'
                $data = [Tomlyn.TomlSerializer]::Deserialize[System.Collections.Generic.Dictionary[string, object]]($content)
                return ConvertTo-KeeperKeyValuePairGroups $data $name
            }
            default {
                throw "unsupported type `"$(if ($extension) { $extension } else { '(none)' })`". Supported: .env, .properties, .json, .yaml, .yml, .toml"
            }
        }
    }
    catch {
        throw "Property file `"$Path`": $($_.Exception.Message)"
    }
    $groups = [System.Collections.Generic.List[KeeperSecurity.Vault.FieldTypeKeyValuePairs]]::new()
    $groups.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewGroup($pairs, $name))
    return , $groups
}

# Parses a field value: '@file', '$JSON:json' or inline 'KEY=VALUE; KEY2=VALUE2'.
function script:ConvertTo-KeeperKeyValuePairInput {
    param($Value, [string] $GroupName)
    if (-not ('KeeperSecurity.Vault.KeyValuePairEntry' -as [type])) {
        throw 'The loaded KeeperSdk.dll does not support propertyFile (keyValuePairs). Copy the rebuilt KeeperSdk.dll into the module folder and start a new PowerShell session.'
    }
    if ($Value -isnot [string]) { return ConvertTo-KeeperKeyValuePairGroups $Value $GroupName }
    if ($Value.StartsWith('$JSON:', [System.StringComparison]::OrdinalIgnoreCase)) {
        return ConvertTo-KeeperKeyValuePairGroups (ConvertFrom-KeeperJsonText $Value.Substring(6)) $GroupName
    }
    if ($Value.StartsWith('@')) { return Read-KeeperKeyValuePairFile $Value.Substring(1).Trim() $GroupName }
    $groups = [System.Collections.Generic.List[KeeperSecurity.Vault.FieldTypeKeyValuePairs]]::new()
    $pairs = [KeeperSecurity.Vault.KeyValuePairsUtils]::ParseText($Value)
    $groups.Add([KeeperSecurity.Vault.KeyValuePairsUtils]::NewGroup($pairs, $GroupName))
    return , $groups
}

function script:Remove-KeeperPairPasswordFields {
    param([KeeperSecurity.Vault.TypedRecord] $Record, [string] $GroupName, $KeepLabels)
    if ([string]::IsNullOrEmpty($GroupName)) { return }
    $prefix = $GroupName + '.'
    $stale = @($Record.Custom | Where-Object {
            $_.FieldName -ieq 'password' -and $_.FieldLabel -and
            $_.FieldLabel.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) -and
            ($null -eq $KeepLabels -or -not $KeepLabels.Contains($_.FieldLabel))
        })
    foreach ($field in $stale) { [void]$Record.Custom.Remove($field) }
}

function script:Set-KeeperPairPasswordField {
    param([KeeperSecurity.Vault.TypedRecord] $Record, [string] $Label, [string] $Value)
    $field = $Record.Custom | Where-Object { $_.FieldName -ieq 'password' -and $_.FieldLabel -ieq $Label } | Select-Object -First 1
    if (-not $field) {
        $field = [KeeperSecurity.Vault.VaultDataExtensions]::CreateTypedField('password', $Label)
        $Record.Custom.Add($field)
    }
    while ($field.Count -gt 0) { $field.DeleteValueAt(0) }
    $field.ObjectValue = $Value
}

# Adds, replaces or removes keyValuePairs groups on a typed record.
#   keyValuePairs=...            unnamed group of the standard (or unlabeled custom) field
#   f.keyValuePairs.NAME=...     add/replace standard group NAME, other groups preserved
#   keyValuePairs.LABEL=... / c.keyValuePairs.LABEL=...   custom field labeled LABEL
# An empty value clears the groups (or removes the named group / custom field).
function script:Set-KeeperRecordKeyValuePairs {
    param([KeeperSecurity.Vault.TypedRecord] $Record, [string] $FieldKey, $Value, [bool] $AutoMask = $true)
    $custom = $false
    $label = ''
    $groupName = $null
    if ($FieldKey -match '^(?i:f\.keyValuePairs)(?:\.(.*))?$') { $label = $Matches[1]; if ($label) { $groupName = $label } }
    elseif ($FieldKey -match '^(?i:c\.keyValuePairs)(?:\.(.*))?$') { $custom = $true; $label = $Matches[1] }
    elseif ($FieldKey -match '^(?i:keyValuePairs)\.(.+)$') { $custom = $true; $label = $Matches[1] }
    elseif ($FieldKey -notmatch '^(?i:keyValuePairs)$') { throw "Invalid keyValuePairs field specification '$FieldKey'." }
    if ($null -eq $label) { $label = '' }

    $target = $null
    if (-not $custom) {
        $target = $Record.Fields | Where-Object { $_.FieldName -ieq 'keyValuePairs' } | Select-Object -First 1
    }
    if (-not $target) {
        $customLabel = if ($custom) { $label } else { '' }
        $target = $Record.Custom | Where-Object { $_.FieldName -ieq 'keyValuePairs' -and [string]$_.FieldLabel -ieq $customLabel } | Select-Object -First 1
    }

    if ($null -eq $Value -or ($Value -is [string] -and $Value.Length -eq 0)) {
        if (-not $target) { return }
        if ($groupName) {
            for ($i = $target.Values.Count - 1; $i -ge 0; $i--) {
                if ($target.Values[$i].Name -ceq $groupName) { $target.Values.RemoveAt($i) }
            }
            Remove-KeeperPairPasswordFields $Record $groupName $null
        }
        elseif ($custom) {
            [void]$Record.Custom.Remove($target)
        }
        else {
            foreach ($g in @($target.Values)) { Remove-KeeperPairPasswordFields $Record $g.Name $null }
            $target.Values.Clear()
            foreach ($f in @($Record.Custom | Where-Object { $_.FieldName -ieq 'keyValuePairs' -and -not $_.FieldLabel })) {
                [void]$Record.Custom.Remove($f)
            }
        }
        return
    }

    try { $groups = ConvertTo-KeeperKeyValuePairInput $Value $groupName }
    catch { throw [System.ArgumentException]::new("Field `"keyValuePairs`": $($_.Exception.Message)") }
    if (-not @($groups | Where-Object { $_.Pairs.Count -gt 0 })) {
        Write-Warning "Field `"keyValuePairs`": no key/value pairs found in `"$Value`""
    }

    if (-not $target) {
        $target = [KeeperSecurity.Vault.VaultDataExtensions]::CreateTypedField('keyValuePairs', $(if ($custom) { $label } else { '' }))
        $Record.Custom.Add($target)
    }
    foreach ($group in $groups) {
        $hadPairs = $group.Pairs.Count -gt 0
        $keep = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($AutoMask) {
            $plain = $null
            $passwords = $null
            [KeeperSecurity.Vault.KeyValuePairsUtils]::SplitPasswordPairs($group.Pairs, [ref]$plain, [ref]$passwords)
            foreach ($pair in $passwords) {
                if ([string]::IsNullOrEmpty($pair.Value)) { continue }
                $passwordLabel = if ($group.Name) { "$($group.Name).$($pair.Key)" } else { $pair.Key }
                [void]$keep.Add($passwordLabel)
                Set-KeeperPairPasswordField $Record $passwordLabel $pair.Value
            }
            $group.Pairs = $plain
        }
        if ($hadPairs -and $group.Name) { Remove-KeeperPairPasswordFields $Record $group.Name $keep }

        $existing = -1
        for ($i = 0; $i -lt $target.Values.Count; $i++) {
            if ($target.Values[$i].Name -ceq $group.Name) { $existing = $i; break }
        }
        if ($group.Pairs.Count -eq 0) {
            if ($hadPairs -and $existing -ge 0) { $target.Values.RemoveAt($existing) }
            continue
        }
        if ($existing -ge 0) { $target.Values[$existing].Pairs = $group.Pairs } else { $target.Values.Add($group) }
    }
}

# Builds [NAME=]FILE arguments from -KeyValueFile ('=' separates NAME only if the whole value is not a file).
function script:ConvertTo-KeeperKeyValueFileSpec {
    param([string] $File)
    $eq = $File.IndexOf('=')
    if ($eq -le 0 -or [System.IO.File]::Exists($File)) { return @{ Key = 'keyValuePairs'; Value = "@$File" } }
    return @{ Key = "f.keyValuePairs.$($File.Substring(0, $eq))"; Value = "@$($File.Substring($eq + 1))" }
}

# Masked, display-ready copy of a keyValuePairs group.
function script:ConvertTo-KeeperPairGroupView {
    param($Group, [bool] $Unmask)
    [ordered]@{
        id    = $Group.Id
        name  = $Group.Name
        pairs = @($Group.Pairs | ForEach-Object {
                [ordered]@{
                    key   = $_.Key
                    value = if ([KeeperSecurity.Vault.KeyValuePairsUtils]::IsPasswordKey($_.Key)) {
                        [KeeperSecurity.Vault.RecordSecurity]::Mask($_.Value, $Unmask)
                    } else { $_.Value }
                    notes = $_.Notes
                }
            })
    }
}

function Get-KeeperRecordListItems {
    Param(
        [Parameter(Mandatory = $true)][KeeperSecurity.Vault.VaultOnline] $Vault,
        [Parameter()][switch] $ClassicOnly
    )

    if (-not $Vault) {
        Write-Error -Message "Not connected to Keeper. Please run Connect-Keeper first."
        return [System.Collections.Generic.List[KeeperRecordListItem]]::new()
    }

    $records = [System.Collections.Generic.List[KeeperRecordListItem]]::new()

    if (-not $ClassicOnly.IsPresent) {
        foreach ($record in $Vault.KeeperNSFRecordEntries) {
            $name = if ($record.Title) { $record.Title } else { '' }
            $type = if ($record.Type) { $record.Type } else { 'Unknown' }
            if (Get-Command Get-KdRecordTypeAndTitle -ErrorAction SilentlyContinue) {
                $meta = Get-KdRecordTypeAndTitle $record
                $type = $meta.Type
                if (-not $name) { $name = $meta.Title }
            }

            $item = [KeeperRecordListItem]::new()
            $item.RecordUid = $record.RecordUid
            $item.Name      = $name
            $item.Type      = $type
            $item.Category    = 'nested'
            $item.Description = if ($record.Notes) { $record.Notes.Trim() } else { '' }
            $item.Version     = $record.Version
            $item.Revision    = $record.Revision
            $item.Shared      = $record.Shared
            $records.Add($item) | Out-Null
        }
    }

    foreach ($record in $Vault.KeeperRecords) {
        if ($record.Version -ne 2 -and $record.Version -ne 3) { continue }

        $item = [KeeperRecordListItem]::new()
        $item.RecordUid = $record.Uid
        $item.Name      = if ($record.Title) { $record.Title } else { '' }
        $item.Type      = [KeeperSecurity.Utils.RecordTypesUtils]::KeeperRecordType($record)
        $item.Category    = 'classic'
        $item.Description = if ($record.Notes) { $record.Notes.Trim() } else { '' }
        $item.Version     = $record.Version
        $item.Revision    = $record.Revision
        $item.Shared      = $record.Shared
        $records.Add($item) | Out-Null
    }

    return $records
}

function ConvertTo-KeeperRecordListRow {
    Param(
        [Parameter(Mandatory = $true)][KeeperRecordListItem] $Item,
        [switch] $FullDescription
    )

    $desc = $Item.Description
    if (-not $FullDescription.IsPresent -and -not [string]::IsNullOrEmpty($desc)) {
        $desc = ($desc -replace '\s+', ' ').Trim()
        if ($desc.Length -gt 36) { $desc = $desc.Substring(0, 33) + '...' }
    }

    [PSCustomObject]@{
        UID         = $Item.RecordUid
        Name        = $Item.Name
        Type        = $Item.Type
        Category    = $Item.Category
        Description = $desc
        Version     = $Item.Version
        Revision    = $Item.Revision
        Shared      = $Item.Shared
    }
}

function Test-KeeperGetFieldSensitive {
    Param([string] $Name)

    if (-not $Name) { return $false }
    $fieldType = $Name.Split(':')[0]
    $normalized = $fieldType -replace '[^a-zA-Z0-9]', ''
    if ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($normalized)) { return $true }
    return $normalized -in @(
        'note', 'json', 'paymentCard', 'bankAccount', 'securityQuestion',
        'accountNumber', 'cardNumber', 'cardSecurityCode', 'routingNumber',
        'securityAnswer', 'recoveryCode', 'recoveryCodes', 'backupCode', 'backupCodes',
        'socialSecurityNumber', 'ssn', 'cvv', 'cvc', 'secretKey', 'accessKey'
    )
}

function ConvertTo-KeeperClassicRecordJson {
    Param(
        [Parameter(Mandatory = $true)][KeeperSecurity.Vault.KeeperRecord] $Record,
        [Parameter(Mandatory = $true)][KeeperSecurity.Vault.VaultOnline] $Vault,
        [switch] $Unmask
    )

    $ErrorActionPreference = 'Stop'

    $json = [ordered]@{
        record_uid  = $Record.Uid
        source      = 'classic'
    }
    if ($Record -is [KeeperSecurity.Vault.PasswordRecord]) {
        $json['title'] = $Record.Title
        $json['record_type'] = 'general'
        if ($Record.Login) { $json['login'] = $Record.Login }
        if ($Record.Password) {
            $json['password'] = [KeeperSecurity.Vault.RecordSecurity]::Mask($Record.Password, $Unmask.IsPresent)
        }
        if ($Record.Link) { $json['login_url'] = $Record.Link }
        if ($Record.Custom.Count -gt 0) {
            $json['custom_fields'] = @($Record.Custom | ForEach-Object {
                [ordered]@{
                    name  = $_.Name
                    value = if ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($_.Name) -or
                        (Test-KeeperGetFieldSensitive $_.Name) -or (Test-KeeperGetFieldSensitive $_.Type)) {
                        [KeeperSecurity.Vault.RecordSecurity]::Mask($_.Value, $Unmask.IsPresent)
                    } else { $_.Value }
                    type  = $_.Type
                }
            })
        }
        if ($Record.Totp) {
            $json['totp'] = [KeeperSecurity.Vault.RecordSecurity]::Mask($Record.Totp, $Unmask.IsPresent)
        }
        if ($Record.Attachments.Count -gt 0) {
            $json['attachments'] = @($Record.Attachments | ForEach-Object {
                [ordered]@{ id = $_.Id; name = $_.Name; size = $_.Size }
            })
        }
        if ($Record.Notes) { $json['notes'] = $Record.Notes }
    }
    elseif ($Record -is [KeeperSecurity.Vault.TypedRecord]) {
        $json['type'] = $Record.TypeName
        $json['title'] = $Record.Title
        foreach ($group in @('Fields', 'Custom')) {
            $json[$group.ToLowerInvariant()] = @($Record.$group | ForEach-Object {
                $field = $_
                $values = @(
                    for ($i = 0; $i -lt $field.Count; $i++) {
                        $value = $field.GetValueAt($i)
                        if ($value -is [KeeperSecurity.Vault.FieldTypeKeyValuePairs]) {
                            ConvertTo-KeeperPairGroupView $value $Unmask.IsPresent
                        }
                        elseif (([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($field) -or
                            (Test-KeeperGetFieldSensitive $field.FieldName) -or
                            (Test-KeeperGetFieldSensitive $field.FieldLabel)) -and
                            -not $Unmask.IsPresent) {
                            [KeeperSecurity.Vault.RecordSecurity]::Mask([string]$value, $false)
                        } else { $value }
                    }
                )
                $entry = [ordered]@{ type = $field.FieldName; value = $values }
                if ($field.FieldLabel) { $entry['label'] = $field.FieldLabel }
                $entry
            })
        }
        if ($Record.Notes) { $json['notes'] = $Record.Notes }
    }
    $json['version'] = $Record.Version
    $json['shared'] = [bool]$Record.Shared
    $json['client_modified_time'] = $Record.ClientModified.LocalDateTime.ToString('yyyy-MM-ddTHH:mm:ss')

    $recordUids = [System.Collections.Generic.List[string]]::new()
    $recordUids.Add($Record.Uid)
    $shares = $Vault.GetSharesForRecords($recordUids).GetAwaiter().GetResult() |
        Where-Object { $_.RecordUid -eq $Record.Uid } | Select-Object -First 1
    if ($shares) {
        if ($null -ne $shares.UserPermissions) {
            $json['user_permissions'] = @($shares.UserPermissions | ForEach-Object {
                [ordered]@{
                    username = $_.Username
                    owner = [bool]$_.Owner
                    sharable = [bool]$_.CanShare
                    editable = [bool]$_.CanEdit
                }
            })
        }
        if ($null -ne $shares.SharedFolderPermissions) {
            $json['shared_folder_permissions'] = @($shares.SharedFolderPermissions | ForEach-Object {
                [ordered]@{
                    shared_folder_uid = $_.SharedFolderUid
                    can_edit = [bool]$_.CanEdit
                    can_share = [bool]$_.CanShare
                }
            })
        }
    }
    $json['revision'] = $Record.Revision
    $folder = $Vault.Folders | Where-Object { $_.Records.Contains($Record.Uid) } | Select-Object -First 1
    $json['folder'] = [ordered]@{
        uid = if ($folder) { $folder.FolderUid } else { $null }
        path = if ($folder) { Get-KeeperJsonFolderPath -Vault $Vault -FolderUid $folder.FolderUid } else { '/' }
    }
    ConvertTo-Json -InputObject $json -Depth 10
}

function Show-KeeperClassicRecordDetail {
    Param(
        [Parameter(Mandatory = $true)][KeeperSecurity.Vault.KeeperRecord] $Record,
        [Parameter(Mandatory = $true)][KeeperSecurity.Vault.VaultOnline] $Vault,
        [switch] $Unmask
    )

    function Write-DetailRow([string]$Label, $Value) {
        Write-Host ('    {0,25}: {1}' -f $Label, $Value)
    }
    function Get-ShareStatus([bool]$CanEdit, [bool]$CanShare) {
        if ($CanEdit -and $CanShare) { return 'Can Edit & Share' }
        if ($CanEdit) { return 'Can Edit' }
        if ($CanShare) { return 'Can Share' }
        return 'Read Only'
    }

    Write-Host ''
    Write-DetailRow 'Record UID' $Record.Uid
    Write-DetailRow 'Type' ([KeeperSecurity.Utils.RecordTypesUtils]::KeeperRecordType($Record))
    Write-DetailRow 'Title' $Record.Title
    Write-DetailRow 'Notes' $Record.Notes

    if ($Record -is [KeeperSecurity.Vault.PasswordRecord]) {
        Write-DetailRow '$login' $Record.Login
        Write-DetailRow '$password' ([KeeperSecurity.Vault.RecordSecurity]::Mask($Record.Password, $Unmask.IsPresent))
        Write-DetailRow '$url' $Record.Link
        foreach ($custom in $Record.Custom) {
            $value = if ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($custom.Name)) {
                [KeeperSecurity.Vault.RecordSecurity]::Mask($custom.Value, $Unmask.IsPresent)
            } else { $custom.Value }
            Write-DetailRow $custom.Name $value
        }
        if ($Record.Totp) {
            Write-DetailRow '$oneTimeCode' ([KeeperSecurity.Vault.RecordSecurity]::Mask($Record.Totp, $Unmask.IsPresent))
        }
    }
    elseif ($Record -is [KeeperSecurity.Vault.TypedRecord]) {
        foreach ($field in @($Record.Fields) + @($Record.Custom)) {
            $label = [KeeperSecurity.Utils.RecordTypesUtils]::GetTypedFieldName($field)
            if ($field.FieldName -ieq 'keyValuePairs') {
                $allGroups = @(for ($g = 0; $g -lt $field.Count; $g++) { $field.GetValueAt($g) })
                $groups = @($allGroups | Where-Object { $_.Pairs | Where-Object { $_.Key -or $_.Value } })
                if ($groups.Count -eq 0) { continue }
                Write-DetailRow $label ''
                foreach ($group in $groups) {
                    if ($group.Name) { Write-DetailRow "  $($group.Name)" '' }
                    foreach ($pair in ($group.Pairs | Where-Object { $_.Key -or $_.Value })) {
                        $text = if ([KeeperSecurity.Vault.KeyValuePairsUtils]::IsPasswordKey($pair.Key)) {
                            [KeeperSecurity.Vault.RecordSecurity]::Mask($pair.Value, $Unmask.IsPresent)
                        } else { $pair.Value }
                        if ($pair.Notes) { $text += "  ($($pair.Notes))" }
                        Write-DetailRow "    $($pair.Key)" $text
                    }
                }
                continue
            }
            $values = @([KeeperSecurity.Utils.RecordTypesUtils]::GetTypedFieldValues($field))
            for ($i = 0; $i -lt [Math]::Max($values.Count, 1); $i++) {
                $value = if ($i -lt $values.Count) { $values[$i] } else { '' }
                if ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($field)) {
                    $value = [KeeperSecurity.Vault.RecordSecurity]::Mask([string]$value, $Unmask.IsPresent)
                }
                Write-DetailRow $(if ($i -eq 0) { $label } else { '' }) $value
            }
        }
    }

    Write-DetailRow 'Last Modified' $Record.ClientModified.LocalDateTime.ToString('F')
    $recordUids = [System.Collections.Generic.List[string]]::new()
    $recordUids.Add($Record.Uid)
    $shares = $Vault.GetSharesForRecords($recordUids).GetAwaiter().GetResult() |
        Where-Object { $_.RecordUid -eq $Record.Uid } | Select-Object -First 1
    if ($shares.UserPermissions.Count -gt 0) {
        Write-Host ''
        Write-DetailRow 'User Shares' ''
        foreach ($user in $shares.UserPermissions) {
            $status = if ($user.Owner) { 'Owner' } elseif ($user.AwaitingApproval) { 'Awaiting Approval' } else {
                Get-ShareStatus $user.CanEdit $user.CanShare
            }
            if ($user.Expiration) { $status += ' (Expires: ' + $user.Expiration.LocalDateTime.ToString('g') + ')' }
            Write-DetailRow $user.Username $status
        }
    }
    if ($null -ne $shares.SharedFolderPermissions) {
        Write-Host ''
        Write-DetailRow 'Shared Folders' ''
        foreach ($permission in $shares.SharedFolderPermissions) {
            [KeeperSecurity.Vault.SharedFolder]$folder = $null
            $name = if ($Vault.TryGetSharedFolder($permission.SharedFolderUid, [ref]$folder)) {
                $folder.Name
            } else { $permission.SharedFolderUid }
            Write-DetailRow $name (Get-ShareStatus $permission.CanEdit $permission.CanShare)
        }
    }
    Write-Host ''
}

function Test-KeeperRecordFormattedListOutput {
    Param(
        [Parameter(Mandatory = $true)][System.Management.Automation.InvocationInfo] $Invocation
    )

    if ([Console]::IsOutputRedirected) { return $false }

    $line = $Invocation.Line
    if ([string]::IsNullOrWhiteSpace($line)) { return $true }

    if ($line -match '(?<![\w-])(kr|Get-KeeperRecord)\b[^;\r\n]*\|\s*\S') { return $false }
    if ($line -match '=\s*(kr\b|Get-KeeperRecord\b)') { return $false }

    return $true
}

function script:Get-KeeperRecordByUid {
    <#
        .Synopsis
        Fetch a record by UID for piping to other commands

        .Description
        Internal helper that retrieves a record object for scripting/piping use.
        Use for programmatic access. For interactive display, use Get-KeeperRecord instead.

        .Parameter Uid
        Record UID to fetch

        .Parameter Vault
        Vault instance to search

        .Example
        $record = Get-KeeperRecordByUid -Uid "abc123" -Vault $vault
        $record | Copy-KeeperToClipboard
    #>
    [CmdletBinding()]
    [OutputType([KeeperSecurity.Vault.KeeperRecord])]
    Param (
        [Parameter(Mandatory = $true)]
        [string] $Uid,

        [Parameter(Mandatory = $true)]
        [KeeperSecurity.Vault.VaultOnline] $Vault
    )

    [KeeperSecurity.Vault.KeeperRecord]$record = $null
    if ($Vault.TryGetKeeperRecord($Uid, [ref]$record)) {
        return $record
    }
    return $null
}

function Get-KeeperRecord {
    <#
	.Synopsis
	Get Keeper Records

	.Description
	Lists classic and nested records with Category and Description.
	Always returns a KeeperRecord object; password visibility only changes how it is displayed.
    It does not change the object, so properties and pipelines continue to work normally.

	.Parameter Uid
	Record UID

	.Parameter Filter
	Return matching classic records only as KeeperRecord objects

	.Parameter Format
	Output table (default) or JSON. -Filter and the default list view return arrays; -Uid returns classic or NSF record JSON.

	.Parameter AsObject
	Return unified list rows (KeeperRecordListItem) for scripting

	.Parameter ClassicOnly
	Exclude nested shared (NSF) records from the interactive list

	.Parameter Unmask
	Display hidden fields in formatted output. Object output exposes the record password to the pipeline.

	.Example
	kr -Filter "database" -Format json

	.Example
	kr -Uid "ABC123" -Format json
#>
    [CmdletBinding()]
    [OutputType([KeeperSecurity.Vault.KeeperRecord[]])]
    Param (
        [string] $Uid,
        [string] $Filter,
        [Parameter()][ValidateSet('table','json')][string] $Format = 'table',
        [Parameter()][switch] $AsObject,
        [Parameter()][switch] $ClassicOnly,
        [switch] $Unmask
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    if ($Uid) {
        $record = Get-KeeperRecordByUid -Uid $uid -Vault $vault
        if ($null -ne $record) {
            if ($Format -eq 'json' -and $record -isnot [KeeperSecurity.Vault.PasswordRecord] -and
                $record -isnot [KeeperSecurity.Vault.TypedRecord]) {
                Write-Error -Message "JSON output is not supported for record type $($record.GetType().Name)." -ErrorAction Stop
            }
            if ($Format -eq 'json' -and ($record -is [KeeperSecurity.Vault.PasswordRecord] -or
                $record -is [KeeperSecurity.Vault.TypedRecord])) {
                ConvertTo-KeeperClassicRecordJson -Record $record -Vault $vault -Unmask:$Unmask
                $vault.AuditLogRecordOpen($record.Uid)
                if ($Unmask.IsPresent -and [KeeperSecurity.Vault.RecordSecurity]::HasPassword($record)) {
                    $vault.AuditLogRecordRevealPassword($record.Uid)
                }
                return
            }
            $interactive = Test-KeeperRecordFormattedListOutput -Invocation $MyInvocation
            $reveal = $Unmask.IsPresent -or (Get-KeeperPasswordVisible)
            if ($interactive) {
                if ($record -is [KeeperSecurity.Vault.PasswordRecord] -or $record -is [KeeperSecurity.Vault.TypedRecord]) {
                    Show-KeeperClassicRecordDetail -Record $record -Vault $vault -Unmask:$reveal
                }
                else {
                    Show-RecordDetails -RecordData $record -Unmask:$reveal
                }
            }
            else {
                $record
            }
            $vault.AuditLogRecordOpen($record.Uid)
            if (((-not $interactive) -or $reveal) -and `
                [KeeperSecurity.Vault.RecordSecurity]::HasPassword($record)) {
                $vault.AuditLogRecordRevealPassword($record.Uid)
            }
        }
        elseif (resolveKeeperNSFRecord -Identifier $Uid -Vault $vault) {
            if ($Format -eq 'json') {
                Get-KeeperNSFRecord -Uid $Uid -Format json -Unmask:$Unmask
                return
            }
            Get-KeeperNSFRecord -Uid $Uid -Unmask:$Unmask
        }
    }
    elseif ($Filter) {
        if ($Format -eq 'json') {
            $rows = [System.Collections.Generic.List[object]]::new()
        }
        foreach ($record in $vault.KeeperRecords) {
            $match = $($record.Uid, $record.TypeName, $record.Title, $record.Notes) | Select-String $Filter | Select-Object -First 1
            if (-not $match) {
                continue
            }
            if ($Format -eq 'json') {
                $item = [KeeperRecordListItem]::new()
                $item.RecordUid = $record.Uid
                $item.Name = if ($record.Title) { $record.Title } else { '' }
                $item.Type = [KeeperSecurity.Utils.RecordTypesUtils]::KeeperRecordType($record)
                $item.Category = 'classic'
                $item.Description = if ($record.Notes) { $record.Notes.Trim() } else { '' }
                $item.Version = $record.Version
                $item.Revision = $record.Revision
                $item.Shared = $record.Shared
                $rows.Add((ConvertTo-KeeperRecordListRow -Item $item -FullDescription)) | Out-Null
                continue
            }
            $record
        }
        if ($Format -eq 'json') {
            ConvertTo-Json -InputObject ([object[]]$rows.ToArray()) -Depth 4
        }
    }
    else {
        if ($Format -eq 'json') {
            $rows = [System.Collections.Generic.List[object]]::new()
            foreach ($item in (Get-KeeperRecordListItems -Vault $vault -ClassicOnly:$ClassicOnly.IsPresent | Sort-Object -Property Name)) {
                $rows.Add((ConvertTo-KeeperRecordListRow -Item $item -FullDescription)) | Out-Null
            }
            ConvertTo-Json -InputObject ([object[]]$rows.ToArray()) -Depth 4
            return
        }
        $useListOutput = $AsObject.IsPresent -or (Test-KeeperRecordFormattedListOutput -Invocation $MyInvocation)
        if ($useListOutput) {
            $items = [System.Collections.Generic.List[KeeperRecordListItem]]::new()
            foreach ($item in (Get-KeeperRecordListItems -Vault $vault -ClassicOnly:$ClassicOnly.IsPresent | Sort-Object -Property Name)) {
                $items.Add($item) | Out-Null
            }

            if (-not $AsObject.IsPresent) {
                if ($items.Count -eq 0) {
                    Write-Host "No records found."
                    return
                }

                Write-Host ""
                Write-Host "Found $($items.Count) record(s)" -ForegroundColor Green
                Write-Host ""

                $rows = foreach ($item in $items) {
                    ConvertTo-KeeperRecordListRow -Item $item
                }
                return $rows
            }

            return $items
        }

        foreach ($record in $vault.KeeperRecords) {
            $record
        }
    }
}
New-Alias -Name kr -Value Get-KeeperRecord


function Copy-KeeperToClipboard {
    <#
	.Synopsis
	Copy record field or password to clipboard or output

	.Parameter Record
	Record UID, title, or any object containing property Uid

	.Parameter Field
	Record field to copy. Supports: Login, Password, URL, Notes, or any custom field name. Default is Password.

	.Parameter Output
	Output destination: Clipboard (default), Stdout, StdoutHidden, Variable

	.Parameter Username
	Match login name to help select the correct record when multiple records have the same title

	.Parameter Login
	Copy login field instead of password

	.Parameter Totp
	Copy TOTP code instead of password

	.Parameter CopyUid
	Copy record UID instead of password

	.Parameter Name
	Variable name when Output is set to Variable

	.Parameter Revision
	Use specific record revision from history (1 = oldest/V.1, 2 = V.2, etc.). Default uses current version.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)] $Record,
        [string] $Field = 'Password',
        [string] [ValidateSet('Clipboard', 'Stdout', 'StdoutHidden', 'Variable')] $Output = 'Clipboard',
        [string] $Username,
        [Alias('l')][switch] $Login,
        [Alias('t')][switch] $Totp,
        [switch] $CopyUid,
        [string] $Name,
        [Alias('r')][int] $Revision = -1
    )
    Process {
        if ($Record -is [Array]) {
            if ($Record.Count -ne 1) {
                Write-Error -Message 'Only one record is expected'
                return
            }
            $Record = $Record[0]
        }

        [KeeperSecurity.Vault.VaultOnline]$vault = getVault

        $uid = $null
        if ($Record -is [String]) {
            $uid = $Record
        }
        elseif ($null -ne $Record.Uid) {
            $uid = $Record.Uid
        }

        function Get-RecordField($r, $fieldName) {
            if ($fieldName -ieq 'notes') {
                if ($r -is [KeeperSecurity.Vault.PasswordRecord]) { return $r.Notes }
                if ($r -is [KeeperSecurity.Vault.TypedRecord]) { return $r.Notes }
                return ""
            }

            if ($r -is [KeeperSecurity.Vault.PasswordRecord]) {
                switch -Regex ($fieldName) {
                    '^login$' { return $r.Login }
                    '^password$' { return $r.Password }
                    '^url$' { return $r.Link }
                    default {
                        $cf = $r.Custom | Where-Object { $_.Name -ieq $fieldName } | Select-Object -First 1
                        if ($cf) { return $cf.Value }
                        return ""
                    }
                }
            }
            if ($r -is [KeeperSecurity.Vault.TypedRecord]) {
                $type = switch -Regex ($fieldName) {
                    '^login$' { 'login' }
                    '^password$' { 'password' }
                    '^url$' { 'url' }
                    default { $fieldName }
                }
                $f = $r.Fields | Where-Object { $_.FieldName -ieq $type -or $_.FieldLabel -ieq $type } | Select-Object -First 1
                if (-not $f) { 
                    $f = $r.Custom | Where-Object { $_.FieldName -ieq $type -or $_.FieldLabel -ieq $type } | Select-Object -First 1 
                }
                if ($f) {
                    $val = $f.ObjectValue
                    if ($val -is [System.Collections.IEnumerable] -and $val -isnot [string]) {
                        return ($val | ForEach-Object { $_.ToString() }) -join ", "
                    }
                    return $val
                }
            }
            return ""
        }

        $found = $false
        if ($uid) {
            [KeeperSecurity.Vault.KeeperRecord] $rec = $null
            if (-not $vault.TryGetKeeperRecord($uid, [ref]$rec)) {
                $allRecords = @($vault.KeeperRecords)
                
                $match = @($allRecords | Where-Object { $_.Title -ieq $uid })

                if ($match.Count -eq 0) {
                    $match = @($allRecords | Where-Object { $_.Title -like "*$uid*" })
                }
                
                if ($Username -and $match.Count -gt 0) {
                    $match = @($match | Where-Object { (Get-KeeperRecordFieldValue -Record $_ -FieldName 'Login') -ieq $Username })
                }
                
                if ($match.Count -eq 1) {
                    $rec = $match[0]
                }
                elseif ($match.Count -gt 1) {
                    Write-Warning "Multiple records found for '$uid'. Use -Username or UID."
                    Write-Host ("{0,-30} {1,-30} {2}" -f "Title", "Login", "UID") -ForegroundColor Cyan
                    Write-Host ("{0,-30} {1,-30} {2}" -f "-----", "-----", "---") -ForegroundColor Gray
                    foreach ($m in $match) {
                        Write-Host ("{0,-30} {1,-30} {2}" -f $m.Title, (Get-KeeperRecordFieldValue -Record $m -FieldName 'Login'), $m.Uid)
                    }
                    return $null
                }
            }
            if ($rec) {
                $found = $true
                $originalUid = $rec.Uid
                
                if ($Revision -gt 0) {
                    try {
                        $history = $vault.GetRecordHistory($rec.Uid).GetAwaiter().GetResult()
                        $maxRevision = $history.Length - 1
                        if ($null -eq $history -or $Revision -gt $maxRevision) {
                            Write-Error "Invalid revision: $Revision (record has $maxRevision historical revisions, valid range: 1-$maxRevision)"
                            return
                        }
                        $arrayIndex = $history.Length - $Revision
                        $rec = $history[$arrayIndex].KeeperRecord
                    } catch {
                        Write-Error "Failed to get record history: $_"
                        return
                    }
                }
                
                $itemName = $Field
                $value = $null
                
                if ($CopyUid) {
                    $itemName = "UID"
                    $value = $originalUid
                }
                elseif ($Login) {
                    $itemName = "Login"
                    $value = Get-KeeperRecordFieldValue -Record $rec -FieldName 'Login'
                }
                elseif ($Totp) {
                    $itemName = "TOTP"
                    $totpUrl = if ($rec -is [KeeperSecurity.Vault.PasswordRecord]) { $rec.Totp }
                               elseif ($rec -is [KeeperSecurity.Vault.TypedRecord]) { Get-KeeperRecordFieldValue -Record $rec -FieldName 'oneTimeCode' }
                               else { $null }
                    if ($totpUrl) {
                        try {
                            $totpResult = [KeeperSecurity.Utils.CryptoUtils]::GetTotpCode($totpUrl)
                            if ($totpResult) { $value = $totpResult.Item1 }
                        } catch {
                            Write-Warning "Failed to generate TOTP code: $_"
                        }
                    }
                }
                else {
                    $value = Get-KeeperRecordFieldValue -Record $rec -FieldName $Field
                }

                if (-not [string]::IsNullOrWhiteSpace($value)) {
                    switch ($Output) {
                        'Stdout' {
                            $value
                        }
                        'StdoutHidden' {
                            $origFg = [Console]::ForegroundColor
                            $origBg = [Console]::BackgroundColor
                            try {
                                [Console]::ForegroundColor = [ConsoleColor]::Red
                                [Console]::BackgroundColor = [ConsoleColor]::Red
                                Write-Host $value
                            } finally {
                                [Console]::ForegroundColor = $origFg
                                [Console]::BackgroundColor = $origBg
                            }
                        }
                        'Variable' {
                            if (-not $Name) {
                                Write-Error "-Name parameter is required when Output is set to 'Variable'"
                                return
                            }
                            [Environment]::SetEnvironmentVariable($Name, $value)
                            Write-Output "$itemName is set to variable `"$Name`""
                        }
                        default {
                            if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -eq [System.Threading.ApartmentState]::MTA) {
                                $escapedValue = $value -replace "'", "''"
                                powershell -sta -Command "Set-Clipboard -Value '$escapedValue'"
                            }
                            else {
                                Set-Clipboard -Value $value
                            }
                            Write-Output "Copied to clipboard: $itemName for $($rec.Title)"
                        }
                    }
                    
                    if ($itemName -eq 'Password') {
                        $vault.AuditLogRecordCopyPassword($originalUid)
                    }
                }
                else {
                    Write-Output "Record $($rec.Title) has no $itemName"
                }
            }
        }
        if (-not $found) {
            Write-Error -Message "Cannot find a Keeper record: $Record"
        }
    }
}
New-Alias -Name kcc -Value Copy-KeeperToClipboard
New-Alias -Name find-password -Value Copy-KeeperToClipboard

function Get-KeeperPasswordVisible {
    <#
	.Synopsis
	Show/hide secret fields
#>
    if ($Script:PasswordVisible) {
        $true
    }
    else {
        $false
    }
}

function Set-KeeperPasswordVisible {
    <#
    .SYNOPSIS
    Sets whether password and secret fields are visible in Get-KeeperRecord output.

    .PARAMETER Visible
    When specified, passwords and secret fields are displayed in the console.
    When omitted, passwords are masked with asterisks in interactive display.

    .EXAMPLE
    Set-KeeperPasswordVisible -Visible
    Shows passwords in interactive Get-KeeperRecord console output.

    .EXAMPLE
    Set-KeeperPasswordVisible
    Hides passwords in interactive Get-KeeperRecord console output (default).
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "")]
    Param ([switch] $Visible)
    $Script:PasswordVisible = $Visible.IsPresent
}

function Show-TwoFactorCode {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)] $Records
    )

    Begin {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        $totps = @()
    }

    Process {
        foreach ($r in $Records) {
            $uid = $null

            if ($r -is [String]) {
                $uid = $r
            }
            elseif ($null -ne $r.Uid) {
                $uid = $r.Uid
            }
            if ($uid) {
                [KeeperSecurity.Vault.KeeperRecord] $rec = $null
                if ($vault.TryGetKeeperRecord($uid, [ref]$rec)) {
                    if ($rec -is [KeeperSecurity.Vault.PasswordRecord]) {
                        if ($rec.ExtraFields) {
                            foreach ($ef in $rec.ExtraFields) {
                                if ($ef.FieldType -eq 'totp') {
                                    $totps += [PSCustomObject]@{
                                        RecordUid = $rec.Uid
                                        Title     = $rec.Title
                                        TotpData  = $ef.Custom['data']
                                    }
                                }
                            }
                        }
                    }
                    elseif ($rec -is [KeeperSecurity.Vault.TypedRecord]) {
                        $recordTypeField = New-Object KeeperSecurity.Vault.RecordTypeField 'oneTimeCode', $null
                        [KeeperSecurity.Vault.ITypedField]$recordField = $null
                        if ([KeeperSecurity.Vault.VaultDataExtensions]::FindTypedField($rec, $recordTypeField, [ref]$recordField)) {
                            $data = $recordField.TypedValue
                            if ($data) {
                                $totps += [PSCustomObject]@{
                                    RecordUid = $rec.Uid
                                    Title     = $rec.Title
                                    TotpData  = $data
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    End {
        $output = @()
        foreach ($totp in $totps) {
            [Tuple[string, int, int]]$code = [KeeperSecurity.Utils.CryptoUtils]::GetTotpCode($totp.TotpData)
            if ($code) {
                $output += [PSCustomObject]@{
                    PSTypeName  = 'TOTP.Codes'
                    RecordTitle = $totp.Title
                    TOTPCode    = $code.Item1
                    Elapsed     = $code.Item2
                    Left        = $code.Item3 - $code.Item2
                }
            }
        }
        $output | Format-Table
    }
}
New-Alias -Name 2fa -Value Show-TwoFactorCode

function Get-KeeperRecordPassword {
    <#
    .SYNOPSIS
    Gets the password from a Keeper record by name, title, UID, or record object.
    
    .DESCRIPTION
    This function provides a convenient way to extract passwords from Keeper records.
    It accepts either a record object directly, or a string identifier (UID, name, or title)
    and automatically resolves it to extract the password field.
    
    .PARAMETER Record
    The record input. Accepts:
    - KeeperRecord object (PasswordRecord or TypedRecord)
    - String containing record UID, name, or title
    
    .PARAMETER Silent
    Suppresses error and warning messages. Useful for conditional password retrieval.
    
    .OUTPUTS
    String. The actual password value, or $null if not found.
    
    .EXAMPLE
    # Basic usage with record name
    $password = Get-KeeperRecordPassword -Record "Gmail Account"
    
    .EXAMPLE
    # Using record UID
    $password = Get-KeeperRecordPassword -Record "ABC123DEF456GHI789"
    
    .EXAMPLE
    # Using record object
    $record = Get-KeeperRecord -Uid "ABC123"
    $password = Get-KeeperRecordPassword -Record $record
    
    .EXAMPLE
    # Silent mode for conditional retrieval
    $password = Get-KeeperRecordPassword -Record "MightNotExist" -Silent
    if ($password) {
        # Use password...
    }
    
    .EXAMPLE
    # Practical automation example
    $websites = @("Gmail", "Facebook", "Twitter")
    foreach ($site in $websites) {
        $password = Get-KeeperRecordPassword -Record $site -Silent
        if ($password) {
            Write-Host "Retrieved password for $site"
            # Perform authentication...
        }
    }
    
    .NOTES
    This function is designed for programmatic use and always returns the actual password.
    
    Key features:
    - Handles both PasswordRecord and TypedRecord types
    - Flexible input: accepts UIDs, names, titles, or record objects
    - Smart resolution: exact title matches preferred over partial matches
    - Error handling: warnings for multiple matches, errors for missing records
    - Silent mode: suppresses output for conditional logic
    
    For password display visibility control, use the existing Get-KeeperPasswordVisible
    and Set-KeeperPasswordVisible commands which affect other parts of the system.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        $Record,
        
        [Parameter()]
        [switch]$Silent
    )
    
    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        [KeeperSecurity.Vault.KeeperRecord]$keeperRecord = $null
        
        # Check if input is already a KeeperRecord object
        if ($Record -is [KeeperSecurity.Vault.KeeperRecord]) {
            $keeperRecord = $Record
        }
        # Otherwise, treat it as a string identifier and resolve it
        elseif ($Record -is [string]) {
            # First try to get record by UID
            if ($vault.TryGetKeeperRecord($Record, [ref]$keeperRecord)) {
                # Found by UID
            }
            else {
                # If UID lookup fails, search by name/title
                $entries = Get-KeeperChildItem -Filter $Record -ObjectType Record
                if ($entries -and $entries.Count -gt 0) {
                    if ($entries.Count -eq 1) {
                        $vault.TryGetKeeperRecord($entries[0].Uid, [ref]$keeperRecord) | Out-Null
                    }
                    else {
                        # Multiple matches found - look for exact title match first
                        $tempRecord = $null
                        foreach ($entry in $entries) {
                            if ($vault.TryGetKeeperRecord($entry.Uid, [ref]$tempRecord)) {
                                if ($tempRecord.Title -eq $Record) {
                                    $keeperRecord = $tempRecord
                                    break
                                }
                            }
                        }
                        # If no exact match, use the first one but warn user
                        if (-not $keeperRecord -and $vault.TryGetKeeperRecord($entries[0].Uid, [ref]$keeperRecord)) {
                            if (-not $Silent) {
                                Write-Warning "Multiple records found matching '$Record'. Using first match: '$($keeperRecord.Title)'"
                            }
                        }
                    }
                }
            }
        }
        else {
            if (-not $Silent) {
                Write-Error "Invalid record parameter. Must be a KeeperRecord object or string identifier." -ErrorAction Stop
            }
            return $null
        }
        
        # Check if we found a record
        if ($null -eq $keeperRecord) {
            if (-not $Silent) {
                Write-Error "Record not found: '$Record'" -ErrorAction Stop
            }
            return $null
        }
        
        # Extract password based on record type
        $password = $null
        if ($keeperRecord -is [KeeperSecurity.Vault.PasswordRecord]) {
            $password = $keeperRecord.Password
        }
        elseif ($keeperRecord -is [KeeperSecurity.Vault.TypedRecord]) {
            $recordField = $keeperRecord.Fields | Where-Object FieldName -eq 'password' | Select-Object -First 1
            if (-not $recordField) {
                $recordField = $keeperRecord.Custom | Where-Object FieldName -eq 'password' | Select-Object -First 1
            }
            if ($recordField) {
                $password = $recordField.ObjectValue
            }
        }
        
        if ($null -eq $password -or $password -eq '') {
            if (-not $Silent) {
                Write-Warning "Record '$($keeperRecord.Title)' does not have a password field or password is empty."
            }
            return $null
        }
        
        # Verbose output
        if (($ShowErrorsPreference -eq 'Continue' -or $VerbosePreference -eq 'Continue') -and -not $Silent) {
            Write-Verbose "Retrieved password from record '$($keeperRecord.Title)'"
        }
        
        return $password
    }
    catch {
        if (-not $Silent) {
            Write-Error "Error retrieving password for record '$Record': $($_.Exception.Message)" -ErrorAction Stop
        }
        return $null
    }
}

# Shared helper function for extracting field values from Keeper records
# Used by Copy-KeeperToClipboard and Get-KeeperRecordHistory
function Get-KeeperRecordFieldValue {
    param(
        [Parameter(Mandatory = $true)]
        $Record,
        
        [Parameter(Mandatory = $true)]
        [string]$FieldName
    )
    
    if ($null -eq $Record) { return $null }
    
    if ($FieldName -ieq 'notes') {
        if ($Record -is [KeeperSecurity.Vault.PasswordRecord] -or $Record -is [KeeperSecurity.Vault.TypedRecord]) { return $Record.Notes }
        return $null
    }
    
    if ($FieldName -ieq 'title') {
        return $Record.Title
    }
    
    if ($Record -is [KeeperSecurity.Vault.PasswordRecord]) {
        switch -Regex ($FieldName) {
            '^login$' { return $Record.Login }
            '^password$' { return $Record.Password }
            '^url$' { return $Record.Link }
            '^totp$' { return $Record.Totp }
            default {
                $cf = $Record.Custom | Where-Object { $_.Name -ieq $FieldName } | Select-Object -First 1
                if ($cf) { return $cf.Value }
                return $null
            }
        }
    }
    
    if ($Record -is [KeeperSecurity.Vault.TypedRecord]) {
        if ($FieldName -ieq 'type') {
            return $Record.TypeName
        }
        
        $type = switch -Regex ($FieldName) {
            '^login$' { 'login' }
            '^password$' { 'password' }
            '^url$' { 'url' }
            default { $FieldName }
        }
        
        $f = $Record.Fields | Where-Object { $_.FieldName -ieq $type -or $_.FieldLabel -ieq $type } | Select-Object -First 1
        if (-not $f) { 
            $f = $Record.Custom | Where-Object { $_.FieldName -ieq $type -or $_.FieldLabel -ieq $type } | Select-Object -First 1 
        }
        
        if ($f) {
            $val = $f.ObjectValue
            if ($val -is [System.Collections.IEnumerable] -and $val -isnot [string]) {
                return ($val | ForEach-Object { $_.ToString() }) -join ", "
            }
            return $val
        }
    }
    
    return $null
}

# Helper function to get typed field values as string
function Get-TypedFieldValueString {
    param($Field)
    
    if ($null -eq $Field) { return $null }
    try {
        $values = [KeeperSecurity.Utils.RecordTypesUtils]::GetTypedFieldValues($Field)
        if ($values) { return (@($values) -join ", ") }
    } catch { }
    return $null
}

# Helper function to get version label for record history
function Get-RecordVersionLabel {
    param(
        [int]$Index,
        [int]$HistoryLength
    )
    
    if ($Index -eq 0) { return "Current" }
    return "V.$($HistoryLength - $Index)"
}

$Keeper_RecordTypeNameCompleter = {
    param($commandName, $parameterName, $wordToComplete, $commandAst, $fakeBoundParameters)
    $result = @()
    [KeeperSecurity.Vault.VaultOnline]$vault = $Script:Context.Vault
    if ($vault) {
        $toComplete = $wordToComplete + '*'
        foreach ($rt in $vault.RecordTypes) {
            if ($rt.Name -like $toComplete) {
                $result += $rt.Name
            }
        }
    }
    if ($result.Count -gt 0) {
        return $result
    }
    else {
        return $null
    }

}

function ConvertTo-TimeSpan {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Period
    )
    
    if ([string]::IsNullOrWhiteSpace($Period)) {
        throw "Period cannot be empty"
    }
    
    if ($Period -match '^(\d+)(.*)$') {
        $num = [int]$Matches[1]
        $interval = $Matches[2].ToLower().Trim()
        
        switch ($interval) {
            { $_ -in @("mi", "m", "minutes", "minute") } { 
                return [TimeSpan]::FromMinutes($num) 
            }
            { $_ -in @("h", "hours", "hour") } { 
                return [TimeSpan]::FromHours($num) 
            }
            { $_ -in @("d", "days", "day") } { 
                return [TimeSpan]::FromDays($num) 
            }
            { $_ -in @("mo", "months", "month") } { 
                return [TimeSpan]::FromDays($num * 30) 
            }
            { $_ -in @("y", "years", "year") } { 
                return [TimeSpan]::FromDays($num * 365) 
            }
            default {
                throw "$interval is not allowed as a unit for the timeout value. Valid units are 'years/y, months/mo, days/d, hours/h, minutes/mi/m'."
            }
        }
    }
    else {
        throw "Invalid period format: $Period"
    }
}

function New-SelfDestructShare {
    param(
        [Parameter(Mandatory = $true)]
        [KeeperSecurity.Vault.VaultOnline]$Vault,
        
        [Parameter(Mandatory = $true)]
        [KeeperSecurity.Vault.KeeperRecord]$Record,
        
        [Parameter(Mandatory = $true)]
        [TimeSpan]$ExpireIn
    )
    
    $tr = [KeeperSecurity.Vault.KeeperRecord]$Record
    
    try {
        $clientKey = [KeeperSecurity.Utils.CryptoUtils]::GenerateEncryptionKey()
        $hmac = New-Object System.Security.Cryptography.HMACSHA512 -ArgumentList @(,$clientKey)
        $clientId = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("KEEPER_SECRETS_MANAGER_CLIENT_ID"))
        $hmac.Dispose()
        
        $uidBase64 = $tr.Uid.Replace('-', '+').Replace('_', '/')
        switch ($uidBase64.Length % 4) {
            2 { $uidBase64 += '==' }
            3 { $uidBase64 += '=' }
        }
        $uidBytes = [Convert]::FromBase64String($uidBase64)
        
        $clientKeyBase64 = [Convert]::ToBase64String($clientKey)
        $clientKeyBase64Url = $clientKeyBase64.Replace('+', '-').Replace('/', '_').TrimEnd('=')
        
        $rq = New-Object Authentication.AddExternalShareRequest
        $rq.RecordUid = [Google.Protobuf.ByteString]::CopyFrom($uidBytes)
        $rq.ClientId = [Google.Protobuf.ByteString]::CopyFrom($clientId)
        $rq.EncryptedRecordKey = [Google.Protobuf.ByteString]::CopyFrom([KeeperSecurity.Utils.CryptoUtils]::EncryptAesV2($tr.RecordKey, $clientKey))
        $rq.AccessExpireOn = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() + [long]$ExpireIn.TotalMilliseconds
        $rq.IsSelfDestruct = $true
        
        $task = $Vault.Auth.ExecuteAuthRest("vault/external_share_add", $rq)
        $task.GetAwaiter().GetResult()
        
        $builder = New-Object System.UriBuilder $Vault.Auth.Endpoint.Server
        $builder.Path = "/vault/share"
        $builder.Scheme = "https"
        $builder.Port = -1 
        $builder.Fragment = $clientKeyBase64Url
        
        return $builder.ToString()
    }
    catch {
        throw "Failed to create self-destruct external share: $($_.Exception.Message)"
    }
}

function Add-KeeperRecord {
    <#
	.Synopsis
	Creates or Modifies a Keeper record in the current folder.

	.Parameter Uid
	Record UID. If provided the existing record to be updated. Otherwise record is added.

	.Parameter RecordType
	Record Type (if account supports record types).

	.Parameter Title
	Record Title. Mandatory field for added record.

	.Parameter Notes
	Record Notes.

	.Parameter GeneratePassword
	Generate random password. When used alone (no -PasswordRules or -SpecialChars), uses
	defaults: Length=20, Upper=4, Lower=4, Digit=2, Special=-1 (excluded).
	Combine with -PasswordRules and/or -SpecialChars for custom options.

	.Parameter PasswordRules
	Custom password generation rules. Requires exactly 5 values: Length,Upper,Lower,Digit,Special
	Length must be between 8 and 99 characters, inclusive.
	Each category value controls how that character type is used:
	  Positive N  : at least N guaranteed, more may appear as random filler
	  Zero (0)    : no guarantee, but eligible for random filler
	  Negative -1 : completely excluded from the password
	Example: -PasswordRules 20,5,5,5,3
	  Length=20, at least 5 upper, 5 lower, 5 digits, 3 specials
	Example: -PasswordRules 20,3,3,3,0
	  Length=20, at least 3 upper, 3 lower, 3 digits; specials filler eligible
	Example: -PasswordRules 20,3,3,3,-1
	  Length=20, at least 3 upper, 3 lower, 3 digits; specials excluded entirely

	.Parameter SpecialChars
	Define custom special characters to use in the generated password.
	Accepts a string of allowed special characters.
	If Special count is not set or is <= 0, defaults Special to 2 when -SpecialChars is provided.
	Example: -SpecialChars "!@#$%^&"
	  Uses only the characters "!@#$%^&" as the special character set.
	  If omitted, the default set is used: !@#$%()+;<>=?[]{}^.,

	.Parameter GeneratePassphrase
	Generate a random passphrase and store it on the 'password' field, overriding any explicit
	password value supplied in field arguments. Cannot be used together with -GeneratePassword.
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

	.Parameter SelfDestruct
	Time period for self-destruct share URL. The record will be deleted after the specified time. Format: <NUMBER>[m|mi|h|d|mo|y] (e.g., 5m, 2h, 1d)
    Month is considered as 30 days
    year is considered as 365 days

	.Parameter Format
	Output format: table (default) or json. json returns record_uid and, when -SelfDestruct is used, share_url.

	.Parameter KeyValuePair
	propertyFile (keyValuePairs) pairs for the unnamed group: "KEY=VALUE; KEY2=VALUE2" (';' or new line
	separated) or $JSON:<json>. Repeatable. Typed records only.

	.Parameter KeyValueFile
	Loads a .env, .properties, .json, .yaml, .yml or .toml file as a keyValuePairs group: [NAME=]FILE.
	The file name is the group name unless NAME is given. Repeatable. YAML/TOML need YamlDotNet.dll /
	Tomlyn.dll in the module folder.

	.Parameter NoAutoMask
	Keep password-like keys (password, secret, token, API_KEY...) as plain pairs instead of storing them
	as masked custom password fields.

	.Parameter Fields
	A list of record Fields. See DESCRIPTION
    
    .DESCRIPTION
    Record field format [NAME=VALUE] or [-name $value]
    if field starts with `-` then the following parameter contains field value 
    otherwise NAME=VALUE pattern is assumed

	Predefined fields are
	login 			Login Name
	password        Password
	url				Web Address

	Any other name is added to Custom Fields
    
    Typed records only:

    A field has [TYPE.LABEL] format. A TYPE or LABEL can be omitted.
    Field Type        Description            Value Type     Examples
    ===========       ==================     ==========     =====================================
    date              Unix epoch time.       integer        1668639533000 | 03/23/2022
    host              host name / port       object         @{hostName=''; port=''} 
                                                            192.168.1.2:4321
    address           Address                object         @{street1=""; street2=""; city="";
                                                              state=""; zip=""; country=""}
                                                            123 Main St, SmallTown, CA 12345, USA
    phone             Phone                  object         @{region=""; number=""; ext=""; type=""}
                                                            Mobile: US (555)555-1234
    name              Person name            object         @{first=""; middle=""; last=""}
                                                            Doe, John Jr. | Jane Doe
    paymentCard       Payment Card           object         @{cardNumber=""; cardExpirationDate=""; 
                                                              cardSecurityCode=""}
                                                            4111111111111111 04/2026 123
    bankAccount       Bank Account           object         @{accountType=""; routingNumber=""; 
                                                              accountNumber=""}
                                                            Checking: 123456789 987654321
    keyPair           Key Pair               object         @{publicKey=""; privateKey=""}

    oneTimeCode       TOTP URL               string         otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP
    note              Masked multiline text  string         
    multiline         Multiline text         string         
    secret            Masked text            string         
    login             Login                  string                                         
    email             Email                  string         'name@company.com'                                
    password          Password               string         
    url               URL                    string         https://google.com/
    text              Free form text         string         This field type generally has a label

    .EXAMPLE 
    PS> $password = Read-Host -AsSecureString -Prompt "Enter Password"
    PS> Add-KeeperRecord -Title "New Record" login=username -password $password

    .EXAMPLE
    PS> $h = @{hostName='google.com'; port='123'} 
	PS> Add-KeeperRecord -Uid ... -"host.Google Host" $h 

    .EXAMPLE
	PS> Add-KeeperRecord -Uid ... "host.Google Host=google.com:123" 

    .EXAMPLE
    PS> $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    PS> $privateKey = [Convert]::ToBase64String($rsa.ExportPkcs8PrivateKey())
    PS> $publicKey = [Convert]::ToBase64String($rsa.ExportRSAPublicKey())
    PS> $keyPair = @{privateKey=$privateKey; publicKey=$publicKey}
    PS> Add-KeeperRecord -Uid ... -keyPair $keyPair

    .EXAMPLE
    PS> Add-KeeperRecord -Title "Temp Record" -RecordType login login=user@example.com password=secret123 -SelfDestruct 5m
    Creates a record with a 5-minute self-destruct timer and returns a share URL.

    .EXAMPLE
    PS> Add-KeeperRecord -Title "TestClassicRecord-Pass" -RecordType login -GeneratePassphrase login=admin
    Creates a login record with a generated passphrase (default: 5 words, "-" separator, caps and digits on).

    .EXAMPLE
    PS> Add-KeeperRecord -Title "TestClassicRecord-Pass" -RecordType login -PassphraseRuleValues 5,-,true,true login=admin
    Creates a login record with a custom passphrase (5 words, "-" separator, caps and digits on).

    .EXAMPLE
    PS> Add-KeeperRecord -RecordType propertyFile -Title "App config" -KeyValuePair "PORT=443; APP_ENV=prod"
    PS> Add-KeeperRecord -RecordType propertyFile -Title "App config" "f.keyValuePairs.Overrides=PORT=8443; APP_ENV=staging"
    PS> Add-KeeperRecord -RecordType propertyFile -Title "App config" -KeyValueFile Overrides=./overrides.env
    PS> Add-KeeperRecord -Uid <recordUid> "f.keyValuePairs.Overrides=PORT=8443"
    f.keyValuePairs.NAME=... adds or replaces group NAME and preserves other groups; an empty value removes it.
    keyValuePairs.LABEL=... addresses a custom keyValuePairs field labeled LABEL.

    .EXAMPLE
    PS> Add-KeeperRecord -Uid <recordUid> -GeneratePassphrase
    Updates an existing record's password field with a new generated passphrase (default rules).

    .EXAMPLE
    PS> Add-KeeperRecord -Uid <recordUid> -PassphraseRuleValues 7,.,false,true
    Updates an existing record's password with a 7-word passphrase ("." separator, no caps, digits on).
#>

    [CmdletBinding(DefaultParameterSetName = 'add')]
    Param (
        [Parameter()] [switch] $GeneratePassword,
        [Parameter()] [int[]] $PasswordRules,
        [Parameter()] [string] $SpecialChars,
        [Parameter()] [Alias('PassphraseRules')] [switch] $GeneratePassphrase,
        [Parameter()] [AllowEmptyCollection()] [string[]] $PassphraseRuleValues,
        [Parameter(ParameterSetName = 'add')] [string] $RecordType,
        [Parameter(ParameterSetName = 'add')] [string] $Folder,
        [Parameter(ParameterSetName = 'edit', Mandatory = $True)] [string] $Uid,
        [Parameter()] [string] $Title,
        [Parameter()] [string] $Notes,
        [Parameter()] [string] $SelfDestruct,
        [Parameter()] [ValidateSet('table', 'json')] [string] $Format = 'table',
        [Parameter()] [string[]] $KeyValuePair,
        [Parameter()] [string[]] $KeyValueFile,
        [Parameter()] [switch] $NoAutoMask,
        [Parameter(ValueFromRemainingArguments = $true)] $Extra
    )

    Begin {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        [KeeperSecurity.Vault.KeeperRecord]$record = $null
        $saveRecord = $false

        $fields = @{}
        $emptyFields = @{}
        $fieldName = $null
        foreach ($var in $Extra) {
            if ($var -match '^-') {
                $fieldName = $var.Substring(1)
                if ($var -match ':$') {
                    $fieldName = $fieldName.Substring(0, $fieldName.Length - 1)
                }
            }
            elseif ($null -ne $fieldName) {
                $fields[$fieldName] = $var
                $fieldName = $null
            }
            else {
                if ($var -match '^([^=]+)=(.*)?') {
                    $n = $Matches[1].Trim()
                    $v = $Matches[2].Trim()
                    if ($n -and $v) {
                        $fields[$n] = $v
                    }
                    elseif ($n -and $null -ne $v) {
                        $emptyFields[$n] = $v
                    }
                }
            }
        }
    }

    Process {
        $generatePassphrase = $GeneratePassphrase.IsPresent -or ($PassphraseRuleValues -and $PassphraseRuleValues.Count -gt 0)
        if ($GeneratePassword.IsPresent -and $generatePassphrase) {
            Write-Error "-GeneratePassword and -GeneratePassphrase cannot be used together."
            return
        }

        if ($Uid) {
            if (-not $vault.TryGetKeeperRecord($Uid, [ref]$record)) {
                [KeeperSecurity.Vault.KeeperNSFRecord]$nsfRecord = $null
                if ($vault.TryGetKeeperNSFRecord($Uid, [ref]$nsfRecord)) {
                    [KeeperSecurity.Vault.TypedRecord]$typedRecord = $null
                    if (-not [KeeperSecurity.Vault.VaultExtensions]::TryConvertKeeperNSFRecordToTypedRecord($nsfRecord, [ref]$typedRecord)) {
                        Write-Error -Message "Record $Uid could not be loaded for edit" -ErrorAction Stop
                        return
                    }
                    $record = $typedRecord
                }
                else {
                    $objs = @(Get-KeeperChildItem -ObjectType Record | Where-Object Name -eq $Uid)
                    if ($objs.Count -gt 1) {
                        Write-Error -Message "Multiple records match `"$Uid`". Use the record UID." -ErrorAction Stop
                        return
                    }
                    if ($objs.Count -eq 1) {
                        $vault.TryGetKeeperRecord($objs[0].Uid, [ref]$record) | Out-Null
                    }
                }
            }
            if (-not $record) {
                Write-Error -Message "Record `"$Uid`" not found" -ErrorAction Stop
                return
            }
        }
        else {
            if ([string]::IsNullOrWhiteSpace($Title)) {
                Write-Error -Message "-Title parameter is required" -ErrorAction Stop
                return
            }
            $Title = $Title.Trim()
            if (Test-KeeperRestrictedRecordType -Vault $vault -RecordType $RecordType) {
                Write-Error -Message "Record type '$RecordType' is restricted by your enterprise role policy and cannot be created." -ErrorAction Stop
                return
            }
            if (-not $RecordType -or $RecordType -eq 'legacy') {
                $record = New-Object KeeperSecurity.Vault.PasswordRecord
            }
            else {
                $record = New-Object KeeperSecurity.Vault.TypedRecord $RecordType
                [KeeperSecurity.Utils.RecordTypesUtils]::AdjustTypedRecord($vault, $record)
            }
        }
        if ($record -is [KeeperSecurity.Vault.TypedRecord]) {
            foreach ($name in $emptyFields.Keys) {
                $fields[$name] = $emptyFields[$name]
            }
        }
        if ($Title) {
            $record.Title = $Title
        }

        if ($Notes -is [string]) {
            if ($Notes.Length -gt 0 -and $Notes[0] -eq '+') {
                $Notes = $record.Notes + "`n" + $Notes.Substring(1)
            }
            elseif ($Notes -eq '-') {
                $Notes = ''
            }
            $record.Notes = $Notes
        }

        if ($GeneratePassword.IsPresent -and $PasswordRules -and
            -not (Test-KeeperPasswordRulesLength -Length $PasswordRules[0])) { return }
        if (-not $GeneratePassword.IsPresent -and -not $generatePassphrase) {
            foreach ($key in $fields.Keys) {
                $name = ([string]$key).Trim().TrimStart('$').Split('.')[0].Split(':')[0]
                if ($name -ine 'password' -or $fields[$key] -isnot [string] -or
                    $fields[$key] -notmatch '^\$GEN:rand,([+-]?\d+)(?:,|$)') { continue }
                $requestedLength = 0
                if ([int]::TryParse($Matches[1], [ref]$requestedLength) -and
                    -not (Test-KeeperPasswordRulesLength -Length $requestedLength)) { return }
            }
        }

        $passwordPolicy = if ($GeneratePassword.IsPresent -or $generatePassphrase -or (Test-KeeperGeneratedFieldToken -Fields $fields)) {
            Get-KeeperGeneratedPasswordPolicy -Vault $vault -Url (Get-KeeperPolicyUrl -Fields $fields -Record $record)
        } else { $null }
        if ($GeneratePassword.IsPresent) {
            Remove-KeeperPasswordFields -Fields $fields
            $generatedPassword = New-KeeperGeneratedPassword -Policy $passwordPolicy -PasswordRules $PasswordRules -SpecialChars $SpecialChars
            if (-not $generatedPassword) { return }
            $fields['password'] = $generatedPassword
        }
        elseif ($generatePassphrase) {
            Remove-KeeperPasswordFields -Fields $fields
            if (-not (Set-KeeperPassphraseField -FieldDict $fields -PassphraseRuleValues $PassphraseRuleValues -Policy $passwordPolicy)) {
                return
            }
        }
        elseif (-not (Resolve-KeeperGeneratedFieldValues -Fields $fields -Policy $passwordPolicy)) { return }

        # keyValuePairs fields are handled separately (several groups may be supplied)
        $pairSpecs = [System.Collections.Generic.List[object]]::new()
        foreach ($name in @($fields.Keys)) {
            if (Test-KeeperKeyValuePairsFieldKey $name) {
                $pairSpecs.Add(@{ Key = $name; Value = $fields[$name] })
                $fields.Remove($name)
            }
        }
        foreach ($text in @($KeyValuePair)) {
            if ($null -ne $text) { $pairSpecs.Add(@{ Key = 'keyValuePairs'; Value = $text }) }
        }
        foreach ($file in @($KeyValueFile)) {
            if ($file) { $pairSpecs.Add((ConvertTo-KeeperKeyValueFileSpec $file)) }
        }
        if ($pairSpecs.Count -gt 0 -and $record -isnot [KeeperSecurity.Vault.TypedRecord]) {
            Write-Error -Message 'keyValuePairs fields are supported by typed records only (for example -RecordType propertyFile).' -ErrorAction Stop
            return
        }

        foreach ($fieldName in $fields.Keys) {
            $fieldValue = $fields[$fieldName]
            $rawFieldName = $fieldName
            $fieldLabel = ''
            $customSection = $null
            if ($fieldName -match '^([^.]+)(\..+)?$') {
                if ($Matches[1] -and $Matches[2]) {
                    $fieldName = $Matches[1].Trim()
                    $fieldLabel = $Matches[2].Trim().Substring(1)
                }
            }
            if ($record -is [KeeperSecurity.Vault.TypedRecord] -and
                ([KeeperSecurity.Vault.KeeperNSFFieldKey]::IsCustom($rawFieldName) -or
                 [KeeperSecurity.Vault.KeeperNSFFieldKey]::IsStandard($rawFieldName))) {
                $customSection = $fieldName -ieq 'c'
                if ([string]::IsNullOrEmpty($fieldLabel) -or $fieldLabel[0] -eq '.' -or $fieldLabel[0] -eq ':') {
                    throw [System.ArgumentException]::new('Missing field type or label.')
                }
                $separator = Get-KeeperNSFFieldSeparator -FieldKey $fieldLabel
                if ($separator -ge 0) {
                    $fieldName = $fieldLabel.Substring(0, $separator)
                    $fieldLabel = $fieldLabel.Substring($separator + 1)
                    if ([string]::IsNullOrEmpty($fieldLabel)) {
                        throw [System.ArgumentException]::new('Missing field type or label.')
                    }
                }
                else {
                    $fieldName = $fieldLabel
                    $fieldLabel = ''
                    [KeeperSecurity.Vault.RecordField]$knownField = $null
                    if ($customSection -and -not [KeeperSecurity.Vault.RecordTypesConstants]::TryGetRecordField($fieldName, [ref]$knownField)) {
                        $fieldLabel = $fieldName
                        $fieldName = 'text'
                    }
                }
            }
            if ($fieldName -match '^\$') {
                $fieldName = $fieldName.Substring(1).Trim()
            }
            if ($fieldValue -is [securestring]) {
                $fieldValue = (New-Object PSCredential 'a', $fieldValue).GetNetworkCredential().Password
            }
            if ($record -is [KeeperSecurity.Vault.PasswordRecord]) {
                switch ($fieldName) {
                    'login' { $record.Login = $fieldValue }
                    'password' { $record.Password = $fieldValue }
                    'url' { $record.Link = $fieldValue }
                    # A legacy record carries TOTP in its dedicated Totp property.
                    # oneTimeCode is the typed-record field name; otp is its field
                    # type, not a legacy-record alias, so custom field otp is preserved.
                    'totp' { $record.Totp = $fieldValue }
                    'oneTimeCode' { $record.Totp = $fieldValue }
                    Default {
                        if ($fieldLabel) {
                            if ($fieldName -eq 'text') {
                                $fieldName = $fieldLabel
                            }
                            else {
                                $fieldName = "${fieldName}:${fieldLabel}"
                            }
                        }
                        if ($fieldValue) {
                            $record.SetCustomField($fieldName, $fieldValue) | Out-Null
                        }
                        else {
                            $record.DeleteCustomField($fieldName) | Out-Null
                        }
                    }
                }
            }
            elseif ($record -is [KeeperSecurity.Vault.TypedRecord]) {
                [KeeperSecurity.Vault.RecordField]$recordField = $null
                if ([KeeperSecurity.Vault.RecordTypesConstants]::TryGetRecordField($fieldName, [ref]$recordField)) {
                    $fieldName = $recordField.Name
                }
                elseif (-not $fieldLabel) {
                    if ($null -eq $customSection) {
                        $fieldLabel = $fieldName
                        $fieldName = 'text'
                    }
                }
                elseif ($fieldValue) {
                    throw [System.ArgumentException]::new("Field type $fieldName is not supported.")
                }
                $recordTypeField = New-Object KeeperSecurity.Vault.RecordTypeField $fieldName, $fieldLabel
                [KeeperSecurity.Vault.ITypedField]$typedField = $null
                $lookupFields = $record.Fields
                if ($customSection -eq $true) { $lookupFields = $record.Custom }
                if ($null -eq $customSection) {
                    $foundField = [KeeperSecurity.Vault.VaultDataExtensions]::FindTypedField($record, $recordTypeField, [ref]$typedField)
                }
                else {
                    $foundField = [KeeperSecurity.Vault.VaultDataExtensions]::FindTypedField($lookupFields, $recordTypeField, [ref]$typedField)
                }
                if ($foundField) {
                }
                else {
                    if ($customSection -eq $false) {
                        throw [System.ArgumentException]::new("Field type $fieldName not found for record type $($record.TypeName).")
                    }
                    if ($fieldValue) {
                        $typedField = [KeeperSecurity.Vault.VaultDataExtensions]::CreateTypedField($fieldName, $fieldLabel)
                        if ($typedField) {
                            $record.Custom.Add($typedField)
                        }
                    }
                }
                if ($typedField) {
                    if ($fieldValue) {
                        $typedField.ObjectValue = $fieldValue
                    }
                    else {
                        $typedField.DeleteValueAt(0)
                    }
                }
            }
        }
        foreach ($spec in $pairSpecs) {
            $pairValue = $spec.Value
            if ($pairValue -is [securestring]) {
                $pairValue = (New-Object PSCredential 'a', $pairValue).GetNetworkCredential().Password
            }
            Set-KeeperRecordKeyValuePairs -Record $record -FieldKey $spec.Key -Value $pairValue -AutoMask (-not $NoAutoMask.IsPresent)
        }
        $saveRecord = $true
    }
    End {
        if (-not $saveRecord -or -not $record) {
            return
        }
        if ($record.Uid) {
            $task = $vault.UpdateRecord($record)
            $task.GetAwaiter().GetResult()
            Write-Host "Record updated: $($record.Uid)"
        }
        else {
            $folderUid = $Script:Context.CurrentFolder
            if ($Folder) {
                $folderNode = resolveKeeperFolder -Identifier $Folder -Vault $vault -SupportPaths
                $folderUid = $folderNode.FolderUid
            }

            try {
                $createdRecord = $vault.CreateRecord($record, $folderUid).GetAwaiter().GetResult()
            }
            catch {
                $cause = $_.Exception.GetBaseException()
                if ($Format -eq 'json') {
                    [PSCustomObject]@{ status = 'error'; message = $cause.Message } | ConvertTo-Json -Compress
                }
                $errorRecord = [System.Management.Automation.ErrorRecord]::new(
                    $cause, 'KeeperRecordCreateFailed',
                    [System.Management.Automation.ErrorCategory]::InvalidOperation, $folderUid)
                $PSCmdlet.ThrowTerminatingError($errorRecord)
            }
            
            if (-not [string]::IsNullOrEmpty($SelfDestruct)) {
                try {
                    $destructTime = ConvertTo-TimeSpan -Period $SelfDestruct
                    $shareUrl = New-SelfDestructShare -Vault $vault -Record $createdRecord -ExpireIn $destructTime
                    if ($Format -eq 'json') {
                        [PSCustomObject]@{ record_uid = $createdRecord.Uid; share_url = $shareUrl } | ConvertTo-Json -Compress
                    }
                    else {
                        Write-Host "Record created with self-destruct enabled ($($destructTime.TotalMinutes) minutes)"
                        Write-Host "Record UID: $($createdRecord.Uid)"
                        Write-Host "Share URL: $shareUrl"
                    }
                }
                catch {
                    if ($Format -eq 'json') {
                        [PSCustomObject]@{ status = 'error'; record_uid = $createdRecord.Uid; message = "Record was created, but failed to create self-destruct share: $($_.Exception.Message)" } | ConvertTo-Json -Compress
                    }
                    else {
                        Write-Error "Record $($createdRecord.Uid) was created, but failed to create self-destruct share: $($_.Exception.Message)"
                    }
                }
            }
            else {
                if ($Format -eq 'json') {
                    [PSCustomObject]@{ record_uid = $createdRecord.Uid } | ConvertTo-Json -Compress
                }
                else {
                    Write-Host "Record created: $($createdRecord.Uid)"
                }
            }
        }
    }
}
New-Alias -Name kadd -Value Add-KeeperRecord
Register-ArgumentCompleter -CommandName Add-KeeperRecord -ParameterName Folder -ScriptBlock $Keeper_FolderPathRecordCompleter
Register-ArgumentCompleter -CommandName Add-KeeperRecord -ParameterName RecordType -ScriptBlock $Keeper_RecordTypeNameCompleter


function Remove-KeeperRecord {
    <#
	.Synopsis
	Removes Keeper record.

	.Description
	By default the record is removed only from your vault. Other users the record is shared with keep access to it.
	Use -Purge to permanently delete the record for ALL users. Only the record owner can purge a record.
	In an interactive session, if the record is owned by you and shared, and neither -Purge nor -Force is specified,
	you are asked to choose between "Remove from my vault" and "Delete for all shared users".

	.Parameter Name
	Record title or Record UID

	.Parameter Purge
	Permanently delete the record for all users (default: remove only from your vault).

	.Parameter Force
	Do not prompt. Without -Purge the record is only removed from your vault.

    .EXAMPLE
    PS> Remove-KeeperRecord -Name "My Record" -Purge
    Permanently deletes the record "My Record" for all users.

    .EXAMPLE
    PS> Remove-KeeperRecord -Name "My Record"
    Removes the record "My Record" from your vault. If the record is shared, other users keep access to it.

#>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "")]
    [CmdletBinding(DefaultParameterSetName = 'Default')]
    Param (
        [Parameter(Position = 0, Mandatory = $true)][string] $Name,
        [Parameter()][switch] $Purge,
        [Parameter()][switch] $Force
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault

    $folderUid = $null
    $recordUid = $null
    [KeeperSecurity.Vault.KeeperRecord] $record = $null
    if ($vault.TryGetKeeperRecord($Name, [ref]$record)) {
        $recordUid = $record.Uid
        if (-not $vault.RootFolder.Records.Contains($recordUid)) {
            foreach ($f in $vault.Folders) {
                if ($f.Records.Contains($recordUid)) {
                    $folderUid = $f.FolderUid
                    break
                }
            }
        }
    }
    if (-not $recordUid) {
        $objs = Get-KeeperChildItem -ObjectType Record | Where-Object Name -eq $Name
        if (-not $objs) {
            Write-Error -Message "Record `"$Name`" does not exist"
            return
        }
        if ($objs.Length -gt 1) {
            Write-Error -Message "There are more than one records with name `"$Name`". Use Record UID do delete the correct one."
            return
        }
        $recordUid = $objs[0].Uid
        $folderUid = $Script:Context.CurrentFolder
    }

    $interactive = Test-InteractiveSession
    if (-not $Purge -and -not $Force -and $interactive) {
        [KeeperSecurity.Vault.KeeperRecord] $target = $null
        if ($vault.TryGetKeeperRecord($recordUid, [ref]$target) -and $target.Owner -and $target.Shared) {
            Write-Host "Record `"$($target.Title)`" is shared with other users."
            Write-Host "  1. Remove from my vault"
            Write-Host "  2. Delete for all shared users"
            Write-Host "  3. Cancel"
            $answer = Read-Host "Select an option (default 3)"
            if ($answer -eq '2') {
                $Purge = [switch]::new($true)
            }
            elseif ($answer -ne '1') {
                Write-Error -Message "Cancelled. Record `"$($target.Title)`" was not deleted."
                return
            }
        }
    }

    if ($Purge) {
        if (-not $Force) {
            if (-not $interactive) {
                Write-Error -Message "Use -Force together with -Purge to permanently delete a record in a non-interactive session."
                return
            }
            $answer = Read-Host "This will permanently delete the record for ALL users. Do you want to proceed? (y/N)"
            if ($answer -notin @('y', 'yes')) {
                Write-Error -Message "Cancelled. Record was not deleted."
                return
            }
        }
        $statuses = $vault.PurgeRecords([string[]]@($recordUid), $true).GetAwaiter().GetResult()
        foreach ($status in $statuses) {
            if ($status.Status -ne 'success') {
                $message = if ($status.Message) { $status.Message } else { "Record $($status.RecordUid): $($status.Status)" }
                Write-Error -Message $message
            }
        }
        return
    }

    $recordPath = New-Object KeeperSecurity.Vault.RecordPath
    $recordPath.RecordUid = $recordUid
    $recordPath.FolderUid = $folderUid
    $task = $vault.DeleteRecords(@($recordPath), [bool]$Force)
    $task.GetAwaiter().GetResult() | Out-Null
}
New-Alias -Name kdel -Value Remove-KeeperRecord

function Move-RecordToFolder {
    <#
	.Synopsis
	Moves records to Folder.

	.Parameter Record
	Record UID, Path or any object containing property Uid.

	.Parameter Folder
	Folder Name, Path, or UID
#>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]$Records,
        [Parameter(Position = 0, Mandatory = $true)][string]$Folder,
        [Parameter()][switch]$Link
    )

    Begin {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        $folderNode = resolveKeeperFolder -Identifier $Folder -Vault $vault -SupportPaths
        $sourceRecords = @()
    }

    Process {
        foreach ($r in $Records) {
            if ($null -ne $r.Uid) {
                $r = $r.Uid
            }
            [KeeperSecurity.Vault.FolderNode]$folder = $null
            [KeeperSecurity.Vault.KeeperRecord]$record = $null
            if ($vault.TryGetKeeperRecord($r, [ref]$record)) {
                if ($record -is [KeeperSecurity.Vault.PasswordRecord] -or $record -is [KeeperSecurity.Vault.TypedRecord]) {
                    if ($folderNode.FolderUid -and $vault.RootFolder.Records.Contains($record.Uid)) {
                        $folder = $vault.RootFolder
                    }
                    else {
                        foreach ($fol in $vault.Folders) {
                            if ($fol.FolderUid -eq $folderNode.FolderUid) {
                                continue
                            }
                            if ($fol.Records.Contains($record.Uid)) {
                                $folder = $fol
                                break
                            }
                        }
                    }
                }
                else {
                    Write-Error "`$r`" record type is not supported." -ErrorAction Stop
                }
            }
            else {
                [KeeperSecurity.Vault.FolderNode]$fol = $null
                if (-not $vault.TryGetFolder($Script:Context.CurrentFolder, [ref]$fol)) {
                    $fol = $vault.RootFolder
                }

                $comps = splitKeeperPath $r
                $folder, $rest = parseKeeperPath $comps $vault $fol
                if (-not $rest) {
                    Write-Error "`"$r`" should be a record" -ErrorAction Stop
                }
                [KeeperSecurity.Vault.KeeperRecord]$rec = $null
                foreach ($recordUid in $folder.Records) {
                    if ($vault.TryGetKeeperRecord($recordUid, [ref]$rec)) {
                        if ($rec.Title -eq $rest) {
                            if ($rec -is [KeeperSecurity.Vault.PasswordRecord] -or $rec -is [KeeperSecurity.Vault.TypedRecord]) {
                                $record = $rec
                                break
                            }
                        }
                    }
                }
            }

            if (-not $record -or -not $folder) {
                Write-Error "Record `"$r`" cannot be found" -ErrorAction Stop
            }

            $rp = New-Object KeeperSecurity.Vault.RecordPath
            $rp.RecordUid = $record.Uid
            $rp.FolderUid = $folder.FolderUid
            $sourceRecords += $rp
        }
    }
    End {
        if (-not $sourceRecords) {
            Write-Error "There are no records to move" -ErrorAction Stop
        }
        $vault.MoveRecords($sourceRecords, $folderNode.FolderUid, $Link.IsPresent).GetAwaiter().GetResult() | Out-Null
        $vault.ScheduleSyncDown([System.TimeSpan]::FromSeconds(0)).GetAwaiter().GetResult() | Out-Null
    }
}
New-Alias -Name kmv -Value Move-RecordToFolder
Register-ArgumentCompleter -CommandName Move-RecordToFolder -ParameterName Folder -ScriptBlock $Keeper_FolderPathRecordCompleter


function Get-KeeperRecordType {
    <#
	.Synopsis
	Get Record/Field Type Information

    .Parameter ShowFields
	Show Field Types

	.Parameter Name
	Record Type Name
#>

    [CmdletBinding()]
    Param (
        [switch] $ShowFields,
        [Parameter(Position = 0, Mandatory = $false)][string] $Name
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault

    if ($ShowFields.IsPresent) {
        [KeeperSecurity.Vault.RecordTypesConstants]::RecordFields | Where-Object { -not $Name -or $_.Name -eq $Name } | Sort-Object Name
    }
    else {
        $vault.RecordTypes | Where-Object { -not $Name -or $_.Name -eq $Name } | Sort-Object Name
    }
}
New-Alias -Name krti -Value Get-KeeperRecordType

function New-KeeperRecordType {
    <#
    .SYNOPSIS
        Add a new custom Keeper Record Type.

    .DESCRIPTION
        Adds a custom record type to the Vault. Record type definition can be passed as a JSON string or a file reference prefixed with '@'.

    .PARAMETER Data
        Required. Record type definition as a JSON string or file reference (prefix with '@' for file path).

    .EXAMPLE
        New-KeeperRecordType -Data '@("C:\record_type.json")'

    .EXAMPLE
        New-KeeperRecordType -Data '{\"$id\":\"myCustomType_dotnet_test\",\"description\":\"My custom record\",\"fields\":[{\"$ref\":\"login\"},{\"$ref\":\"password\"}]}'

    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)][string] $Data
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault

    if ($Data.StartsWith("@")) {
        $path = $Data.TrimStart("@").Trim('"')
        try {
            $fullPath = [System.IO.Path]::GetFullPath($path)
        }
        catch {
            Write-Error "Invalid file path: $path" -ErrorAction Stop
        }

        if (-not (Test-Path $fullPath)) {
            Write-Error "File not found: $fullPath" -ErrorAction Stop
        }

        $Data = Get-Content $fullPath -Raw
    }

    try {
        $recordTypeId = $vault.AddRecordType($Data).GetAwaiter().GetResult()
        Write-Host "Created Record Type ID: $recordTypeId"
    }
    catch {
        Write-Error "Error adding record type: $($_.Exception.Message)" -ErrorAction Stop
    }
}

function Edit-KeeperRecordType {
    <#
    .SYNOPSIS
        Update an existing custom Keeper Record Type.

    .DESCRIPTION
        Updates a custom record type in the Vault. The updated record type definition is passed as a JSON string or file reference prefixed with '@'. The record type ID to update must be provided separately.

    .PARAMETER RecordTypeId 
        Required. The UID of the record type to update.

    .PARAMETER Data
        Required. Record type definition as a JSON string or file reference (prefix with '@' for file path).

    .EXAMPLE
        Edit-KeeperRecordType -RecordTypeId '22500' -Data '@("C:\record_type_update.json")'

    .EXAMPLE
        Edit-KeeperRecordType -RecordTypeId '22500' -Data '{\"$id\":\"myCustomType_dotnet_test\",\"description\":\"My custom record\",\"fields\":[{\"$ref\":\"login\"},{\"$ref\":\"password\"}]}'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)][string] $RecordTypeId,
        [Parameter(Mandatory = $true)][string] $Data
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault

    if ($Data.StartsWith("@")) {
        $path = $Data.TrimStart("@").Trim('"')
        try {
            $fullPath = [System.IO.Path]::GetFullPath($path)
        }
        catch {
            Write-Error "Invalid file path: $path" -ErrorAction Stop
        }

        if (-not (Test-Path $fullPath)) {
            Write-Error "File not found: $fullPath" -ErrorAction Stop
        }

        $Data = Get-Content $fullPath -Raw
    }

    try {
       
        $result = $vault.UpdateRecordTypeAsync($RecordTypeId, $Data).GetAwaiter().GetResult()
        Write-Host "Updated Record Type ID: $result"
    }
    catch {
        Write-Error "Error updating record type: $($_.Exception.Message)" -ErrorAction Stop
    }
}

function Remove-KeeperRecordType {
    <#
    .SYNOPSIS
        Delete a custom Keeper Record Type by its ID.

    .DESCRIPTION
        Removes a custom record type from the Vault. Only the Record Type ID is required.

    .PARAMETER RecordTypeId
        Required. The UID of the record type to delete.

    .EXAMPLE
        Remove-KeeperRecordType -RecordTypeId <recordTypeId>
    #>

    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]
    Param (
        [Parameter(Mandatory = $true)][string] $RecordTypeId
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault

    try {
        if ($PSCmdlet.ShouldProcess("RecordTypeId '$RecordTypeId'", "Delete record type")) {
            $result = $vault.DeleteRecordTypeAsync($RecordTypeId).GetAwaiter().GetResult()
            Write-Host "Deleted Record Type ID: $result"
        }
    }
    catch {
        Write-Error "Error deleting record type: $($_.Exception.Message)" -ErrorAction Stop
    }
}

function Test-RecordTypeFile {
    param (
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    if (-not (Test-Path $FilePath)) {
        throw "Record type file not found: $FilePath"
    }

    $json = Get-Content $FilePath -Raw | ConvertFrom-Json
    if (-not $json.record_types) {
        throw "Missing 'record_types' array in the file."
    }

    return $json.record_types
}

function Get-ExistingRecordTypes {
    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    $types = $vault.RecordTypes
    $map = @{}

    foreach ($type in $types) {
        if ($type.Name) {
            $map[$type.Name] = $type
        }
    }

    return $map
}

function ConvertTo-CustomRecordTypeObject {
    param (
        [Parameter(Mandatory = $true)]
        $InputRecordType
    )

    $fields = @()
    foreach ($f in $InputRecordType.fields) {
        $field = @{ '$ref' = $f.'$type' }
        if ($f.label) {
            $field["label"] = $f.label
        }
        if ($f.Required -eq $true) {
            $field["required"] = $true
        }
        $fields += ,$field
    }

    return @{
        '$id' = $InputRecordType.record_type_name
        description = $InputRecordType.description
        categories = $InputRecordType.categories
        fields = $fields
    }
}


function Import-KeeperRecordTypes {
<#
.SYNOPSIS
    Imports custom record types into Keeper from a JSON file.

.DESCRIPTION
    This command reads a JSON file containing custom record type definitions and uploads new record types to the Keeper vault.
    Existing record types (based on name) are skipped. It reports the number of successfully uploaded, skipped, and failed imports.

.PARAMETER FilePath
    The full path to the JSON file containing record type definitions. The file must contain a `record_types` array at the root.

.EXAMPLE
    Import-KeeperRecordTypes -FilePath "C:\configs\custom_record_types.json"

    Loads and uploads custom record types from the specified file.

.EXAMPLE
    Import-KeeperRecordTypes -FilePath "./data/types.json"

    Works with relative paths as well.

.OUTPUTS
    [System.Collections.Generic.List[string]]
    Returns a list of successfully uploaded record type IDs.

.NOTES
    Requires the Add-KeeperRecordType and Get-KeeperRecordTypes functions to be available in the current session.
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0, HelpMessage = "Path to the JSON file containing record types.")]
        [ValidateNotNullOrEmpty()]
        [string]$FilePath
    )

    $uploadedRecordTypeIds = @()
    $existingRecordTypeIds = @()
    $failedRecordTypeIds = @()
    $uploadCount = 0

    try {
        $newRecordTypes = Test-RecordTypeFile -FilePath $FilePath
        $existingTypes = Get-ExistingRecordTypes

        foreach ($recordType in $newRecordTypes) {
            if ($existingTypes.ContainsKey($recordType.record_type_name)) {
                $existingRecordTypeIds += $recordType.record_type_name
                continue
            }

            try {
                $parsed = ConvertTo-CustomRecordTypeObject -InputRecordType $recordType
                $json = $parsed | ConvertTo-Json -Depth 10 -Compress
                $recordTypeId = New-KeeperRecordType -Data $json
                $uploadedRecordTypeIds += $recordTypeId
                $uploadCount++
            }
            catch {
                Write-Warning "Failed to upload record type '$($recordType.record_type_name)': $_"
                $failedRecordTypeIds += $recordType.record_type_name
                continue
            }
        }

        Write-Host "Record types loaded: $uploadCount"
        Write-Host "Existing Record Types (skipped): $($existingRecordTypeIds -join ', ')" 
        Write-Host "Failed Record Types: $($failedRecordTypeIds -join ', ')"
    }
    catch {
        throw "Import failed: $_"
    }

    return $uploadedRecordTypeIds
}

function Export-KeeperRecordTypes {
    <#
    .SYNOPSIS
    Downloads custom record types from Keeper Vault to a JSON file.
    .PARAMETER Source
    The source of record types to export from.
    .PARAMETER FileName
    Optional. The name of the file to write to. Defaults to 'record_types.json'.
    .PARAMETER SSHKeyAsFile
    Optional. Prefer store SSH keys as file attachments rather than fields on a record.
    .EXAMPLE
    Download-KeeperRecordTypes -Source keeper -FileName 'types.json' -SSHKeyAsFile
    .EXAMPLE
    Download-KeeperRecordTypes
    #>

    param (
        [string]$Source,

        [string]$FileName = "record_types.json",

        [switch]$SSHKeyAsFile
    )

    try {
        [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        $vault.SyncDown().GetAwaiter().GetResult() | Out-Null
        if ($null -eq $Source){
            $Source = 'keeper'
        }
        $recordTypes = $vault.RecordTypes | Where-Object { $_.Scope -eq "Enterprise" }
        $recordTypesForDownload = @()

        foreach ($recordType in $recordTypes) {
            $custom = @{
                record_type_name = $recordType.Name
                fields = @()
            }
            if($null -ne $recordType.Description){
                $custom.description = $recordType.Description
            }

            $needFileRef = $SSHKeyAsFile.IsPresent
            foreach ($field in $recordType.Fields) {
                if ($needFileRef -and $field.FieldName.ToString() -eq "keyPair") {
                    $needFileRef = $true;
                    continue
                }

                $fieldObj = @{
                    '$type' = $field.FieldName.ToString()
                    label = $field.FieldLabel
                }
                if ($field.Required -eq $true)
                {
                    $fieldObj.required = $field.Required
                }
                $custom.fields += $fieldObj
            }

            if ($needFileRef) {
                $hasFileRef = $custom.fields | Where-Object { $_.'$type' -eq "fileRef" }
                if (-not $hasFileRef) {
                    $custom.fields += @{ '$type' = "fileRef" }
                }
            }

            $recordTypesForDownload += $custom
        }

        if ($recordTypesForDownload.Count -gt 0) {
            $json = ConvertTo-Json @{ record_types = $recordTypesForDownload } -Depth 10
            Set-Content -Path $FileName -Value $json -Encoding UTF8
            Write-Host "Downloaded $($recordTypesForDownload.Count) record types to '$(Resolve-Path $FileName)'"
        } else {
            Write-Warning "No record types were downloaded."
        }
    }
    catch {
        Write-Error "Error during download: $_"
    }
}

function Get-KeeperPasswordReport {
<#
.SYNOPSIS
    Generate comprehensive password security report for Keeper records.

.DESCRIPTION
    Analyzes passwords in Keeper records and generates a security report showing password complexity metrics.
    Can filter by folder and apply password policy filters to show only non-compliant passwords.

.PARAMETER Policy
    Password complexity policy as comma-separated values: Length,Lower,Upper,Digits,Special
    Default: "12,2,2,2,0" (shows all records with metrics)
    When specified, filters to show only failing records.

.PARAMETER Folder
    Optional folder path or UID to limit analysis to specific folder

.PARAMETER Length
    Minimum password length (when specified, filters to failing records only)

.PARAMETER Lower
    Minimum lowercase characters (when specified, filters to failing records only)

.PARAMETER Upper
    Minimum uppercase characters (when specified, filters to failing records only)

.PARAMETER Digits
    Minimum digits count (when specified, filters to failing records only)

.PARAMETER Special
    Minimum special characters (when specified, filters to failing records only)

.PARAMETER ShowErrors
    Show detailed error messages for records that cannot be processed

.EXAMPLE
    Get-KeeperPasswordReport
    Shows password report for all records with default policy metrics

.EXAMPLE
    Get-KeeperPasswordReport -Policy "16,3,3,3,1"
    Shows only records that fail the specified policy requirements

.EXAMPLE
    Get-KeeperPasswordReport -Folder "MyFolder" -Length 12 -Upper 2
    Shows records in MyFolder that don't meet length >= 12 and upper >= 2 requirements

.OUTPUTS
    Formatted table showing Record UID, Title, Description, and password complexity metrics
#>
    [CmdletBinding()]
    param (
        [string]$Policy = "",
        [string]$Folder = "",
        [int]$Length = 0,
        [int]$Lower = 0,
        [int]$Upper = 0,
        [int]$Digits = 0,
        [int]$Special = 0,
        [switch]$ShowErrors
    )

    [KeeperSecurity.Vault.VaultOnline]$vault = getVault
    
    $policyString = "12,2,2,2,0"
    $filterToFailingOnly = $false
    
    if ($Policy -ne "") {
        $policyString = $Policy
        $filterToFailingOnly = $true
    }
    elseif ($Length -gt 0 -or $Lower -gt 0 -or $Upper -gt 0 -or $Digits -gt 0 -or $Special -gt 0) {
        $len = if ($Length -gt 0) { $Length } else { 12 }
        $policyString = "$len,$Lower,$Upper,$Digits,$Special"
        $filterToFailingOnly = $true
    }

    try {
        $policyParts = $policyString -split ','
        if ($policyParts.Count -lt 5) {
            throw "Policy must contain at least 5 comma-separated integers"
        }
        
        $reqLength = [int]$policyParts[0].Trim()
        $reqLower = [int]$policyParts[1].Trim()
        $reqUpper = [int]$policyParts[2].Trim()
        $reqDigits = [int]$policyParts[3].Trim()
        $reqSpecial = [int]$policyParts[4].Trim()
    }
    catch {
        Write-Error "Invalid policy format. Use: Length,Lower,Upper,Digits,Special (e.g., '12,2,2,2,0')"
        return
    }

    Write-Host "     Password Length: $reqLength"
    Write-Host "Lowercase characters: $reqLower"
    Write-Host "Uppercase characters: $reqUpper"
    Write-Host "              Digits: $reqDigits"
    if ($reqSpecial -gt 0) {
        Write-Host "    Special characters: $reqSpecial"
    }
    Write-Host ""

    $records = @()
    
    if ($Folder -ne "") {
        $folderNode = $null
        if ($vault.TryGetFolder($Folder, [ref]$folderNode)) {
            foreach ($recordUid in $folderNode.Records) {
                $record = $null
                if ($vault.TryGetKeeperRecord($recordUid, [ref]$record)) {
                    $records += $record
                }
            }
        }
        else {
            $foundFolder = $false
            foreach ($folder in $vault.Folders) {
                if ($folder.Name -eq $Folder) {
                    foreach ($recordUid in $folder.Records) {
                        $record = $null
                        if ($vault.TryGetKeeperRecord($recordUid, [ref]$record)) {
                            $records += $record
                        }
                    }
                    $foundFolder = $true
                    break
                }
            }
            if (-not $foundFolder) {
                Write-Error "Invalid folder: $Folder"
                return
            }
        }
    }
    else {
        foreach ($record in $vault.KeeperRecords) {
            if ($record.Version -eq 2 -or $record.Version -eq 3) {
                $records += $record
            }
        }
    }

    $recordsWithPasswords = @()
    foreach ($record in $records) {
        try {
            $password = Get-KeeperRecordPassword -Record $record -Silent
            if ($password -and $password.Trim().Length -gt 0) {
                $recordsWithPasswords += @{
                    Record = $record
                    Password = $password.Trim()
                }
            }
        }
        catch {
            if ($ShowErrors) {
                Write-Warning "Skipping record $($record.Uid) due to error: $($_.Exception.Message)"
            }
            continue
        }
    }

    if ($recordsWithPasswords.Count -eq 0) {
        Write-Host "No records with passwords found."
        return
    }

    $results = @()
    $specialChars = "!@#`$%()+;<>=?[]{}^.,"
    
    foreach ($item in $recordsWithPasswords) {
        $record = $item.Record
        $password = $item.Password
        
        try {
            if ([string]::IsNullOrWhiteSpace($password)) {
                continue
            }

            $description = ""
            if ($record -is [KeeperSecurity.Vault.PasswordRecord]) {
                $description = $record.Login
            }
            elseif ($record -is [KeeperSecurity.Vault.TypedRecord]) {
                $loginField = $record.Fields | Where-Object { $_.FieldName -eq "login" } | Select-Object -First 1
                if ($loginField -and $loginField.Count -gt 0) {
                    $description = $loginField.Values[0]
                }
            }

            $length = $password.Length
            $lowerCount = ($password.ToCharArray() | Where-Object { [char]::IsLower($_) }).Count
            $upperCount = ($password.ToCharArray() | Where-Object { [char]::IsUpper($_) }).Count
            $digitCount = ($password.ToCharArray() | Where-Object { [char]::IsDigit($_) }).Count
            $specialCount = ($password.ToCharArray() | Where-Object { $specialChars.Contains($_) }).Count

            if ($filterToFailingOnly) {
                $meetsPolicy = $length -ge $reqLength -and 
                              $lowerCount -ge $reqLower -and 
                              $upperCount -ge $reqUpper -and 
                              $digitCount -ge $reqDigits -and 
                              $specialCount -ge $reqSpecial
                
                if ($meetsPolicy) {
                    continue
                }
            }

            $results += [PSCustomObject]@{
                'Record UID' = $record.Uid
                'Title' = $record.Title
                'Description' = $description
                'Length' = $length
                'Lower' = $lowerCount
                'Upper' = $upperCount
                'Digits' = $digitCount
                'Special' = $specialCount
            }
        }
        catch {
            if ($ShowErrors) {
                Write-Warning "Skipping record $($record.Uid) due to error: $($_.Exception.Message)"
            }
        }
    }

    if ($results.Count -gt 0) {
        $results | Format-Table -AutoSize
    }
    else {
        if ($filterToFailingOnly) {
            Write-Host "All passwords meet the specified policy requirements."
        }
        else {
            Write-Host "No valid password records found for analysis."
        }
    }
}

function Get-KeeperRecordHistory {
    <#
	.Synopsis
	Display record version history with actions: list, show, diff, restore

	.Description
	Shows historical versions of a record and allows viewing details, comparing 
	differences between versions, and restoring to previous versions.

	.Parameter Record
	Record UID, title. If title is used and multiple records match, a list of matching records will be shown.

	.Parameter Action
	Action to perform: list (default), show, diff, restore
	- list: Show all revisions
	- show: Show details of a specific revision
	- diff: Show changes made at each revision
	- restore: Restore to a previous revision (requires -Revision)

	.Parameter Revision
	Revision number for show/diff/restore actions (1 = oldest, higher = newer)

	.Parameter Format
	Output format: table (default), json, csv

	.Parameter Output
	File path to write output to a file

	.Example
	Get-KeeperRecordHistory -Record "ABC123DEF456"
	Lists all history versions for the record

	.Example
	Get-KeeperRecordHistory -Record "Gmail Account" -Action list
	Lists all history versions for the record

	.Example
	Get-KeeperRecordHistory -Record "ABC123" -Action show -Revision 2
	Shows details of revision V.2

	.Example
	Get-KeeperRecordHistory -Record "ABC123" -Action diff
	Shows changes made at each revision

	.Example
	Get-KeeperRecordHistory -Record "ABC123" -Action diff -Revision 3
	Shows changes starting from revision V.3

	.Example
	Get-KeeperRecordHistory -Record "ABC123" -Action restore -Revision 2
	Restores the record to revision V.2

	.Example
	Get-KeeperRecordHistory -Record "ABC123" -Action list -Format json
	Lists all history versions in JSON format

	.Example
	Get-KeeperRecordHistory -Record "ABC123" -Action diff -Format csv -Output "diff.csv"
	Exports diff to CSV file
#>

    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]
    Param (
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true)]
        $Record,

        [Parameter(Position = 1)]
        [ValidateSet('list', 'show', 'view', 'diff', 'restore')]
        [Alias('a')]
        [string] $Action = 'list',

        [Parameter()]
        [Alias('r')]
        [int] $Revision = 0,

        [Parameter()]
        [ValidateSet('table', 'json', 'csv')]
        [Alias('f')]
        [string] $Format = 'table',

        [Parameter()]
        [Alias('o')]
        [string] $Output,

        [switch] $Unmask
    )

    Process {
        try {
            [KeeperSecurity.Vault.VaultOnline]$vault = getVault
        }
        catch {
            Write-Error "Failed to connect to vault"
            return
        }

        $recordReference = $null
        if ($Record -is [string]) {
            $recordReference = $Record
        }
        elseif ($null -ne $Record.Uid) {
            $recordReference = $Record.Uid
        }
        elseif ($null -ne $Record.RecordUid) {
            $recordReference = $Record.RecordUid
        }
        else {
            Write-Error "Invalid record parameter. Provide a UID, title, or record object."
            return
        }

        $resolution = $vault.ResolveRecordHistoryUid($recordReference)
        if ($resolution.Status -eq [KeeperSecurity.Vault.RecordUidResolutionStatus]::NotFound) {
            Write-Error 'Enter name of existing record'
            return
        }
        if ($resolution.Status -eq [KeeperSecurity.Vault.RecordUidResolutionStatus]::Ambiguous) {
            Write-Error "Multiple records found for '$recordReference'. Please use UID."
            Write-Host ("{0,-30} {1}" -f "Title", "UID") -ForegroundColor Cyan
            Write-Host ("{0,-30} {1}" -f "-----", "---") -ForegroundColor Gray
            foreach ($match in $resolution.Matches) {
                Write-Host ("{0,-30} {1}" -f $match.Title, $match.Uid)
            }
            return
        }
        $uid = $resolution.Uid

        try {
            $loadResult = $vault.TryGetRecordHistory($uid).GetAwaiter().GetResult()
            if ($loadResult.Error) {
                Write-Error $loadResult.Error
                return
            }
            $history = $loadResult.History
        }
        catch {
            Write-Error "Failed to get record history: $_"
            return
        }

        if ($null -eq $history -or $history.Length -eq 0) {
            Write-Host "Record does not have history of edits."
            return
        }

        function WriteToFile([string[]]$lines, [string]$path) {
            $lines | Out-File -FilePath $path -Encoding UTF8
            Write-Host "Output written to $path" -ForegroundColor Green
        }

        function WriteOutput($data, [string]$format, [string]$outputPath, [string[]]$tableColumns = @(), [switch]$AsList) {
            switch ($format) {
                'json' {
                    $json = $data | ConvertTo-Json -Depth 10
                    if ($outputPath) {
                        WriteToFile @($json) $outputPath
                    } else {
                        Write-Output $json
                    }
                }
                'csv' {
                    $csvContent = $data | ConvertTo-Csv -NoTypeInformation
                    if ($outputPath) {
                        WriteToFile $csvContent $outputPath
                    } else {
                        $csvContent
                    }
                }
                default {
                    if ($AsList) {
                        if ($outputPath) {
                            $content = $data | Format-List | Out-String
                            WriteToFile @($content) $outputPath
                        } else {
                            $data | Format-List
                        }
                    } else {
                        $formatParams = if ($tableColumns.Count -gt 0) { @{ Property = $tableColumns } } else { @{} }
                        if ($outputPath) {
                            $tableContent = $data | Format-Table @formatParams | Out-String
                            WriteToFile @($tableContent) $outputPath
                        } else {
                            $data | Format-Table @formatParams -AutoSize
                        }
                    }
                }
            }
        }

        function CompareRecordFields($currentRec, $previousRec, [string]$versionLabel) {
            $diffs = [System.Collections.Generic.List[PSCustomObject]]::new()
            $isFirst = $null -eq $previousRec
            
            $addDiff = {
                param($label, $currentVal, $previousVal, [bool]$sensitive = $false, [bool]$password = $false)
                $cv = if ($null -eq $currentVal) { "" } else { $currentVal }
                $pv = if ($null -eq $previousVal) { "" } else { $previousVal }
                if (($isFirst -and -not [string]::IsNullOrEmpty($cv)) -or (-not $isFirst -and $cv -ne $pv)) {
                    $newValue = if ($sensitive) {
                        [KeeperSecurity.Vault.RecordSecurity]::Mask($cv, $Unmask.IsPresent)
                    } else { $cv }
                    $oldValue = if ($sensitive) {
                        [KeeperSecurity.Vault.RecordSecurity]::Mask($pv, $Unmask.IsPresent)
                    } else { $pv }
                    $diffs.Add([PSCustomObject]@{
                        Version = $versionLabel
                        Field = $label
                        NewValue = $newValue
                        OldValue = $oldValue
                        Password = $password
                        HasValue = (-not [string]::IsNullOrEmpty($cv) -or -not [string]::IsNullOrEmpty($pv))
                    })
                }
            }

            if ($currentRec -is [KeeperSecurity.Vault.PasswordRecord]) {
                foreach ($fn in @('title', 'login', 'password', 'url', 'notes', 'totp')) {
                    $cv = Get-KeeperRecordFieldValue -Record $currentRec -FieldName $fn
                    $pv = if (-not $isFirst) { Get-KeeperRecordFieldValue -Record $previousRec -FieldName $fn } else { $null }
                    & $addDiff "($fn)" $cv $pv `
                        ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($fn)) ($fn -eq 'password')
                }
                if ($currentRec.Custom) {
                    foreach ($cf in $currentRec.Custom) {
                        $pv = $null
                        if (-not $isFirst -and $previousRec.Custom) {
                            $prevCf = $previousRec.Custom | Where-Object { $_.Name -eq $cf.Name } | Select-Object -First 1
                            if ($prevCf) { $pv = $prevCf.Value }
                        }
                        & $addDiff "($($cf.Name))" $cf.Value $pv `
                            ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($cf.Name)) ($cf.Name -ieq 'password')
                    }
                }
                if ($previousRec -and $previousRec.Custom) {
                    foreach ($cf in $previousRec.Custom) {
                        if (@($currentRec.Custom | Where-Object { $_.Name -ieq $cf.Name }).Count -gt 0) { continue }
                        & $addDiff "($($cf.Name))" '' $cf.Value `
                            ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($cf.Name)) ($cf.Name -ieq 'password')
                    }
                }
            }
            elseif ($currentRec -is [KeeperSecurity.Vault.TypedRecord]) {
                & $addDiff "(title)" $currentRec.Title $(if (-not $isFirst) { $previousRec.Title } else { $null })
                foreach ($fieldSet in @(@{ Current = $currentRec.Fields; Previous = $(if ($previousRec) { $previousRec.Fields } else { $null }) }, 
                                        @{ Current = $currentRec.Custom; Previous = $(if ($previousRec) { $previousRec.Custom } else { $null }) })) {
                    if ($fieldSet.Current) {
                        foreach ($field in $fieldSet.Current) {
                            $label = if ($field.FieldLabel) { $field.FieldLabel } else { $field.FieldName }
                            $cv = [KeeperSecurity.Vault.RecordHistoryValueFormatter]::FieldToText($field)
                            $pv = $null
                            if (-not $isFirst -and $fieldSet.Previous) {
                                $prevField = $fieldSet.Previous | Where-Object { $_.FieldName -eq $field.FieldName } | Select-Object -First 1
                                if ($prevField) { $pv = [KeeperSecurity.Vault.RecordHistoryValueFormatter]::FieldToText($prevField) }
                            }
                            & $addDiff "($($label.ToLower()))" $cv $pv `
                                ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($field.FieldName, $field.FieldLabel) -or
                                    [KeeperSecurity.Vault.RecordSecurity]::ContainsPasswordPair($field)) `
                                ([KeeperSecurity.Vault.RecordSecurity]::IsPassword($field))
                        }
                    }
                    if ($fieldSet.Previous) {
                        foreach ($field in $fieldSet.Previous) {
                            $sameField = @($fieldSet.Current | Where-Object {
                                $_.FieldName -eq $field.FieldName -and $_.FieldLabel -eq $field.FieldLabel
                            }).Count -gt 0
                            if ($sameField) { continue }
                            $label = if ($field.FieldLabel) { $field.FieldLabel } else { $field.FieldName }
                            & $addDiff "($($label.ToLower()))" '' ([KeeperSecurity.Vault.RecordHistoryValueFormatter]::FieldToText($field)) `
                                ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($field.FieldName, $field.FieldLabel) -or
                                    [KeeperSecurity.Vault.RecordSecurity]::ContainsPasswordPair($field)) `
                                ([KeeperSecurity.Vault.RecordSecurity]::IsPassword($field.FieldName, $field.FieldLabel))
                        }
                    }
                }
                & $addDiff "(notes)" $currentRec.Notes $(if (-not $isFirst) { $previousRec.Notes } else { $null })
            }

            return $diffs
        }

        if ($Action -eq 'view') { $Action = 'show' }
        switch ($Action) {
            'list' {
                $listData = for ($i = 0; $i -lt $history.Length; $i++) {
                    $h = $history[$i]
                    [PSCustomObject]@{
                        Version = Get-RecordVersionLabel -Index $i -HistoryLength $history.Length
                        ModifiedBy = $h.Username
                        TimeModified = if ($h.KeeperRecord.ClientModified -ne [DateTimeOffset]::MinValue) {
                            $h.KeeperRecord.ClientModified.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                        } else { "" }
                    }
                }

                WriteOutput $listData $Format $Output @('Version', 'ModifiedBy', 'TimeModified')
            }

            'show' {
                if ($Revision -lt 0 -or $Revision -gt ($history.Length - 1)) {
                    Write-Error "Invalid revision $Revision. Valid revisions: 0 (current) to $($history.Length - 1)"
                    return
                }

                $arrayIndex = if ($Revision -eq 0) { 0 } else { $history.Length - $Revision }
                $histRecord = $history[$arrayIndex].KeeperRecord

                $showData = [ordered]@{}
                $addField = {
                    param($label, $value, [bool]$sensitive = $false)
                    if (-not [string]::IsNullOrEmpty($value)) {
                        $showData[$label] = if ($sensitive) {
                            [KeeperSecurity.Vault.RecordSecurity]::Mask($value, $Unmask.IsPresent)
                        } else { $value }
                    }
                }

                & $addField "title" $histRecord.Title

                if ($histRecord -is [KeeperSecurity.Vault.PasswordRecord]) {
                    & $addField "login" $histRecord.Login
                    & $addField "password" $histRecord.Password $true
                    & $addField "url" $histRecord.Link
                    & $addField "notes" $histRecord.Notes
                    & $addField "totp" $histRecord.Totp $true
                    if ($histRecord.Custom) {
                        foreach ($cf in $histRecord.Custom) {
                            & $addField $cf.Name $cf.Value `
                                ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($cf.Name))
                        }
                    }
                }
                elseif ($histRecord -is [KeeperSecurity.Vault.TypedRecord]) {
                    & $addField "type" $histRecord.TypeName
                    foreach ($fieldSet in @($histRecord.Fields, $histRecord.Custom)) {
                        if ($fieldSet) {
                            foreach ($field in $fieldSet) {
                                $label = if ($field.FieldLabel) { $field.FieldLabel } else { $field.FieldName }
                                & $addField $label.ToLower() ([KeeperSecurity.Vault.RecordHistoryValueFormatter]::FieldToText($field)) `
                                    ([KeeperSecurity.Vault.RecordSecurity]::IsSensitive($field.FieldName, $field.FieldLabel) -or
                                    [KeeperSecurity.Vault.RecordSecurity]::ContainsPasswordPair($field))
                            }
                        }
                    }
                    & $addField "notes" $histRecord.Notes
                }

                if ($histRecord.ClientModified -ne [DateTimeOffset]::MinValue) {
                    & $addField "modified" $histRecord.ClientModified.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                }

                WriteOutput ([PSCustomObject]$showData) $Format $Output -AsList
                if ($Unmask.IsPresent -and [KeeperSecurity.Vault.RecordSecurity]::HasPassword($histRecord)) {
                    $vault.AuditLogRecordRevealPassword($uid)
                }
            }

            'diff' {
                if ($Revision -lt 0 -or $Revision -gt ($history.Length - 1)) {
                    Write-Error "Invalid revision $Revision. Valid revisions: 0 (current) to $($history.Length - 1)"
                    return
                }

                $startIndex = if ($Revision -eq 0) { 0 } else { $history.Length - $Revision }

                $allDiffs = [System.Collections.Generic.List[PSCustomObject]]::new()

                for ($i = $startIndex; $i -lt $history.Length; $i++) {
                    $currentRec = $history[$i].KeeperRecord
                    $previousRec = if ($i -lt ($history.Length - 1)) { $history[$i + 1].KeeperRecord } else { $null }
                    $verLabel = Get-RecordVersionLabel -Index $i -HistoryLength $history.Length

                    $versionDiffs = CompareRecordFields $currentRec $previousRec $verLabel
                    foreach ($d in $versionDiffs) { $allDiffs.Add($d) }
                }

                WriteOutput ($allDiffs | Select-Object Version, Field, NewValue, OldValue) `
                    $Format $Output @('Version', 'Field', 'NewValue', 'OldValue')
                $passwordShown = @($allDiffs | Where-Object { $_.Password -and $_.HasValue }).Count -gt 0
                if ($Unmask.IsPresent -and $passwordShown) {
                    $vault.AuditLogRecordRevealPassword($uid)
                }
            }

            'restore' {
                $maxRev = $history.Length - 1
                if ($Revision -lt 1 -or $Revision -gt $maxRev) {
                    Write-Error "Invalid revision. Use -Revision <number> (1 to $maxRev)"
                    return
                }

                $revToRestore = $history[$history.Length - $Revision]
                
                if ($PSCmdlet.ShouldProcess(
                    "Record '$($revToRestore.KeeperRecord.Title)' (UID: $uid)",
                    "Restore to revision V.$Revision"
                )) {
                    try {
                        if ($resolution.IsNsf) {
                            $vault.RestoreNsfRecordRevision($uid, $revToRestore).GetAwaiter().GetResult() | Out-Null
                        }
                        else {
                            $vault.RestoreClassicRecordRevision($uid, $revToRestore).GetAwaiter().GetResult() | Out-Null
                        }
                        Write-Host "`nRecord `"$($revToRestore.KeeperRecord.Title)`" revision V.$Revision has been restored`n" -ForegroundColor Green
                    }
                    catch {
                        Write-Error -ErrorRecord $_
                        return
                    }
                    try {
                        $vault.SyncDown().GetAwaiter().GetResult() | Out-Null
                    }
                    catch {
                        Write-Warning "Record restored, but sync-down failed: $($_.Exception.Message)"
                    }
                }
            }
        }
    }
}
New-Alias -Name krh -Value Get-KeeperRecordHistory
New-Alias -Name nsf-record-history -Value Get-KeeperRecordHistory


function Get-RecordFields {
    <#
    .SYNOPSIS
    Extract common fields from a Keeper record.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [KeeperSecurity.Vault.KeeperRecord]$Record
    )

    process {
        switch ($Record.GetType().Name) {
            'PasswordRecord' {
                $customFields = if ($Record.Custom) {
                    ($Record.Custom | Sort-Object Name | ForEach-Object { "$($_.Name):$($_.Value)" }) -join ";"
                } else { "" }

                return @{
                    Login    = $Record.Login
                    Password = $Record.Password
                    Url      = $Record.Link
                    Notes    = $Record.Notes
                    Custom   = $customFields
                }
            }
            'TypedRecord' {
                $customFields = if ($Record.Custom) {
                    ($Record.Custom | Sort-Object FieldName | ForEach-Object { 
                        "$($_.FieldName):$(if ($_.ObjectValue) { $_.ObjectValue } else { '' })"
                    }) -join ";"
                } else { "" }

                return @{
                    Login    = Get-TypedFieldValue -Record $Record -FieldName "login"
                    Password = Get-TypedFieldValue -Record $Record -FieldName "password"
                    Url      = Get-TypedFieldValue -Record $Record -FieldName "url"
                    Notes    = $Record.Notes
                    Custom   = $customFields
                }
            }
            default {
                return @{ Login = $null; Password = $null; Url = $null; Notes = $null; Custom = "" }
            }
        }
    }
}

function Get-TypedFieldValue {
    <#
    .SYNOPSIS
    Extract a typed field value from a TypedRecord.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [KeeperSecurity.Vault.TypedRecord]$Record,
        
        [Parameter(Mandatory = $true)]
        [string]$FieldName
    )

    $field = $Record.Fields | Where-Object { $_.FieldName -ieq $FieldName -or $_.FieldLabel -ieq $FieldName } | Select-Object -First 1
    if (-not $field) {
        $field = $Record.Custom | Where-Object { $_.FieldName -ieq $FieldName -or $_.FieldLabel -ieq $FieldName } | Select-Object -First 1
    }
    if (-not $field -or -not $field.ObjectValue) { return $null }

    $value = $field.ObjectValue
    if ($value -is [string]) { return $value }
    if ($value -is [System.Collections.IEnumerable]) {
        return ($value | ForEach-Object { $_.ToString() }) -join ","
    }
    return $value.ToString()
}

function Get-ShareHashString {
    <#
    .SYNOPSIS
    Build a hash string from share permissions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $ShareInfo,
        
        [switch]$IncludePermissions
    )

    $parts = [System.Collections.ArrayList]::new()

    if ($ShareInfo.UserPermissions) {
        foreach ($user in ($ShareInfo.UserPermissions | Sort-Object Username)) {
            if ($IncludePermissions) {
                $permText = if ($user.CanEdit -and $user.CanShare) {
                    "Can Edit & Share"
                } elseif ($user.CanEdit) {
                    "Can Edit"
                } elseif ($user.CanShare) {
                    "Can Share"
                } else {
                    "Read Only"
                }
                [void]$parts.Add("$($user.Username)=$permText")
            } else {
                [void]$parts.Add("$($user.Username)")
            }
        }
    }

    if ($IncludePermissions -and $ShareInfo.SharedFolderPermissions) {
        foreach ($sf in ($ShareInfo.SharedFolderPermissions | Sort-Object SharedFolderUid)) {
            $permText = if ($sf.CanEdit -and $sf.CanShare) {
                "Can Edit & Share"
            } elseif ($sf.CanEdit) {
                "Can Edit"
            } elseif ($sf.CanShare) {
                "Can Share"
            } else {
                "Read Only"
            }
            [void]$parts.Add("sf:$($sf.SharedFolderUid)=$permText")
        }
    }

    return $parts -join ";"
}

function Find-KeeperDuplicateRecords {
    <#
    .SYNOPSIS
    Find duplicate records in Keeper vault.

    .DESCRIPTION
    Locates duplicate records in the vault based on one or more record fields.
    Uses SHA256 hashing to efficiently group records with matching field values.

    .PARAMETER Title
    Match duplicates by title field.

    .PARAMETER Login
    Match duplicates by login field.

    .PARAMETER Password
    Match duplicates by password field.

    .PARAMETER Url
    Match duplicates by URL field.

    .PARAMETER Shares
    Match duplicates by share permissions.

    .PARAMETER Full
    Match duplicates by all fields (title, login, password, url, notes, custom fields, shares).

    .PARAMETER Merge
    Consolidate duplicate records by removing duplicates (keeps first record in each group).

    .PARAMETER Force
    Delete duplicates without confirmation (valid only with -Merge).

    .PARAMETER DryRun
    Simulate removing duplicates without actually removing them (valid only with -Merge).

    .PARAMETER Quiet
    Suppress screen output (valid only with -Force flag; since -Force requires -Merge, effectively requires both).

    .PARAMETER IgnoreSharesOnMerge
    Ignore share-permissions when matching duplicate records for merging.

    .PARAMETER Scope
    Define the scope of the search (vault or enterprise). Default is vault.
    Enterprise scope available only to enterprise account administrators with compliance data-access privileges.

    .PARAMETER RefreshData
    Populate local cache with latest audit data. Valid only when used with -Scope enterprise.

    .PARAMETER Format
    Choose the format of the output (table, csv, json). Default is table.

    .PARAMETER Output
    Export search results to a file.

    .OUTPUTS
    PSCustomObject[] - Array of duplicate record information when not using -Merge.

    .EXAMPLE
    Find-KeeperDuplicateRecords -Title
    Find all records with duplicate titles.

    .EXAMPLE
    Find-KeeperDuplicateRecords -Login -Password
    Find records with matching login AND password.

    .EXAMPLE
    Find-KeeperDuplicateRecords -Full | Export-Csv duplicates.csv
    Export duplicate records to CSV.

    .EXAMPLE
    Find-KeeperDuplicateRecords -Full -Merge -DryRun
    Simulate merging duplicate records.

    .EXAMPLE
    Find-KeeperDuplicateRecords -Full -Merge -Force -Quiet
    Silently remove duplicate records without confirmation.

    .EXAMPLE
    Find-KeeperDuplicateRecords -Merge -IgnoreSharesOnMerge
    Merge duplicates while ignoring share permissions when matching.

    .EXAMPLE
    Find-KeeperDuplicateRecords -Full -Format csv -Output duplicates.csv
    Export duplicate records to a CSV file.

    .EXAMPLE
    Find-KeeperDuplicateRecords -Login -Password -Format json
    Find duplicates and output as JSON.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    param(
        [switch]$Title,
        [switch]$Login,
        [switch]$Password,
        [switch]$Url,
        [switch]$Shares,
        [switch]$Full,
        [switch]$Merge,
        [switch]$Force,
        [switch]$DryRun,
        [switch]$Quiet,
        [switch]$IgnoreSharesOnMerge,
        
        [ValidateSet('vault', 'enterprise')]
        [string]$Scope = 'vault',
        
        [switch]$RefreshData,
        
        [ValidateSet('table', 'csv', 'json')]
        [string]$Format = 'table',
        
        [string]$Output
    )

    if ($Force -and -not $Merge) {
        Write-Warning "-Force is only valid with -Merge. Ignoring -Force."
        $Force = $false
    }
    
    if ($DryRun -and -not $Merge) {
        Write-Warning "-DryRun is only valid with -Merge. Ignoring -DryRun."
        $DryRun = $false
    }
    
    if ($Quiet -and -not $Force) {
        Write-Warning "-Quiet is only valid with -Force flag. Ignoring -Quiet."
        $Quiet = $false
    }
    
    if ($RefreshData -and $Scope -ne 'enterprise') {
        Write-Warning "-RefreshData is only valid with -Scope enterprise. Ignoring -RefreshData."
        $RefreshData = $false
    }
    
    if ($IgnoreSharesOnMerge -and -not $Merge) {
        Write-Warning "-IgnoreSharesOnMerge is only valid with -Merge. Ignoring -IgnoreSharesOnMerge."
        $IgnoreSharesOnMerge = $false
    }

    if ($Quiet -and $DryRun) {
        Write-Warning "-Quiet is only valid with -Force flag. Ignoring -Quiet."
        $Quiet = $false
    }

    if ($Scope -eq 'enterprise') {
        throw "Enterprise Scope is not yet supported in Powershell. Use -Scope vault"
    }

    [KeeperSecurity.Vault.VaultOnline]$vault = $null
    try {
        $vault = getVault
    }
    catch {
        Write-Error "Failed to get vault. Please ensure you are connected." -ErrorAction Stop
    }
    if (-not $vault) {
        Write-Error "Not connected to Keeper. Please run Connect-Keeper first." -ErrorAction Stop
    }

    $useDefault = -not $Title -and -not $Login -and -not $Password -and -not $Url -and -not $Full
    if ($Merge) { $Full = $true }

    $compareFields = if ($Full) {
        [System.Collections.ArrayList]@("All Fields")
    } else {
        $fields = [System.Collections.ArrayList]::new()
        if ($Title -or $useDefault) { [void]$fields.Add("Title") }
        if ($Login -or $useDefault) { [void]$fields.Add("Login") }
        if ($Password -or $useDefault) { [void]$fields.Add("Password") }
        if ($Url) { [void]$fields.Add("URL") }
        if ($Shares) { [void]$fields.Add("Shares") }
        $fields
    }

    if (-not $Quiet) {
        $compareMessage = "Find duplicated records by: $($compareFields -join ', ')"
        if ($Merge -and $IgnoreSharesOnMerge) {
            $compareMessage += " (ignoring shares for merge)"
        }
        Write-Host $compareMessage
        Write-Host ""
    }

    $shareInfoMap = @{}
    try {
        $recordUidsList = [System.Collections.Generic.List[string]]::new()
        foreach ($rec in $vault.KeeperRecords) {
            $recordUidsList.Add($rec.Uid)
        }
        if ($recordUidsList.Count -gt 0) {
            $sharesList = $vault.GetSharesForRecords($recordUidsList).GetAwaiter().GetResult()
            foreach ($share in $sharesList) {
                $shareInfoMap[$share.RecordUid] = $share
            }
        }
    }
    catch {
        if (-not $Quiet) {
            Write-Warning "Could not load share information: $($_.Exception.Message)"
        }
    }

    $hashMap = @{}
    $recordFieldsCache = @{}
    $sha256 = $null
    
    $hashParts = [System.Collections.Generic.List[string]]::new(10)

    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()

        foreach ($record in $vault.KeeperRecords) {
            if ($record.Version -notin @(2, 3)) {
                continue
            }
            
            $fields = Get-RecordFields -Record $record
            $recordFieldsCache[$record.Uid] = $fields

            $hashParts.Clear()
            $shareInfo = $null

            if ($Full) {
                $hashParts.Add($(if ($record.Title) { $record.Title.ToLower() } else { "" }))
                $hashParts.Add($(if ($fields.Login) { $fields.Login.ToLower() } else { "" }))
                $hashParts.Add($(if ($fields.Password) { $fields.Password } else { "" }))
                $hashParts.Add($(if ($fields.Url) { $fields.Url } else { "" }))
                
                $customs = @{}
                
                if ($record -is [KeeperSecurity.Vault.TypedRecord]) {
                    $totpField = $record.Fields | Where-Object { $_.FieldName -eq "oneTimeCode" } | Select-Object -First 1
                    if ($totpField -and $totpField.ObjectValue) {
                        $customs["totp"] = $totpField.ObjectValue.ToString()
                    }
                    
                    if ($record.TypeName) {
                        $customs["type:"] = $record.TypeName
                    }
                    
                    if ($record.Custom) {
                        foreach ($cf in $record.Custom) {
                            if ($cf.FieldName -and $cf.ObjectValue) {
                                $value = $cf.ObjectValue
                                if ($value -is [System.Collections.IEnumerable] -and $value -isnot [string]) {
                                    $sortedItems = @($value | ForEach-Object { $_.ToString() } | Sort-Object)
                                    $value = $sortedItems -join "|"
                                } else {
                                    $value = $value.ToString()
                                }
                                if (-not [string]::IsNullOrWhiteSpace($value)) {
                                    $customs[$cf.FieldName] = $value
                                }
                            }
                        }
                    }
                }
                elseif ($record -is [KeeperSecurity.Vault.PasswordRecord]) {
                    if ($record.Custom) {
                        foreach ($cf in $record.Custom) {
                            if ($cf.Name -and $cf.Value) {
                                $customs[$cf.Name] = $cf.Value
                            }
                        }
                    }
                }
                
                $sortedKeys = $customs.Keys | Sort-Object
                foreach ($key in $sortedKeys) {
                    $hashParts.Add("$key=$($customs[$key])")
                }
                
            }
            else {
                if ($Title -or $useDefault) { 
                    $hashParts.Add($(if ($record.Title) { $record.Title.ToLower() } else { "" }))
                }
                if ($Login -or $useDefault) { 
                    $hashParts.Add($(if ($fields.Login) { $fields.Login.ToLower() } else { "" }))
                }
                if ($Password -or $useDefault) { 
                    $hashParts.Add($(if ($fields.Password) { $fields.Password } else { "" }))
                }
                if ($Url) { 
                    $hashParts.Add($(if ($fields.Url) { $fields.Url } else { "" }))
                }
            }

            $combined = [string]::Join("|", $hashParts)
            if ([string]::IsNullOrWhiteSpace($combined)) { continue }

            $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($combined))
            $hashKey = [BitConverter]::ToString($hashBytes).Replace("-", "").ToLower()

            if (-not $hashMap.ContainsKey($hashKey)) { 
                $hashMap[$hashKey] = [System.Collections.Generic.List[object]]::new()
            }
            $hashMap[$hashKey].Add($record)
        }
    }
    finally {
        if ($sha256) { $sha256.Dispose() }
    }

    $duplicateGroups = @($hashMap.Values | Where-Object { $_.Count -gt 1 })

    $shouldPartitionByShares = ($Shares -or $Full) -and -not ($Merge -and $IgnoreSharesOnMerge)
    
    if ($shouldPartitionByShares -and $duplicateGroups.Count -gt 0) {
        $newPartitions = [System.Collections.Generic.List[object]]::new()
        
        foreach ($group in $duplicateGroups) {
            $shareGroups = @{}
            foreach ($record in $group) {
                $shareKey = if ($shareInfoMap.ContainsKey($record.Uid)) {
                    Get-ShareHashString -ShareInfo $shareInfoMap[$record.Uid] -IncludePermissions
                } else { "" }
                
                if (-not $shareGroups.ContainsKey($shareKey)) {
                    $shareGroups[$shareKey] = [System.Collections.Generic.List[object]]::new()
                }
                $shareGroups[$shareKey].Add($record)
            }
            
            foreach ($subGroup in $shareGroups.Values) {
                if ($subGroup.Count -gt 1) {
                    $newPartitions.Add($subGroup)
                }
            }
        }
        
        $duplicateGroups = @($newPartitions)
    }

    if ($duplicateGroups.Count -eq 0) {
        if (-not $Quiet) { Write-Host "No duplicate records found." }
        return
    }

    if ($Merge) {
        $recordsToRemove = [System.Collections.Generic.List[object]]::new()
        foreach ($group in $duplicateGroups) {
            for ($i = 1; $i -lt $group.Count; $i++) {
                $recordsToRemove.Add($group[$i])
            }
        }

        if ($recordsToRemove.Count -eq 0) {
            if (-not $Quiet) { Write-Host "No duplicate records to remove." }
            return
        }

        if ($DryRun) {
            Write-Host "DRY RUN MODE: No records will be removed" -ForegroundColor Yellow
            Write-Host ""
        }

        if (-not $Quiet) {
            Write-Host "The following $($recordsToRemove.Count) duplicate record(s) will be removed:"
            Write-Host ""

            $removeList = $recordsToRemove | ForEach-Object {
                $cachedFields = $recordFieldsCache[$_.Uid]
                [PSCustomObject]@{
                    Title = $_.Title
                    UID   = $_.Uid
                    Login = $cachedFields.Login
                }
            }
            $removeList | Format-Table -AutoSize
        }

        if ($DryRun) {
            Write-Host "DRY RUN: No records were removed." -ForegroundColor Yellow
            return
        }

        if (-not $Force) {
            $response = Read-Host "Do you want to proceed with removing $($recordsToRemove.Count) duplicate record(s)? (y/n)"
            if ($response -notin @('y', 'yes')) {
                Write-Host "Operation cancelled."
                return
            }
        }

        if (-not $Quiet) { Write-Host "Removing duplicate records..." }

        try {
            $recordPaths = [System.Collections.Generic.List[KeeperSecurity.Vault.RecordPath]]::new($recordsToRemove.Count)
            foreach ($rec in $recordsToRemove) {
                $folderUid = ""
                if ($vault.RootFolder.Records.Contains($rec.Uid)) {
                    $folderUid = ""
                } else {
                    foreach ($folder in $vault.Folders) {
                        if ($folder.Records.Contains($rec.Uid)) {
                            $folderUid = $folder.FolderUid
                            break
                        }
                    }
                }
                
                $recordPaths.Add([KeeperSecurity.Vault.RecordPath]@{
                    RecordUid = $rec.Uid
                    FolderUid = $folderUid
                })
            }

            $vault.DeleteRecords($recordPaths).GetAwaiter().GetResult() | Out-Null

            if (-not $Quiet) {
                Write-Host "Successfully removed $($recordsToRemove.Count) duplicate record(s)." -ForegroundColor Green
                Write-Host "Syncing vault..."
            }

            $vault.SyncDown($true).GetAwaiter().GetResult() | Out-Null

            if (-not $Quiet) { Write-Host "Vault synced." -ForegroundColor Green }
        }
        catch {
            Write-Error "Error removing duplicates: $($_.Exception.Message)"
        }

        return
    }

    Write-Host "Duplicates Found:"
    Write-Host ""

    $results = [System.Collections.Generic.List[PSCustomObject]]::new()
    $groupNum = 1

    foreach ($group in $duplicateGroups) {
        $isFirst = $true
        foreach ($record in $group) {
            $cachedFields = $recordFieldsCache[$record.Uid]

            $owner = ""
            $sharedTo = ""
            if ($shareInfoMap.ContainsKey($record.Uid)) {
                $shareInfo = $shareInfoMap[$record.Uid]
                if ($shareInfo.UserPermissions) {
                    $sharedUsersList = [System.Collections.Generic.List[string]]::new()
                    foreach ($perm in $shareInfo.UserPermissions) {
                        if ($perm.Owner) {
                            $owner = $perm.Username
                        } else {
                            $sharedUsersList.Add($perm.Username)
                        }
                    }
                    $sharedTo = $sharedUsersList -join ", "
                }
            }
            if ([string]::IsNullOrEmpty($owner) -and $record.Owner) {
                $owner = $vault.Auth.Username
            }

            $resultObj = [ordered]@{
                Group       = if ($isFirst) { $groupNum } else { "" }
                Title       = $record.Title
                Login       = $cachedFields.Login
            }
            if ($Url) { $resultObj.Url = $cachedFields.Url }
            $resultObj.UID = $record.Uid
            $resultObj.RecordOwner = $owner
            $resultObj.SharedTo = $sharedTo
            
            $results.Add([PSCustomObject]$resultObj)

            $isFirst = $false
        }
        $groupNum++
    }

    $outputData = $results.ToArray()

    if ($Output) {
        switch ($Format) {
            'csv' {
                $outputData | Export-Csv -Path $Output -NoTypeInformation -Force
                Write-Host "Results exported to: $Output" -ForegroundColor Green 
            }
            'json' {
                $outputData | ConvertTo-Json -Depth 10 | Out-File -FilePath $Output -Force
                Write-Host "Results exported to: $Output" -ForegroundColor Green
            }
            default {
                $outputData | Format-Table -AutoSize | Out-String | Out-File -FilePath $Output -Force
                Write-Host "Results exported to: $Output" -ForegroundColor Green
            }
        }
    }
    return $outputData
}

New-Alias -Name find-duplicates -Value Find-KeeperDuplicateRecords
