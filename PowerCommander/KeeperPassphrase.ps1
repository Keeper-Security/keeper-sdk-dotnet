#requires -Version 5.1

function New-KeeperPassphraseOptions {
    Param(
        [Parameter()]
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $PassphraseRuleValues = @()
    )

    $options = New-Object KeeperSecurity.Utils.PassphraseGenerationOptions

    if (-not $PassphraseRuleValues -or $PassphraseRuleValues.Count -eq 0) {
        return $options
    }

    $parts = if ($PassphraseRuleValues.Count -eq 1 -and $PassphraseRuleValues[0].Contains(',')) {
        $PassphraseRuleValues[0].Split(',')
    } else {
        $PassphraseRuleValues
    }

    if ($parts.Count -gt 4) {
        throw "PassphraseRuleValues accepts at most 4 values: WordCount,Separator,UseCaps,UseDigits. Got $($parts.Count)."
    }

    $minWordCount = [KeeperSecurity.Utils.PassphraseGenerator]::MinWordCount
    $maxWordCount = [KeeperSecurity.Utils.PassphraseGenerator]::MaxWordCount

    if ($parts.Count -ge 1 -and -not [string]::IsNullOrWhiteSpace($parts[0])) {
        $wordCount = 0
        if (-not [int]::TryParse($parts[0].Trim(), [ref]$wordCount)) {
            throw "PassphraseRuleValues WordCount must be between $minWordCount and $maxWordCount. Got '$($parts[0])'."
        }
        try {
            $options.WordCount = [KeeperSecurity.Utils.PassphraseGenerator]::ValidateWordCount($wordCount)
        } catch {
            throw "PassphraseRuleValues WordCount must be between $minWordCount and $maxWordCount. Got '$($parts[0])'."
        }
    }

    if ($parts.Count -ge 2) {
        $options.Separator = [KeeperSecurity.Utils.PassphraseGenerator]::ValidateSeparator($parts[1])
    }

    if ($parts.Count -ge 3) {
        switch ($parts[2].Trim().ToLower()) {
            { $_ -in '1', 'true', 'yes', 'y' } { $options.UseCaps = $true; break }
            { $_ -in '0', 'false', 'no', 'n', '' } { $options.UseCaps = $false; break }
            default { throw "PassphraseRuleValues UseCaps must be true or false. Got '$($parts[2])'." }
        }
    }

    if ($parts.Count -ge 4) {
        switch ($parts[3].Trim().ToLower()) {
            { $_ -in '1', 'true', 'yes', 'y' } { $options.UseDigits = $true; break }
            { $_ -in '0', 'false', 'no', 'n', '' } { $options.UseDigits = $false; break }
            default { throw "PassphraseRuleValues UseDigits must be true or false. Got '$($parts[3])'." }
        }
    }

    return $options
}

function Set-KeeperPassphraseField {
    Param(
        [Parameter(Mandatory = $true)]
        $FieldDict,

        [Parameter()]
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $PassphraseRuleValues,

        [Parameter()]
        $Policy
    )

    try {
        if ($PassphraseRuleValues -and $PassphraseRuleValues.Count -gt 0) {
            $passphraseOptions = New-KeeperPassphraseOptions -PassphraseRuleValues $PassphraseRuleValues
        } else {
            $passphraseOptions = New-KeeperPassphraseOptions
        }
        if ($Policy) {
            $ruleParts = if ($PassphraseRuleValues -and $PassphraseRuleValues.Count -eq 1 -and $PassphraseRuleValues[0].Contains(',')) {
                @($PassphraseRuleValues[0].Split(','))
            } else { @($PassphraseRuleValues) }
            if ((Get-KeeperPolicyProperty $Policy 'passphrase-allow') -eq $false) {
                Write-Warning 'Passphrase generation is disabled by enterprise policy; generating a random password instead.'
                $FieldDict['password'] = New-KeeperGeneratedPassword -Policy $Policy -Options (New-KeeperPolicyPasswordOptions -Policy $Policy)
                return $true
            }
            $minimumWords = Get-KeeperPolicyProperty $Policy 'passphrase-length'
            if ($minimumWords) {
                if ($ruleParts.Count -ge 1 -and $ruleParts[0] -and $passphraseOptions.WordCount -lt [int]$minimumWords) {
                    throw "Enterprise passphrase policy requires at least $minimumWords words."
                }
                $passphraseOptions.WordCount = [Math]::Max($passphraseOptions.WordCount, [int]$minimumWords)
                [void][KeeperSecurity.Utils.PassphraseGenerator]::ValidateWordCount($passphraseOptions.WordCount)
            }
            $allowedSeparators = Get-KeeperPolicyProperty $Policy 'passphrase-separator'
            if ($allowedSeparators) { $allowedSeparators = ([string]$allowedSeparators).Replace([char]0x2423, ' ') }
            if ($allowedSeparators -and -not $allowedSeparators.Contains($passphraseOptions.Separator)) {
                if ($ruleParts.Count -ge 2 -and $ruleParts[1]) {
                    throw "Passphrase separator '$($passphraseOptions.Separator)' is not allowed by enterprise policy."
                }
                $selectedSeparator = $null
                foreach ($candidate in '-._?! '.ToCharArray()) {
                    if ($allowedSeparators.IndexOf($candidate) -lt 0) { continue }
                    try {
                        $selectedSeparator = [KeeperSecurity.Utils.PassphraseGenerator]::ValidateSeparator([string]$candidate)
                        break
                    } catch { }
                }
                if (-not $selectedSeparator) { throw 'Enterprise passphrase policy has no supported separator.' }
                $passphraseOptions.Separator = $selectedSeparator
            }
            $capitalize = Get-KeeperPolicyProperty $Policy 'passphrase-capitalize'
            if ($capitalize -eq $true -and $ruleParts.Count -ge 3 -and -not $passphraseOptions.UseCaps) {
                throw 'Enterprise passphrase policy requires capitalized words.'
            }
            if ($null -ne $capitalize -and $ruleParts.Count -lt 3) {
                $passphraseOptions.UseCaps = [bool]$capitalize
            }
            $number = Get-KeeperPolicyProperty $Policy 'passphrase-number'
            if ($null -eq $number) { $number = $true }
            if ($ruleParts.Count -ge 4) {
                if ($number -eq $true -and -not $passphraseOptions.UseDigits) {
                    throw 'Enterprise passphrase policy requires a digit.'
                }
                $number = $passphraseOptions.UseDigits
            }
            $passphraseOptions.UseDigits = $false
        }

        for ($attempt = 0; $attempt -lt 100; $attempt++) {
            $passphrase = [KeeperSecurity.Utils.PassphraseGenerator]::GeneratePassphrase($passphraseOptions)
            if ($Policy -and $number) {
                $position = $passphrase.IndexOf($passphraseOptions.Separator)
                $randomBytes = [KeeperSecurity.Utils.CryptoUtils]::GetRandomBytes(1)
                $digit = $randomBytes[0] % 10
                $passphrase = $passphrase.Insert($position, [string]$digit)
            }
            if (-not $Policy -or @(Test-KeeperPassphrasePolicy -Passphrase $passphrase -Policy $Policy).Count -eq 0) {
                $FieldDict['password'] = $passphrase
                return $true
            }
        }
        throw 'Could not generate a passphrase that satisfies the enterprise passphrase policy.'
    } catch {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}
