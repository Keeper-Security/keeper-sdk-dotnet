using Cli;
using CommandLine;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Vault;
using KeeperSecurity.Utils;
using System.Reflection;
using System.Runtime.Serialization;
using System.Globalization;
using System.Text.RegularExpressions;
using System.IO;
using System.Text;
using System.Diagnostics;
using Tokens;
using KeeperSecurity.BreachWatch;
using Authentication;
using Google.Protobuf;
using System.Security.Cryptography;
using System.Threading;
using ZeroDep;

namespace Commander
{
    internal partial class VaultContext
    {

        private const string FieldPattern = @"^([^\[\.=]+)(\.[^\[=]+)?(\[.*\])?\s*=\s*(.*)$";
        private const string LabeledFieldPattern = @"^([^\[\.]+)(\.[^\[]+)?(\[.*\])?\s*=\s*(.*)$";

        internal static bool IsPasswordFieldName(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return false;
            return string.Equals(name.Trim().TrimStart('$').Split('.')[0].Split(':')[0],
                "password", StringComparison.OrdinalIgnoreCase);
        }

        public static IEnumerable<CmdLineRecordField> ParseRecordFields(IEnumerable<string> inputs)
        {
            var rx = new Regex(FieldPattern);
            var labeledFieldRx = new Regex(LabeledFieldPattern);
            foreach (var f in inputs)
            {
                var field = f;
                var crf = new CmdLineRecordField();
                var equals = field.IndexOf('=');
                if (equals >= 0)
                {
                    var key = field.Substring(0, equals);
                    if ((KeeperNSFFieldKey.IsCustom(key) || KeeperNSFFieldKey.IsStandard(key))
                        && (key.Length == 2 || key[2] == '.' || key[2] == ':'))
                    {
                        throw new ArgumentException("Missing field type or label.");
                    }
                }
                var isKeyValuePairsField = field.StartsWith("keyValuePairs=", StringComparison.OrdinalIgnoreCase)
                    || field.StartsWith("keyValuePairs.", StringComparison.OrdinalIgnoreCase)
                    || field.StartsWith("f.keyValuePairs=", StringComparison.OrdinalIgnoreCase)
                    || field.StartsWith("f.keyValuePairs.", StringComparison.OrdinalIgnoreCase)
                    || field.StartsWith("c.keyValuePairs=", StringComparison.OrdinalIgnoreCase)
                    || field.StartsWith("c.keyValuePairs.", StringComparison.OrdinalIgnoreCase);
                var hasLabeledField = equals >= 0 && field.Substring(0, equals).IndexOf('.') >= 0;
                var match = (hasLabeledField && !isKeyValuePairsField ? labeledFieldRx : rx).Match(field);
                if (!match.Success || match.Groups.Count < 5)
                {
                    throw new ArgumentException("Invalid field parameter. Expected key=value.");
                }

                crf.FieldName = match.Groups[1].Value.Trim();
                var labelPart = match.Groups[2].Value;
                crf.FieldLabel = labelPart.Length > 0 ? labelPart.Substring(1).Trim() : string.Empty;
                crf.FieldIndex = match.Groups[3].Value.Trim('[', ']').Trim();
                crf.Value = match.Groups[4].Value.Trim();
                if (crf.Value.Length >= 2 && crf.Value.StartsWith("\"") && crf.Value.EndsWith("\""))
                {
                    crf.Value = crf.Value.Trim('"').Replace("\\\"", "\"");
                }

                if (equals >= 0 && (KeeperNSFFieldKey.IsCustom(field)
                    || KeeperNSFFieldKey.IsStandard(field)))
                {
                    crf.CustomSection = string.Equals(crf.FieldName, "c", StringComparison.OrdinalIgnoreCase);
                    var name = crf.FieldLabel;
                    if (string.IsNullOrEmpty(name) || name[0] == '.' || name[0] == ':')
                    {
                        throw new ArgumentException("Missing field type or label.");
                    }

                    var separator = NsfHelpers.FindNsfFieldSeparator(name);
                    if (separator >= 0)
                    {
                        crf.FieldName = name.Substring(0, separator);
                        crf.FieldLabel = name.Substring(separator + 1);
                        if (string.IsNullOrEmpty(crf.FieldLabel))
                        {
                            throw new ArgumentException("Missing field type or label.");
                        }
                    }
                    else if (crf.CustomSection == true
                        && !RecordTypesConstants.TryGetRecordField(name, out _))
                    {
                        crf.FieldName = "text";
                        crf.FieldLabel = name;
                    }
                    else
                    {
                        crf.FieldName = name;
                        crf.FieldLabel = crf.CustomSection == true ? string.Empty : null;
                    }
                }
                else if (equals >= 0
                         && string.Equals(crf.FieldName, "keyValuePairs", StringComparison.OrdinalIgnoreCase)
                         && !string.IsNullOrEmpty(crf.FieldLabel))
                {
                    crf.CustomSection = true;
                }

                yield return crf;
            }
        }

        /// <summary>
        /// Positional field specs plus the --key-value-pairs / --key-value-file options as "keyValuePairs" specs.
        /// </summary>
        public static IEnumerable<string> GetFieldSpecs(IEnumerable<string> fields, IEnumerable<string> keyValuePairs,
            IEnumerable<string> keyValueFiles)
        {
            var specs = new List<string>(fields ?? Enumerable.Empty<string>());
            specs.AddRange((keyValuePairs ?? Enumerable.Empty<string>()).Select(x => $"keyValuePairs={x}"));
            foreach (var file in (keyValueFiles ?? Enumerable.Empty<string>()).Where(x => !string.IsNullOrEmpty(x)))
            {
                // '=' separates NAME from FILE only when the whole argument is not an existing file
                var eq = file.IndexOf('=');
                if (eq <= 0 || File.Exists(file))
                {
                    specs.Add($"keyValuePairs=@{file}");
                }
                else
                {
                    specs.Add($"f.keyValuePairs.{file.Substring(0, eq)}=@{file.Substring(eq + 1)}");
                }
            }

            return specs;
        }

        public void AssignRecordFields(KeeperRecord record, CmdLineRecordField[] fields, bool autoMaskPairs = true)
        {
            if (record is PasswordRecord password)
            {
                foreach (var field in fields)
                {
                    switch (field.FieldName.ToLowerInvariant())
                    {
                        case "login":
                            password.Login = field.Value;
                            break;
                        case "password":
                            password.Password = field.Value;
                            break;
                        case "notes":
                            password.Notes = field.Value;
                            break;
                        case "totp":
                        case "onetimecode":
                            // "oneTimeCode" is the typed-record field name. "otp" is its
                            // field type, not a legacy-record alias, so custom field "otp"
                            // continues to be handled by the default branch.
                            password.Totp = field.Value;
                            break;
                        default:
                            password.SetCustomField(field.FieldName, field.Value);
                            break;
                    }
                }
            }
            else if (record is TypedRecord typed)
            {
                if (Vault.TryGetRecordTypeByName(typed.TypeName, out var recordType))
                {
                    VerifyTypedFields(fields, recordType);
                }

                var indexes = new Dictionary<string, int>(StringComparer.InvariantCultureIgnoreCase);
                foreach (var f in typed.Fields.Concat(typed.Custom))
                {
                    if (f.Count <= 1) continue;
                    var fullName = f.GetTypedFieldName();
                    for (var i = 1; i < f.Count; i++)
                    {
                        indexes.Add($"{fullName}[{i}]", i);
                    }
                }

                var fieldSet = fields.Where(x => !string.IsNullOrEmpty(x.Value)).ToArray();
                var fieldDelete = fields.Where(x => string.IsNullOrEmpty(x.Value)).ToArray();
                foreach (var field in fieldSet.Concat(fieldDelete))
                {
                    if (string.Equals(field.FieldName, "notes", StringComparison.InvariantCultureIgnoreCase))
                    {
                        if (string.IsNullOrEmpty(typed.Notes))
                        {
                            typed.Notes = "";
                        }
                        else
                        {
                            typed.Notes += "\n";
                        }
                        typed.Notes += field.Value;
                    }
                    else if (string.Equals(field.FieldName, "keyValuePairs", StringComparison.InvariantCultureIgnoreCase))
                    {
                        try
                        {
                            AssignKeyValuePairs(typed, field, autoMaskPairs);
                        }
                        catch (ArgumentException e)
                        {
                            Console.WriteLine($"Error: Field \"keyValuePairs\": {e.Message}");
                        }
                    }
                    else
                    {
                        var sourceFields = field.CustomSection == true ? typed.Custom
                            : field.CustomSection == false ? typed.Fields : null;
                        var found = sourceFields == null
                            ? typed.FindTypedField(field, out var typedField)
                            : sourceFields.FindTypedField(field, out typedField);
                        if (!found)
                        {
                            if (string.IsNullOrEmpty(field.Value)) continue;
                            if (field.CustomSection == false)
                            {
                                throw new ArgumentException($"Field type {field.FieldName} not found for record type {typed.TypeName}.");
                            }
                            typedField = field.CreateTypedField();
                            typed.Custom.Add(typedField);
                        }


                        if (string.IsNullOrEmpty(field.Value))
                        {
                            if (string.IsNullOrEmpty(field.FieldIndex))
                            {
                                while (typedField.Count > 0)
                                {
                                    typedField.DeleteValueAt(0);
                                }
                            }
                            else
                            {
                                var fullName = field.GetTypedFieldName();
                                var valuePath = $"{fullName}[{field.FieldIndex}]";
                                if (!indexes.TryGetValue(valuePath, out var idx))
                                {
                                    if (idx >= 0 && idx < typedField.Count)
                                    {
                                        typedField.DeleteValueAt(idx);
                                    }
                                    indexes.Remove(valuePath);
                                }
                            }
                        }
                        else
                        {
                            var idx = 0;
                            if (!string.IsNullOrEmpty(field.FieldIndex))
                            {
                                var fullName = field.GetTypedFieldName();
                                var valuePath = $"{fullName}[{field.FieldIndex}]";
                                if (!indexes.TryGetValue(valuePath, out idx))
                                {
                                    typedField.AppendValue();
                                    idx = typedField.Count - 1;
                                    indexes.Add(valuePath, idx);
                                }
                            }

                            if (typedField.Count == 0)
                            {
                                typedField.AppendValue();
                            }

                            if (typedField is TypedField<string> tfs)
                            {
                                tfs.Values[idx] = field.Value;
                            }
                            else if (typedField is TypedField<long> tfl)
                            {
                                if (!long.TryParse(field.Value, out var lv))
                                {
                                    if (DateTimeOffset.TryParse(field.Value, CultureInfo.CurrentCulture, DateTimeStyles.AssumeUniversal, out var dto))
                                    {
                                        lv = dto.ToUnixTimeMilliseconds();
                                    }
                                    else
                                    {
                                        throw new Exception($"Field \"{field.FieldName}\": invalid value \"{field.Value}\"");
                                    }
                                }
                                tfl.Values[idx] = lv;
                            }
                            else
                            {
                                if (typedField.GetValueAt(idx) is IFieldTypeSerialize typedValue)
                                {
                                    typedValue.SetValueAsString(field.Value);
                                }
                                else
                                {
                                    throw new Exception($"Field type {field.FieldName}: Value serialization is not supported.");
                                }
                            }
                        }
                    }
                }
            }
        }

        private static bool IsKeyValuePairsField(ITypedField field, bool unlabeledOnly)
        {
            return string.Equals(field.FieldName, "keyValuePairs", StringComparison.InvariantCultureIgnoreCase)
                   && (!unlabeledOnly || string.IsNullOrEmpty(field.FieldLabel));
        }

        /// <summary>
        /// Adds, replaces or removes "keyValuePairs" groups.
        /// <c>keyValuePairs=...</c> adds an unnamed standard group;
        /// <c>f.keyValuePairs.NAME=...</c> adds or replaces standard group NAME.
        /// <c>keyValuePairs.LABEL=...</c> and <c>c.keyValuePairs.LABEL=...</c> address a labeled custom field.
        /// An empty standard-field value clears the groups (or removes the named group).
        /// </summary>
        private void AssignKeyValuePairs(TypedRecord typed, CmdLineRecordField field, bool autoMaskPairs)
        {
            var isCustom = field.CustomSection == true;
            var label = field.FieldLabel ?? "";
            var groupName = isCustom || label.Length == 0 ? null : label;

            TypedField<FieldTypeKeyValuePairs> target = null;
            if (!isCustom)
            {
                target = typed.Fields.FirstOrDefault(x => IsKeyValuePairsField(x, false)) as TypedField<FieldTypeKeyValuePairs>;
            }

            if (target == null)
            {
                target = typed.Custom.FirstOrDefault(x => IsKeyValuePairsField(x, false)
                    && string.Equals(x.FieldLabel ?? "", isCustom ? label : "", StringComparison.InvariantCultureIgnoreCase))
                    as TypedField<FieldTypeKeyValuePairs>;
            }

            if (string.IsNullOrEmpty(field.Value))
            {
                if (target == null) return;
                if (groupName != null)
                {
                    target.Values.RemoveAll(x => string.Equals(x.Name, groupName, StringComparison.Ordinal));
                    RemoveKeyValuePairPasswordFields(typed, groupName, null);
                }
                else if (isCustom)
                {
                    typed.Custom.Remove(target);
                }
                else
                {
                    foreach (var existingGroup in target.Values.Where(x => !string.IsNullOrEmpty(x.Name)).ToArray())
                    {
                        RemoveKeyValuePairPasswordFields(typed, existingGroup.Name, null);
                    }

                    target.Values.Clear();
                    typed.Custom.RemoveAll(x => IsKeyValuePairsField(x, true));
                }

                return;
            }

            List<FieldTypeKeyValuePairs> groups;
            try
            {
                groups = KeyValuePairsLoader.ParseValue(field.Value, groupName);
            }
            catch (ArgumentException e)
            {
                throw new ArgumentException($"Field \"keyValuePairs\": {e.Message}");
            }

            if (groups.All(x => x.Pairs.Count == 0))
            {
                Console.WriteLine($"Warning: Field \"keyValuePairs\": no key/value pairs found in \"{field.Value}\"");
            }

            if (target == null)
            {
                target = (TypedField<FieldTypeKeyValuePairs>) new RecordTypeField("keyValuePairs", isCustom ? label : "").CreateTypedField();
                typed.Custom.Add(target);
            }

            foreach (var group in groups)
            {
                var hadInputPairs = group.Pairs.Count > 0;
                var passwordLabels = new HashSet<string>(StringComparer.InvariantCultureIgnoreCase);
                if (autoMaskPairs)
                {
                    KeyValuePairsUtils.SplitPasswordPairs(group.Pairs, out var plain, out var passwords);
                    foreach (var pair in passwords)
                    {
                        if (string.IsNullOrEmpty(pair.Value)) continue;
                        var passwordLabel = string.IsNullOrEmpty(group.Name) ? pair.Key : $"{group.Name}.{pair.Key}";
                        passwordLabels.Add(passwordLabel);
                        var passwordField = typed.Custom.FirstOrDefault(x =>
                            string.Equals(x.FieldName, "password", StringComparison.InvariantCultureIgnoreCase)
                            && string.Equals(x.FieldLabel ?? "", passwordLabel, StringComparison.InvariantCultureIgnoreCase)) as TypedField<string>;
                        if (passwordField == null)
                        {
                            passwordField = (TypedField<string>) new RecordTypeField("password", passwordLabel).CreateTypedField();
                            typed.Custom.Add(passwordField);
                        }

                        passwordField.Values.Clear();
                        passwordField.Values.Add(pair.Value);
                    }

                    group.Pairs = plain;
                }

                if (hadInputPairs && !string.IsNullOrEmpty(group.Name))
                {
                    RemoveKeyValuePairPasswordFields(typed, group.Name, passwordLabels);
                }

                if (group.Pairs.Count == 0)
                {
                    if (hadInputPairs)
                    {
                        target.Values.RemoveAll(x => string.Equals(x.Name, group.Name, StringComparison.Ordinal));
                    }

                    continue;
                }

                var existing = target.Values.FirstOrDefault(x => string.Equals(x.Name, group.Name, StringComparison.Ordinal));
                if (existing != null)
                {
                    existing.Pairs = group.Pairs;
                }
                else
                {
                    target.Values.Add(group);
                }
            }
        }

        private static void RemoveKeyValuePairPasswordFields(TypedRecord typed, string groupName,
            ISet<string> keepLabels)
        {
            if (string.IsNullOrEmpty(groupName)) return;
            var prefix = groupName + ".";
            typed.Custom.RemoveAll(field =>
                string.Equals(field.FieldName, "password", StringComparison.InvariantCultureIgnoreCase)
                && field.FieldLabel?.StartsWith(prefix, StringComparison.InvariantCultureIgnoreCase) == true
                && (keepLabels == null || !keepLabels.Contains(field.FieldLabel)));
        }

        private void VerifyTypedFields(CmdLineRecordField[] fields, RecordType recordType)
        {
            foreach (var field in fields)
            {
                if (string.Equals(field.FieldName, "notes", StringComparison.InvariantCultureIgnoreCase))
                {
                    continue;
                }

                if (string.IsNullOrEmpty(field.Value)) continue;

                if (!RecordTypesConstants.TryGetRecordField(field.FieldName, out var recordField))
                {
                    if (string.IsNullOrEmpty(field.FieldLabel))
                    {
                        field.FieldLabel = field.FieldName;
                        field.FieldName = "text";
                    }
                    else
                    {
                        throw new ArgumentException($"Record field \"{field.FieldName}\" is not supported.");
                    }
                }
                else
                {
                    field.FieldName = recordField.Name;
                }

                if (string.IsNullOrEmpty(field.FieldIndex)) continue;

                if (recordField.Multiple != RecordFieldMultiple.Always)
                {
                    throw new Exception($"Record field \"{field.FieldName}\" does not support multiple values");
                }
            }
        }

        internal bool IsRecordTypeRestricted(string recordTypeName)
        {
            if (string.IsNullOrWhiteSpace(recordTypeName)
                || string.Equals(recordTypeName, "general", StringComparison.OrdinalIgnoreCase)
                || string.Equals(recordTypeName, "legacy", StringComparison.OrdinalIgnoreCase)
                || !Vault.TryGetRecordTypeByName(recordTypeName, out var recordType))
            {
                return false;
            }

            var enforcements = Vault.Auth.AuthContext.Enforcements;
            if (enforcements == null || !enforcements.TryGetValue("restrict_record_types", out var raw)) return false;
            try
            {
                if (!(raw is string enforcement) || string.IsNullOrWhiteSpace(enforcement))
                    throw new SerializationException("Policy value is empty or is not text.");
                var policy = JsonUtils.ParseJson<RestrictedRecordTypesPolicy>(Encoding.UTF8.GetBytes(enforcement));
                if (policy == null || (policy.Standard == null && policy.Enterprise == null))
                    throw new SerializationException("Policy has no record type lists.");
                var restrictedIds = recordType.Scope == RecordTypeScope.Standard
                    ? policy.Standard
                    : recordType.Scope == RecordTypeScope.Enterprise ? policy.Enterprise : null;
                return restrictedIds?.Contains(recordType.Id) == true;
            }
            catch (Exception ex) when (ex is SerializationException || ex is ArgumentException || ex is FormatException)
            {
                Console.WriteLine($"Warning: Cannot read restrict_record_types policy ({ex.Message}); record type changes are blocked.");
                return true;
            }
        }

        internal PasswordGenerationOptions GetGeneratedPasswordPolicy(string url = null)
        {
            return CreatePasswordOptions(GetGeneratedPasswordPolicyData(url));
        }

        private static PasswordGenerationOptions CreatePasswordOptions(GeneratedPasswordComplexityPolicy policy)
        {
            if (policy == null) return null;
            var options = new PasswordGenerationOptions
            {
                Lower = PolicyCharacterCount(policy.LowerUse, policy.LowerMin),
                Upper = PolicyCharacterCount(policy.UpperUse, policy.UpperMin),
                Digit = PolicyCharacterCount(policy.DigitUse, policy.DigitMin),
                Special = PolicyCharacterCount(policy.SpecialUse, policy.SpecialMin),
                SpecialCharacters = string.IsNullOrEmpty(policy.Special) ? CryptoUtils.SpecialCharacters : policy.Special,
            };
            options.Length = Math.Max(policy.Length.GetValueOrDefault() > 0 ? policy.Length.Value : 20,
                new[] { options.Lower, options.Upper, options.Digit, options.Special }.Sum());
            return options;
        }

        private static int PolicyCharacterCount(bool? use, int? minimum)
        {
            return use == true ? Math.Max(minimum.GetValueOrDefault(1), 1) : 0;
        }

        private static int ApplyPolicyMinimum(int requested, bool? use, int? minimum)
        {
            return use == true ? Math.Max(requested, PolicyCharacterCount(use, minimum)) : requested;
        }

        internal IEnumerable<string> ValidatePasswordPolicy(IEnumerable<string> passwords, GeneratedPasswordComplexityPolicy policy = null)
        {
            policy ??= GetGeneratedPasswordPolicyData();
            if (policy == null) yield break;
            foreach (var password in passwords?.Where(x => !string.IsNullOrEmpty(x)) ?? Enumerable.Empty<string>())
            {
                if (policy.Length > 0 && password.Length < policy.Length.Value)
                    yield return $"Password must be at least {policy.Length} characters (got {password.Length}).";
                foreach (var error in CheckClass(password, policy.LowerUse, policy.LowerMin, char.IsLower, "lowercase")) yield return error;
                foreach (var error in CheckClass(password, policy.UpperUse, policy.UpperMin, char.IsUpper, "uppercase")) yield return error;
                foreach (var error in CheckClass(password, policy.DigitUse, policy.DigitMin, char.IsDigit, "digit")) yield return error;
                if (policy.SpecialUse == true)
                {
                    var specialCount = string.IsNullOrEmpty(policy.Special)
                        ? password.Count(x => !char.IsLetterOrDigit(x))
                        : password.Count(x => !char.IsLetterOrDigit(x) && policy.Special.IndexOf(x) >= 0);
                    var required = Math.Max(policy.SpecialMin.GetValueOrDefault(1), 1);
                    if (specialCount < required)
                        yield return $"Password must contain at least {required} special character(s).";
                }
                if (policy.Special != null && password.Any(x => !char.IsLetterOrDigit(x) && policy.Special.IndexOf(x) < 0))
                    yield return "Password contains a special character not allowed by policy.";
            }
        }

        private static IEnumerable<string> CheckClass(string password, bool? use, int? minimum,
            Func<char, bool> predicate, string label)
        {
            if (use != true) yield break;
            var required = Math.Max(minimum.GetValueOrDefault(1), 1);
            var count = password.Count(predicate);
            if (count < required)
                yield return $"Password must contain at least {required} {label} character(s).";
        }

        internal string GeneratePolicyPassword(PasswordGenerationOptions options, GeneratedPasswordComplexityPolicy policy = null)
        {
            if (policy == null) return CryptoUtils.GeneratePassword(options);

            options ??= CreatePasswordOptions(policy);
            var generationOptions = new PasswordGenerationOptions
            {
                Length = options.Length,
                Lower = options.Lower,
                Upper = options.Upper,
                Digit = options.Digit,
                Special = options.Special,
                SpecialCharacters = options.SpecialCharacters,
            };
            if (policy.Special != null)
            {
                var allowedSymbols = new string(policy.Special.Where(ch => !char.IsLetterOrDigit(ch)).Distinct().ToArray());
                if (policy.SpecialUse == true && allowedSymbols.Length == 0)
                    throw new InvalidOperationException("Enterprise password policy requires special characters, but its allowed set contains none.");
                if (allowedSymbols.Length > 0) generationOptions.SpecialCharacters = allowedSymbols;
                else generationOptions.Special = -1;
            }
            if (generationOptions.Lower < 0 && generationOptions.Upper < 0
                && generationOptions.Digit < 0 && generationOptions.Special < 0)
                throw new ArgumentException("Password generation rules exclude every character type.");

            string[] violations = null;
            const int maxAttempts = 100;
            for (var attempt = 0; attempt < maxAttempts; attempt++)
            {
                var password = CryptoUtils.GeneratePassword(generationOptions);
                violations = ValidatePasswordPolicy(new[] { password }, policy).ToArray();
                if (violations.Length == 0) return password;
            }

            throw new InvalidOperationException("Could not generate a password that satisfies the enterprise password policy. "
                + string.Join(" ", violations ?? Array.Empty<string>()));
        }

        internal string GeneratePolicyPassphrase(GeneratedPasswordComplexityPolicy policy, string url = null,
            int? wordCountOverride = null, string separatorOverride = null,
            bool? capitalizeOverride = null, bool? numberOverride = null)
        {
            if (policy?.PassphraseAllow == false)
            {
                Console.WriteLine("Warning: Passphrase generation is disabled by enterprise policy; generating a random password instead.");
                return GeneratePolicyPassword(GetGeneratedPasswordPolicy(url), policy);
            }

            const string supportedSeparators = "-._?! ";
            var allowed = policy?.PassphraseSeparator?.Replace('\u2423', ' ');
            var separator = !string.IsNullOrEmpty(separatorOverride) ? separatorOverride.Replace('\u2423', ' ')[0] : string.IsNullOrWhiteSpace(allowed)
                ? '-'
                : supportedSeparators.FirstOrDefault(ch => allowed.IndexOf(ch) >= 0);
            if (separator == '\0' || supportedSeparators.IndexOf(separator) < 0)
                throw new InvalidOperationException("Enterprise passphrase policy has no supported separator.");
            if (!string.IsNullOrWhiteSpace(allowed) && allowed.IndexOf(separator) < 0)
                throw new ArgumentException($"Passphrase separator '{separator}' is not allowed by enterprise policy.");
            if (separatorOverride?.Replace('\u2423', ' ').Length > 1)
                throw new ArgumentException("Passphrase separator must be one character.");

            var wordCount = Math.Max(PassphraseGenerator.MinWordCount,
                Math.Min(PassphraseGenerator.MaxWordCount, wordCountOverride ?? policy?.PassphraseLength ?? PassphraseGenerator.MinWordCount));
            if (policy?.PassphraseLength > wordCount)
                throw new ArgumentException($"Enterprise passphrase policy requires at least {policy.PassphraseLength} words.");
            if (policy?.PassphraseCapitalize == true && capitalizeOverride == false)
                throw new ArgumentException("Enterprise passphrase policy requires capitalized words.");
            if (policy?.PassphraseNumber == true && numberOverride == false)
                throw new ArgumentException("Enterprise passphrase policy requires a digit.");
            var options = new PassphraseGenerationOptions
            {
                WordCount = wordCount,
                Separator = separator.ToString(),
                UseCaps = capitalizeOverride ?? policy?.PassphraseCapitalize ?? true,
                UseDigits = false,
            };
            for (var attempt = 0; attempt < 100; attempt++)
            {
                var passphrase = PassphraseGenerator.GeneratePassphrase(options);
                if (numberOverride ?? policy?.PassphraseNumber ?? true)
                {
                    var split = passphrase.IndexOf(separator);
                    passphrase = passphrase.Insert(split, (CryptoUtils.GetRandomBytes(1)[0] % 10).ToString());
                }
                if (!ValidatePassphrasePolicy(passphrase, policy).Any()) return passphrase;
            }
            throw new InvalidOperationException("Could not generate a passphrase that satisfies the enterprise passphrase policy.");
        }

        internal static IEnumerable<string> ValidatePassphrasePolicy(string passphrase, GeneratedPasswordComplexityPolicy policy)
        {
            if (policy == null || string.IsNullOrEmpty(passphrase)) yield break;
            const string supportedSeparators = "-._?! ";
            var configured = policy.PassphraseSeparator?.Replace('\u2423', ' ');
            var allowed = string.IsNullOrWhiteSpace(configured)
                ? supportedSeparators
                : new string(supportedSeparators.Where(ch => configured.IndexOf(ch) >= 0).ToArray());
            if (allowed.Length == 0)
            {
                yield return "Passphrase policy has no supported separator.";
                yield break;
            }
            var separator = allowed.FirstOrDefault(ch => passphrase.IndexOf(ch) >= 0);
            if (separator == '\0')
            {
                yield return "Passphrase must contain an allowed separator.";
                yield break;
            }
            var words = passphrase.Split(separator);
            if (words.Any(string.IsNullOrEmpty))
            {
                yield return "Passphrase contains an empty word.";
                yield break;
            }
            var minimum = policy.PassphraseLength.GetValueOrDefault() > 0
                ? policy.PassphraseLength.Value : PassphraseGenerator.MinWordCount;
            if (words.Length < minimum) yield return $"Passphrase must contain at least {minimum} words.";
            if (words.Length > PassphraseGenerator.MaxWordCount) yield return "Passphrase has too many words.";
            var capitalize = policy.PassphraseCapitalize ?? true;
            var number = policy.PassphraseNumber ?? true;
            for (var i = 0; i < words.Length; i++)
            {
                var word = words[i].Normalize(NormalizationForm.FormC);
                var hasNumber = word.Length > 0 && word[word.Length - 1] >= '0' && word[word.Length - 1] <= '9';
                if (i == 0 && number && !hasNumber)
                {
                    yield return "First passphrase word must end with a digit.";
                    yield break;
                }
                if (i == 0 && hasNumber) word = word.Substring(0, word.Length - 1);
                if (word.Length < 3 || word.Any(ch => !char.IsLetter(ch))
                    || (capitalize && (!char.IsUpper(word[0]) || word.Skip(1).Any(ch => !char.IsLower(ch)))))
                {
                    yield return capitalize
                        ? "Each passphrase word must start with a capital letter and contain at least 3 letters."
                        : "Each passphrase word must contain at least 3 letters.";
                    yield break;
                }
            }
        }

        internal static string GetPolicyUrl(KeeperRecord record, IEnumerable<CmdLineRecordField> fields)
        {
            var fieldUrl = fields?.FirstOrDefault(f =>
                (string.Equals(f.FieldName, "url", StringComparison.OrdinalIgnoreCase)
                 || string.Equals(f.FieldName, "link", StringComparison.OrdinalIgnoreCase)
                 || string.Equals(f.FieldName, "login_url", StringComparison.OrdinalIgnoreCase))
                && !string.IsNullOrWhiteSpace(f.Value))?.Value;
            if (fieldUrl != null) return fieldUrl;
            if (record is PasswordRecord password) return password.Link;
            if (record is TypedRecord typed)
                return typed.Fields.Concat(typed.Custom).FirstOrDefault(f =>
                    string.Equals(f.FieldName, "url", StringComparison.OrdinalIgnoreCase))?.ObjectValue as string;
            return null;
        }

        internal static string GetPolicyUrl(KeeperNSFRecord record, IDictionary<string, object> fields)
        {
            if (fields != null)
            {
                foreach (var pair in fields)
                {
                    var name = pair.Key?.TrimStart('$').Split('.')[0];
                    if ((string.Equals(name, "url", StringComparison.OrdinalIgnoreCase)
                         || string.Equals(name, "link", StringComparison.OrdinalIgnoreCase)
                         || string.Equals(name, "login_url", StringComparison.OrdinalIgnoreCase))
                        && pair.Value is string url && !string.IsNullOrWhiteSpace(url)) return url;
                }
            }
            return record?.Fields?.FirstOrDefault(f => string.Equals(f.Type, "url", StringComparison.OrdinalIgnoreCase))
                ?.Value?.FirstOrDefault();
        }

        internal string GenerateFieldPassword(string specification, string url)
        {
            if (specification == null || !specification.StartsWith("$GEN", StringComparison.OrdinalIgnoreCase)
                || (specification.Length > 4 && specification[4] != ':')) return null;
            var parts = specification.Length == 4 ? Array.Empty<string>()
                : specification.Substring(5).Split(',');
            var algorithm = parts.Length == 0 || parts[0].Length == 0 ? "rand" : parts[0].Trim().ToLowerInvariant();
            var policy = GetGeneratedPasswordPolicyData(url);
            if (algorithm == "rand")
            {
                if (parts.Length != 0 && parts.Length != 1 && parts.Length != 2 && parts.Length != 6)
                    throw new ArgumentException("$GEN:rand accepts a length or five rules: Length,Upper,Lower,Digit,Special.");
                var options = CreatePasswordOptions(policy);
                if (parts.Length > 1)
                {
                    if (!int.TryParse(parts[1], out var length) || length <= 0)
                        throw new ArgumentException("$GEN:rand length must be a positive integer.");
                    if (length < 8)
                        throw new ArgumentException($"Password minimum length should be 8 characters or more (requested {length}).");
                    if (length > 99)
                        throw new ArgumentException($"Password maximum length should be 99 characters or less (requested {length}).");
                    if (parts.Length == 6)
                    {
                        var rules = new int[4];
                        for (var i = 0; i < rules.Length; i++)
                            if (!int.TryParse(parts[i + 2], out rules[i]))
                                throw new ArgumentException("$GEN:rand rules must be integers: Length,Upper,Lower,Digit,Special.");
                        options = new PasswordGenerationOptions
                        {
                            Length = Math.Max(length, options?.Length ?? 0),
                            Upper = ApplyPolicyMinimum(rules[0], policy?.UpperUse, policy?.UpperMin),
                            Lower = ApplyPolicyMinimum(rules[1], policy?.LowerUse, policy?.LowerMin),
                            Digit = ApplyPolicyMinimum(rules[2], policy?.DigitUse, policy?.DigitMin),
                            Special = ApplyPolicyMinimum(rules[3], policy?.SpecialUse, policy?.SpecialMin),
                            SpecialCharacters = options?.SpecialCharacters,
                        };
                        options.Length = Math.Max(options.Length, new[] { options.Upper, options.Lower, options.Digit, options.Special }
                            .Where(x => x > 0).Sum());
                    }
                    else
                    {
                        options ??= new PasswordGenerationOptions { Lower = 4, Upper = 4, Digit = 2, Special = -1 };
                        options.Length = Math.Max(length, options.Length > 0 && policy != null ? options.Length : 0);
                    }
                }
                return GeneratePolicyPassword(options, policy);
            }
            if (algorithm == "passphrase")
            {
                if (parts.Length > 5) throw new ArgumentException("$GEN:passphrase accepts at most four options.");
                int? count = null;
                if (parts.Length > 1 && !string.IsNullOrWhiteSpace(parts[1]))
                {
                    if (!int.TryParse(parts[1], out var parsed)) throw new ArgumentException("Invalid $GEN:passphrase word count.");
                    count = parsed;
                }
                var separator = parts.Length > 2 && parts[2].Length > 0 ? parts[2] : null;
                bool? cap = parts.Length > 3 && parts[3].Length > 0 ? ParseGenBool(parts[3]) : null;
                bool? num = parts.Length > 4 && parts[4].Length > 0 ? ParseGenBool(parts[4]) : null;
                return GeneratePolicyPassphrase(policy, url, count, separator, cap, num);
            }
            throw new ArgumentException($"Unknown $GEN algorithm '{algorithm}'. Use rand or passphrase.");
        }

        private static bool ParseGenBool(string value)
        {
            if (bool.TryParse(value, out var result)) return result;
            throw new ArgumentException($"Invalid $GEN boolean '{value}'. Use true or false.");
        }

        internal GeneratedPasswordComplexityPolicy GetGeneratedPasswordPolicyData(string url = null)
        {
            var enforcements = Vault.Auth.AuthContext.Enforcements;
            if (enforcements == null || !enforcements.TryGetValue("generated_password_complexity", out var raw)) return null;
            if (!(raw is string enforcement))
                throw new InvalidOperationException("Cannot read generated_password_complexity policy; password generation is blocked.");
            if (string.IsNullOrWhiteSpace(enforcement)) return null;
            var policies = ParseGeneratedPasswordPolicies(enforcement);
            var defaults = policies.Where(p => p.Domains == null || p.Domains.Any(d =>
                string.Equals(d?.Trim(), "_default_", StringComparison.OrdinalIgnoreCase))).ToArray();
            var defaultPolicy = defaults.Length == 0 ? null
                : defaults.Aggregate(GeneratedPasswordComplexityPolicy.MergeRoleDefaults);
            var host = NormalizePolicyHost(url);
            GeneratedPasswordComplexityPolicy domainPolicy = null;
            var longest = -1;
            if (host != null)
            {
                foreach (var policy in policies)
                {
                    foreach (var domain in policy.Domains ?? Array.Empty<string>())
                    {
                        var candidate = NormalizePolicyHost(domain);
                        if (candidate != null && candidate.Length > longest
                            && (host == candidate || host.EndsWith("." + candidate, StringComparison.Ordinal)))
                        {
                            longest = candidate.Length;
                            domainPolicy = policy;
                        }
                    }
                }
            }
            return GeneratedPasswordComplexityPolicy.Merge(defaultPolicy, domainPolicy);
        }

        private static string NormalizePolicyHost(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            value = value.Trim().TrimEnd('.');
            if (string.Equals(value, "_default_", StringComparison.OrdinalIgnoreCase)) return null;
            if (value.StartsWith("*.", StringComparison.Ordinal)) value = value.Substring(2);
            if (!Uri.TryCreate(value.Contains("://") ? value : "https://" + value, UriKind.Absolute, out var uri))
                return null;
            try { return new IdnMapping().GetAscii(uri.Host).TrimEnd('.').ToLowerInvariant(); }
            catch (ArgumentException) { return null; }
        }

        private static GeneratedPasswordComplexityPolicy[] ParseGeneratedPasswordPolicies(string enforcement)
        {
            GeneratedPasswordComplexityPolicy[] policies;
            try
            {
                var json = Encoding.UTF8.GetBytes(enforcement);
                policies = enforcement.TrimStart().StartsWith("[", StringComparison.Ordinal)
                    ? JsonUtils.ParseJson<GeneratedPasswordComplexityPolicy[]>(json)
                    : new[] { JsonUtils.ParseJson<GeneratedPasswordComplexityPolicy>(json) };
            }
            catch (SerializationException ex)
            {
                throw new InvalidOperationException($"Cannot read generated_password_complexity policy; password generation is blocked. {ex.Message}", ex);
            }
            if (policies == null || policies.Length == 0 || policies.Any(p => p == null))
                throw new InvalidOperationException("Generated password policy is empty or contains a null entry.");
            if (policies.Any(p => p.Length == null && p.LowerUse == null
                && p.UpperUse == null && p.DigitUse == null && p.SpecialUse == null
                && p.PassphraseAllow == null && p.PassphraseLength == null && p.PassphraseSeparator == null
                && p.PassphraseCapitalize == null && p.PassphraseNumber == null))
                throw new InvalidOperationException("Generated password policy has no recognized settings.");
            if (policies.Any(p => p.Length < 0 || p.LowerMin < 0 || p.UpperMin < 0
                || p.DigitMin < 0 || p.SpecialMin < 0 || p.PassphraseLength < 0))
                throw new InvalidOperationException("Generated password policy contains a negative length or character minimum.");
            return policies;
        }
    }

    [DataContract]
    internal class GeneratedPasswordComplexityPolicy
    {
        [DataMember(Name = "domains")] public string[] Domains { get; set; }
        [DataMember(Name = "length")] public int? Length { get; set; }
        [DataMember(Name = "lower-use")] public bool? LowerUse { get; set; }
        [DataMember(Name = "lower-min")] public int? LowerMin { get; set; }
        [DataMember(Name = "upper-use")] public bool? UpperUse { get; set; }
        [DataMember(Name = "upper-min")] public int? UpperMin { get; set; }
        [DataMember(Name = "digit-use")] public bool? DigitUse { get; set; }
        [DataMember(Name = "digit-min")] public int? DigitMin { get; set; }
        [DataMember(Name = "special-use")] public bool? SpecialUse { get; set; }
        [DataMember(Name = "special-min")] public int? SpecialMin { get; set; }
        [DataMember(Name = "special")] public string Special { get; set; }
        [DataMember(Name = "passphrase-allow")] public bool? PassphraseAllow { get; set; }
        [DataMember(Name = "passphrase-length")] public int? PassphraseLength { get; set; }
        [DataMember(Name = "passphrase-separator")] public string PassphraseSeparator { get; set; }
        [DataMember(Name = "passphrase-capitalize")] public bool? PassphraseCapitalize { get; set; }
        [DataMember(Name = "passphrase-number")] public bool? PassphraseNumber { get; set; }

        internal static GeneratedPasswordComplexityPolicy MergeRoleDefaults(
            GeneratedPasswordComplexityPolicy first, GeneratedPasswordComplexityPolicy second)
        {
            var lowerUse = PreferTrue(first.LowerUse, second.LowerUse);
            var upperUse = PreferTrue(first.UpperUse, second.UpperUse);
            var digitUse = PreferTrue(first.DigitUse, second.DigitUse);
            var specialUse = PreferTrue(first.SpecialUse, second.SpecialUse);
            var specials = IntersectCharacters(first.Special, second.Special);
            if (specials?.Length == 0)
            {
                if (specialUse == true)
                    throw new InvalidOperationException("Enterprise roles have no common allowed special characters.");
                specialUse = false;
            }
            return new GeneratedPasswordComplexityPolicy
            {
                Domains = first.Domains,
                Length = MaxNullable(first.Length, second.Length),
                LowerUse = lowerUse,
                LowerMin = MaxNullable(first.LowerMin, second.LowerMin),
                UpperUse = upperUse,
                UpperMin = MaxNullable(first.UpperMin, second.UpperMin),
                DigitUse = digitUse,
                DigitMin = MaxNullable(first.DigitMin, second.DigitMin),
                SpecialUse = specialUse,
                SpecialMin = MaxNullable(first.SpecialMin, second.SpecialMin),
                Special = specials,
                PassphraseAllow = first.PassphraseAllow == false || second.PassphraseAllow == false
                    ? false : first.PassphraseAllow ?? second.PassphraseAllow,
                PassphraseLength = MaxNullable(first.PassphraseLength, second.PassphraseLength),
                PassphraseCapitalize = PreferTrue(first.PassphraseCapitalize, second.PassphraseCapitalize),
                PassphraseNumber = PreferTrue(first.PassphraseNumber, second.PassphraseNumber),
                PassphraseSeparator = first.PassphraseSeparator ?? second.PassphraseSeparator,
            };
        }

        private static bool? PreferTrue(bool? first, bool? second)
        {
            return first == true || second == true ? true : first ?? second;
        }

        private static int? MaxNullable(int? first, int? second)
        {
            return first.HasValue && second.HasValue ? Math.Max(first.Value, second.Value) : first ?? second;
        }

        private static string IntersectCharacters(string first, string second)
        {
            if (first == null) return second;
            if (second == null) return first;
            return new string(first.Where(second.Contains).Distinct().ToArray());
        }

        internal static GeneratedPasswordComplexityPolicy Merge(
            GeneratedPasswordComplexityPolicy defaults, GeneratedPasswordComplexityPolicy domain)
        {
            if (domain == null) return defaults;
            if (defaults == null) return domain;
            return new GeneratedPasswordComplexityPolicy
            {
                Domains = domain.Domains,
                Length = domain.Length ?? defaults.Length,
                LowerUse = domain.LowerUse ?? defaults.LowerUse,
                LowerMin = domain.LowerMin ?? defaults.LowerMin,
                UpperUse = domain.UpperUse ?? defaults.UpperUse,
                UpperMin = domain.UpperMin ?? defaults.UpperMin,
                DigitUse = domain.DigitUse ?? defaults.DigitUse,
                DigitMin = domain.DigitMin ?? defaults.DigitMin,
                SpecialUse = domain.SpecialUse ?? defaults.SpecialUse,
                SpecialMin = domain.SpecialMin ?? defaults.SpecialMin,
                Special = domain.Special ?? defaults.Special,
                PassphraseAllow = domain.PassphraseAllow ?? defaults.PassphraseAllow,
                PassphraseLength = domain.PassphraseLength ?? defaults.PassphraseLength,
                PassphraseSeparator = domain.PassphraseSeparator ?? defaults.PassphraseSeparator,
                PassphraseCapitalize = domain.PassphraseCapitalize ?? defaults.PassphraseCapitalize,
                PassphraseNumber = domain.PassphraseNumber ?? defaults.PassphraseNumber,
            };
        }
    }

    [DataContract]
    internal class RestrictedRecordTypesPolicy
    {
        [DataMember(Name = "std")] public int[] Standard { get; set; }
        [DataMember(Name = "ent")] public int[] Enterprise { get; set; }
    }

    internal static class RecordCommandExtensions
    {
        public static Task RecordTypeInfoCommand(this VaultContext context, RecordTypeInfoOptions options)
        {
            Tabulate table;
            if (string.IsNullOrEmpty(options.Name))
            {
                if (options.ShowFields)
                {
                    table = new Tabulate(4);
                    table.AddHeader("Field Type ID", "Type", "Multiple", "Description");
                    foreach (var f in RecordTypesConstants.RecordFields)
                    {
                        table.AddRow(f.Name, f.Type?.Name,
                            f.Multiple == RecordFieldMultiple.Optional
                                ? "optional"
                                : (f.Multiple == RecordFieldMultiple.Always ? "default" : ""),
                            f.Type?.Description ?? "");
                    }
                }
                else
                {
                    table = new Tabulate(3)
                    {
                        LeftPadding = 4
                    };
                    table.SetColumnRightAlign(0, true);
                    table.AddHeader("Record Type ID", "Type Name", "Scope", "Description");
                    foreach (var rt in context.Vault.RecordTypes)
                    {
                        table.AddRow(rt.Id, rt.Name, rt.Scope.ToText(), rt.Description);
                    }

                    table.Sort(0);
                }
            }
            else
            {
                if (options.ShowFields)
                {
                    if (!RecordTypesConstants.TryGetRecordField(options.Name, out var fieldInfo))
                    {
                        Console.WriteLine($"Error - Unknown field type: {options.Name}");
                        return Task.FromResult(false);
                    }

                    table = new Tabulate(2)
                    {
                        LeftPadding = 4
                    };
                    table.SetColumnRightAlign(0, true);
                    table.AddRow("Field Type ID:", fieldInfo.Name);
                    table.AddRow("Type:", fieldInfo.Type.Name);
                    var valueType = "";
                    if (fieldInfo.Type != null)
                    {
                        if (fieldInfo.Type?.Type == typeof(string))
                        {
                            valueType = "string";
                        }
                        else if (fieldInfo.Type?.Type == typeof(long))
                        {
                            valueType = "integer";
                        }
                        else
                        {
                            valueType = "object";
                        }
                    }

                    table.AddRow("Value Type:", valueType);
                    if (fieldInfo.Type != null)
                    {
                        if (typeof(IFieldTypeSerialize).IsAssignableFrom(fieldInfo.Type.Type))
                        {
                            var elements = new List<string>();
                            var properties = fieldInfo.Type.Type.GetProperties();
                            foreach (var prop in properties)
                            {
                                var attribute = prop.GetCustomAttribute<DataMemberAttribute>(true);
                                if (attribute != null)
                                {
                                    elements.Add(attribute.Name);
                                }
                            }

                            table.AddRow("Value Elements:", string.Join(", ", elements.Select(x => $"\"{x}\"")));
                        }
                    }
                }
                else
                {
                    if (!context.Vault.TryGetRecordTypeByName(options.Name, out var recordInfo))
                    {
                        Console.WriteLine($"Error - Unknown record type: {options.Name}");
                        return Task.FromResult(false);
                    }

                    table = new Tabulate(2)
                    {
                        LeftPadding = 4
                    };
                    table.SetColumnRightAlign(0, true);
                    table.AddRow("Record Type ID:", recordInfo.Id);
                    table.AddRow("Type Name:", recordInfo.Name);
                    table.AddRow("Scope:", recordInfo.Scope.ToText());
                    table.AddRow("Description:", recordInfo.Description);
                    var fields = recordInfo.Fields
                        .Select(x =>
                            $"{x.FieldLabel ?? ""} ({(string.IsNullOrEmpty(x.FieldName) ? "text" : x.FieldName)})"
                                .Trim())
                        .ToArray();
                    for (var i = 0; i < Math.Max(fields.Length, 1); i++)
                    {
                        table.AddRow(i == 0 ? "Fields:" : "", i < fields.Length ? fields[i] : "");
                    }
                }
            }

            table.Dump();
            return Task.FromResult(true);
        }

        public static async Task AddRecordCommand(this VaultContext context, AddRecordOptions options)
        {
            if (options.SyntaxHelp)
            {
                DisplayKeyValuePairsSyntaxHelp();
                return;
            }

            if (!string.IsNullOrEmpty(options.Format)
                && !string.Equals(options.Format, "table", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(options.Format, "json", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Output format must be table or json");
            }

            if (!context.ResolvePath(options.Folder, out var node))
            {
                Console.WriteLine($"Cannot resolve folder {options.Folder}");
                return;
            }
            if (string.IsNullOrEmpty(options.Title))
            {
                Console.WriteLine($"\"Title\" parameter is missing.");
                return;
            }
            if (context.IsRecordTypeRestricted(options.RecordType))
            {
                Console.WriteLine($"Error: Record type '{options.RecordType}' is restricted by your enterprise role policy and cannot be created.");
                return;
            }
            if (options.Generate && options.GeneratePassphrase)
                throw new ArgumentException("--generate and --generate-passphrase cannot be used together.");
            var fields = VaultContext.ParseRecordFields(
                VaultContext.GetFieldSpecs(options.Fields, options.KeyValuePairs, options.KeyValueFiles)).ToArray();
            if (options.Generate || options.GeneratePassphrase)
                fields = fields.Where(x => !VaultContext.IsPasswordFieldName(x.FieldName)).ToArray();

            KeeperRecord record;
            if (string.Equals(options.RecordType, "general", StringComparison.InvariantCultureIgnoreCase) ||
                string.Equals(options.RecordType, "legacy", StringComparison.InvariantCultureIgnoreCase))
            {
                record = new PasswordRecord
                {
                    Title = options.Title
                };
            }
            else
            {
                var typedRecord = new TypedRecord(options.RecordType)
                {
                    Title = options.Title
                };

                if (context.Vault.TryGetRecordTypeByName(options.RecordType, out var rt))
                {
                    foreach (var rtf in rt.Fields)
                    {
                        try
                        {
                            var field = rtf.CreateTypedField();
                            typedRecord.Fields.Add(field);
                        }
                        catch { /* ignored */ }
                    }
                }

                record = typedRecord;
            }
            if (options.Generate)
            {
                var url = VaultContext.GetPolicyUrl(record, fields);
                var policy = context.GetGeneratedPasswordPolicyData(url);
                context.Vault.RotateRecordPassword(record, context.GetGeneratedPasswordPolicy(url),
                    generatedOptions => context.GeneratePolicyPassword(generatedOptions, policy));
            }
            else if (options.GeneratePassphrase)
            {
                var url = VaultContext.GetPolicyUrl(record, fields);
                var policy = context.GetGeneratedPasswordPolicyData(url);
                context.Vault.RotateRecordPassword(record, null,
                    _ => context.GeneratePolicyPassphrase(policy, url));
            }
            var fieldPolicyUrl = VaultContext.GetPolicyUrl(record, fields);
            foreach (var field in fields.Where(f => VaultContext.IsPasswordFieldName(f.FieldName)))
                field.Value = context.GenerateFieldPassword(field.Value, fieldPolicyUrl) ?? field.Value;
            context.AssignRecordFields(record, fields, !options.NoAutoMask);
            var createdRecord = await context.Vault.CreateRecord(record, node.FolderUid);

            if (!string.IsNullOrEmpty(options.SelfDestruct))
            {
                try
                {
                    var destructTime = ParseUtils.ParseTimePeriod(options.SelfDestruct);
                    var shareUrl = await CreateSelfDestructShare(context.Vault, createdRecord, destructTime);
                    if (string.Equals(options.Format, "json", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine(Json.Serialize(new Dictionary<string, object>
                        {
                            ["record_uid"] = createdRecord.Uid,
                            ["share_url"] = shareUrl
                        }));
                    }
                    else
                    {
                        Console.WriteLine($"Record created with self-destruct enabled ({destructTime.TotalMinutes} minutes)");
                        Console.WriteLine($"Record UID: {createdRecord.Uid}");
                        Console.WriteLine($"Share URL: {shareUrl}");
                    }

                    return;
                }
                catch (Exception ex)
                {
                    if (string.Equals(options.Format, "json", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine(Json.Serialize(new Dictionary<string, object>
                        {
                            ["status"] = "error",
                            ["record_uid"] = createdRecord.Uid,
                            ["message"] = $"Record was created, but failed to create self-destruct share: {ex.Message}"
                        }));
                    }
                    else
                    {
                        Console.WriteLine($"Record {createdRecord.Uid} was created, but failed to create self-destruct share: {ex.Message}");
                    }

                    return;
                }
            }
            else
            {
                if (string.Equals(options.Format, "json", StringComparison.OrdinalIgnoreCase))
                {
                    Console.WriteLine(Json.Serialize(new Dictionary<string, object>
                    {
                        ["record_uid"] = createdRecord.Uid
                    }));
                }
                else
                {
                    Console.WriteLine($"Record created: {createdRecord.Uid}");
                }
            }

        }

        private static void DisplayKeyValuePairsSyntaxHelp()
        {
            Console.WriteLine(@"keyValuePairs syntax (add-record and update-record):

  -k, --key-value-pairs ""KEY=VALUE; KEY2=VALUE2""
      Add key/value pairs to the default unnamed group. Separate multiple pairs with ';'.
      A JSON object can also be supplied with the $JSON:<json> prefix.

  f.keyValuePairs.NAME=""KEY=VALUE; KEY2=VALUE2""
      Add or replace the named standard-field group NAME. Other named groups are preserved.

  keyValuePairs.LABEL=""KEY=VALUE; KEY2=VALUE2""
      Set a custom key/value-pairs field labeled LABEL.

  --key-value-file [NAME=]FILE
      Load a .env, .properties, .json, .yaml, .yml, or .toml file. The file name
      is used as the group name unless NAME is provided. Repeatable.

  --no-auto-mask
      Keep password-like keys as ordinary pairs. By default, keys such as password,
      secret, and token are stored as masked password fields. To set one explicitly,
      use c.password.LABEL=VALUE.");
        }


        public static async Task UpdateRecordCommand(this VaultContext context, UpdateRecordOptions options)
        {
            KeeperNSFRecord nsfRecord = null;
            if (context.Vault.TryGetKeeperRecord(options.RecordId, out var record))
            {
            }
            else if (context.ResolvePath(options.RecordId, out var node, out var title))
            {
                foreach (var uid in node.Records)
                {
                    if (context.Vault.TryGetKeeperRecord(uid, out var classic)
                        && string.CompareOrdinal(title, classic.Title) == 0)
                    {
                        record = classic;
                        break;
                    }

                    if (context.Vault.TryGetKeeperNSFRecord(uid, out var candidate)
                        && string.CompareOrdinal(title, candidate.Title) == 0)
                    {
                        nsfRecord = candidate;
                        break;
                    }
                }
            }

            if (record == null && nsfRecord == null)
            {
                context.Vault.TryGetKeeperNSFRecord(options.RecordId, out nsfRecord);
            }

            if (record == null && nsfRecord == null)
            {
                var separator = options.RecordId.LastIndexOfAny(new[] { '/', '\\' });
                if (separator > 0
                    && context.Vault.TryResolveKeeperNSFFolderReference(
                        options.RecordId.Substring(0, separator), out var nsfFolder))
                {
                    var title = options.RecordId.Substring(separator + 1);
                    var matches = nsfFolder.Records
                        .Select(uid => context.Vault.TryGetKeeperNSFRecord(uid, out var candidate) ? candidate : null)
                        .Where(candidate => candidate != null && string.Equals(candidate.Title, title, StringComparison.OrdinalIgnoreCase))
                        .Take(2).ToList();
                    if (matches.Count == 1)
                    {
                        nsfRecord = matches[0];
                    }
                }
            }

            if (record == null && nsfRecord != null)
            {
                if (!VaultExtensions.TryConvertKeeperNSFRecordToTypedRecord(nsfRecord, out var typed))
                {
                    Console.WriteLine($"Record {nsfRecord.RecordUid} could not be loaded for edit.");
                    return;
                }

                record = typed;
            }

            if (record == null)
            {
                Console.WriteLine($"Cannot resolve record {options.RecordId}");
                return;
            }
            if (options.Generate && options.GeneratePassphrase)
                throw new ArgumentException("--generate and --generate-passphrase cannot be used together.");
            var fields = VaultContext.ParseRecordFields(
                VaultContext.GetFieldSpecs(options.Fields, options.KeyValuePairs, options.KeyValueFiles)).ToArray();
            if (options.Generate || options.GeneratePassphrase)
                fields = fields.Where(x => !VaultContext.IsPasswordFieldName(x.FieldName)).ToArray();
            if (!string.IsNullOrEmpty(options.RecordType))
            {
                var newType = options.RecordType;
                if (record is TypedRecord currentTyped
                    && string.Equals(currentTyped.TypeName, newType, StringComparison.OrdinalIgnoreCase))
                {
                    newType = null;
                }
                if (!string.IsNullOrEmpty(newType) && context.IsRecordTypeRestricted(newType))
                {
                    Console.WriteLine($"Error: Record type '{newType}' is restricted by your enterprise role policy and cannot be used.");
                    return;
                }
                if (!string.IsNullOrEmpty(newType) && record is TypedRecord typed)
                {
                    if (context.Vault.TryGetRecordTypeByName(newType, out var rt))
                    {
                        typed.TypeName = rt.Name;
                    }
                }
                else if (!string.IsNullOrEmpty(newType))
                {
                    Console.WriteLine($"{options.RecordId} is a legacy record. Record type is not supported.");
                    return;
                }
            }

            if (!string.IsNullOrEmpty(options.Title))
            {
                record.Title = options.Title;
            }

            if (options.Generate)
            {
                var url = VaultContext.GetPolicyUrl(record, fields);
                var policy = context.GetGeneratedPasswordPolicyData(url);
                context.Vault.RotateRecordPassword(record, context.GetGeneratedPasswordPolicy(url),
                    generatedOptions => context.GeneratePolicyPassword(generatedOptions, policy));
            }
            else if (options.GeneratePassphrase)
            {
                var url = VaultContext.GetPolicyUrl(record, fields);
                var policy = context.GetGeneratedPasswordPolicyData(url);
                context.Vault.RotateRecordPassword(record, null,
                    _ => context.GeneratePolicyPassphrase(policy, url));
            }
            var fieldPolicyUrl = VaultContext.GetPolicyUrl(record, fields);
            foreach (var field in fields.Where(f => VaultContext.IsPasswordFieldName(f.FieldName)))
                field.Value = context.GenerateFieldPassword(field.Value, fieldPolicyUrl) ?? field.Value;
            context.AssignRecordFields(record, fields, !options.NoAutoMask);
            await context.Vault.UpdateRecord(record);
        }

        public static async Task DownloadAttachmentCommand(this VaultContext context, DownloadAttachmentOptions options)
        {
            if (context.Vault.TryGetKeeperRecord(options.RecordName, out var record))
            {
            }
            else if (context.ResolvePath(options.RecordName, out var node, out var title))
            {
                foreach (var uid in node.Records)
                {
                    if (!context.Vault.TryGetKeeperRecord(uid, out var r)) continue;
                    if (string.CompareOrdinal(title, r.Title) != 0) continue;

                    record = r;
                    break;
                }
            }

            if (record == null)
            {
                Console.WriteLine($"Cannot resolve record {options.RecordName}");
                return;
            }

            if (string.IsNullOrEmpty(options.OutputDirectory))
            {
                options.OutputDirectory = Directory.GetCurrentDirectory();
            }
            else
            {
                var dirEntry = Directory.CreateDirectory(options.OutputDirectory);
                options.OutputDirectory = dirEntry.FullName;
            }

            var attas = context.Vault.RecordAttachments(record)
                .Where(x =>
                {
                    if (string.IsNullOrEmpty(options.FileName))
                    {
                        return true;
                    }

                    if (string.Equals(options.FileName, x.Id))
                    {
                        return true;
                    }

                    if (string.Equals(options.FileName, x.Title, StringComparison.InvariantCultureIgnoreCase))
                    {
                        return true;
                    }

                    if (string.Equals(options.FileName, x.Name, StringComparison.InvariantCultureIgnoreCase))
                    {
                        return true;
                    }

                    return false;
                }).ToArray();

            if (attas.Length > 0)
            {
                foreach (var atta in attas)
                {
                    string safePath;
                    try
                    {
                        // Prefer Title for the saved file name; fall back to Name.
                        // Shared attachment names aren't trusted — keep the file under the output folder.
                        var downloadName = !string.IsNullOrWhiteSpace(atta.Title) ? atta.Title : atta.Name;
                        safePath = PathUtils.GetSafeDownloadPath(options.OutputDirectory, downloadName);
                    }
                    catch (Exception e)
                    {
                        Console.WriteLine($"Skipping attachment: {e.Message}");
                        continue;
                    }

                    Console.Write($"Downloading {Path.GetFileName(safePath)} ...");
                    try
                    {
                        using (var stream = File.OpenWrite(safePath))
                        {
                            switch (atta)
                            {
                                case AttachmentFile af:
                                    await context.Vault.DownloadAttachmentFile(record.Uid, af, stream);
                                    break;
                                case FileRecord fr:
                                    await context.Vault.DownloadFile(fr, stream);
                                    break;
                            }
                        }

                        Console.WriteLine(" Done.");
                    }
                    catch (Exception e)
                    {
                        Console.WriteLine($"Failed: {e.Message}");
                    }
                }
            }
            else
            {
                Console.WriteLine($"Attachment not found: {(options.FileName ?? "")}");
            }
        }

        public static async Task UploadAttachmentCommand(this VaultContext context, UploadAttachmentOptions options)
        {
            if (context.Vault.TryGetKeeperRecord(options.RecordName, out var record))
            {
            }
            else if (context.ResolvePath(options.RecordName, out var node, out var title))
            {
                foreach (var uid in node.Records)
                {
                    if (!context.Vault.TryGetKeeperRecord(uid, out var r)) continue;
                    if (string.CompareOrdinal(title, r.Title) != 0) continue;

                    record = r;
                    break;
                }
            }

            if (record == null)
            {
                Console.WriteLine($"Cannot resolve record {options.RecordName}");
                return;
            }

            if (!File.Exists(options.FileName))
            {
                Console.WriteLine($"File {options.FileName} not found.");
                return;
            }

            var uploadTask = new FileAttachmentUploadTask(options.FileName);
            await context.Vault.UploadAttachment(record, uploadTask);
        }

        public static async Task DeleteAttachmentCommand(this VaultContext context, DeleteAttachmentOptions options)
        {
            if (context.Vault.TryGetKeeperRecord(options.RecordName, out var record))
            {
            }
            else if (context.ResolvePath(options.RecordName, out var node, out var title))
            {
                foreach (var uid in node.Records)
                {
                    if (!context.Vault.TryGetKeeperRecord(uid, out var r)) continue;
                    if (string.CompareOrdinal(title, r.Title) != 0) continue;

                    record = r;
                    break;
                }
            }

            if (record == null)
            {
                Console.WriteLine($"Cannot resolve record {options.RecordName}");
                return;
            }

            var attachments = context.Vault.RecordAttachments(record).ToArray();

            if (attachments.Length == 0)
            {
                Console.WriteLine("Record has no attachments.");
                return;
            }

            var notFoundFiles = new List<string>();

            foreach (var fileName in options.FileNames.Select(f => f.Trim()))
            {
                var exactIdMatch = attachments.FirstOrDefault(x => string.Equals(fileName, x.Id));
                
                if (exactIdMatch != null)
                {
                    Console.WriteLine($"Deleting attachment by ID '{fileName}':");
                    var deleteSuccess = await context.Vault.DeleteAttachment(record, exactIdMatch.Id);

                    if (deleteSuccess)
                    {
                        Console.WriteLine($"Attachment '{exactIdMatch.Name}' (ID: {exactIdMatch.Id}) deleted successfully.");
                    }
                    else
                    {
                        Console.WriteLine($"Failed to delete attachment '{exactIdMatch.Name}' (ID: {exactIdMatch.Id}).");
                    }
                    continue;
                }

                var attachmentsByName = attachments.Where(x =>
                    string.Equals(fileName, x.Title, StringComparison.InvariantCultureIgnoreCase) ||
                    string.Equals(fileName, x.Name, StringComparison.InvariantCultureIgnoreCase)
                ).ToArray();

                if (attachmentsByName.Length == 0)
                {
                    notFoundFiles.Add(fileName);
                    continue;
                }

                if (attachmentsByName.Length > 1)
                {
                    Console.WriteLine($"Multiple attachments found with name '{fileName}'. Cannot delete by name when duplicates exist.");
                    Console.WriteLine("Please specify the attachment ID to delete:");
                    foreach (var att in attachmentsByName)
                    {
                        Console.WriteLine($"  - {att.Name} (ID: {att.Id})");
                    }
                    Console.WriteLine("Use the ID in the delete command to specify which attachment to delete.");
                    continue;
                }

                var attachmentToDelete = attachmentsByName[0];
                Console.WriteLine($"Deleting attachment '{fileName}':");

                var deleteResult = await context.Vault.DeleteAttachment(record, attachmentToDelete.Id);

                if (deleteResult)
                {
                    Console.WriteLine($"Attachment '{attachmentToDelete.Name}' (ID: {attachmentToDelete.Id}) deleted successfully.");
                }
                else
                {
                    Console.WriteLine($"Failed to delete attachment '{attachmentToDelete.Name}' (ID: {attachmentToDelete.Id}).");
                }
            }

            if (notFoundFiles.Count > 0)
            {
                Console.WriteLine($"  Files not found: {string.Join(", ", notFoundFiles)}");

                // Refresh the array since there is a chance that some of the attachments are removed in earlier delete attachments call
                attachments = context.Vault.RecordAttachments(record).ToArray();
                Console.WriteLine("\nAvailable attachments:");
                
                foreach (var att in attachments)
                {
                    Console.WriteLine($"  - {att.Name} (ID: {att.Id})");
                }
            }

        }
        
        public static async Task RemoveRecordCommand(this VaultContext context, RemoveRecordOptions options)
        {
            if (string.IsNullOrEmpty(options.RecordName))
            {
                return;
            }

            var targets = new List<RecordPath>();
            if (context.Vault.TryGetKeeperRecord(options.RecordName, out var record))
            {
                var folders = Enumerable.Repeat(context.Vault.RootFolder, 1).Concat(context.Vault.Folders)
                    .Where(x => x.Records.Contains(record.Uid)).ToArray();
                if (folders.Length == 0)
                {
                    Console.WriteLine("not expected");
                    return;
                }

                var folder = folders.Length == 1
                    ? folders[0]
                    : folders.FirstOrDefault(x => x.FolderUid == context.CurrentFolder)
                      ?? folders.FirstOrDefault(x => string.IsNullOrEmpty(x.FolderUid))
                      ?? folders.FirstOrDefault(x => x.FolderType == FolderType.UserFolder)
                      ?? folders[0];

                targets.Add(new RecordPath { FolderUid = folder.FolderUid, RecordUid = record.Uid });
            }
            else
            {
                if (!context.ResolvePath(options.RecordName, out var folder, out string recordTitle))
                {
                    Console.WriteLine($"Invalid record path: {options.RecordName}");
                    return;
                }

                var sb = new StringBuilder();
                sb.Append(recordTitle);
                sb = sb.Replace("*", ".*");
                sb = sb.Replace("?", @".");
                sb = sb.Replace("#", @"[0-9]");
                sb.Insert(0, "^");
                sb.Append("$");
                var pattern = sb.ToString();

                foreach (var recordUid in folder.Records)
                {
                    if (!context.Vault.TryGetKeeperRecord(recordUid, out record)) continue;

                    var m = Regex.Match(record.Title, pattern, RegexOptions.IgnoreCase);
                    if (m.Success)
                    {
                        targets.Add(new RecordPath { FolderUid = folder.FolderUid, RecordUid = recordUid });
                    }
                }
            }

            if (targets.Count == 0)
            {
                return;
            }

            var purge = options.Purge;
            // UIDs to purge when the user picked "Delete for all shared users" at the prompt.
            // Only the shared records are purged; the other matches are just removed from the vault.
            HashSet<string> chosenPurgeUids = null;
            var removeConfirmed = false;
            if (!purge && !options.Force && !Console.IsInputRedirected)
            {
                var sharedOwned = targets
                    .Select(x => context.Vault.TryGetKeeperRecord(x.RecordUid, out var r) ? r : null)
                    .Where(x => x != null && x.Owner && x.Shared)
                    .ToArray();
                if (sharedOwned.Length > 0)
                {
                    Console.WriteLine(sharedOwned.Length == 1
                        ? $"Record \"{sharedOwned[0].Title}\" is shared with other users."
                        : $"{sharedOwned.Length} of the records are shared with other users:");
                    if (sharedOwned.Length > 1)
                    {
                        foreach (var r in sharedOwned)
                        {
                            Console.WriteLine($"  {r.Title} ({r.Uid})");
                        }
                    }

                    Console.WriteLine("  1. Remove from my vault");
                    Console.WriteLine("  2. Delete for all shared users");
                    Console.WriteLine("  3. Cancel");
                    Console.Write("Select an option (default 3): ");
                    var answer = ((await Program.GetInputManager().ReadLine()) ?? "").Trim();
                    if (answer == "2")
                    {
                        purge = true;
                        chosenPurgeUids = new HashSet<string>(sharedOwned.Select(x => x.Uid), StringComparer.Ordinal);
                    }
                    else if (answer != "1")
                    {
                        Console.WriteLine("Cancelled.");
                        return;
                    }
                    else
                    {
                        removeConfirmed = true;
                    }
                }
            }

            if (purge)
            {
                var allUids = targets.Select(x => x.RecordUid).Distinct().ToArray();

                var purgeUids = chosenPurgeUids != null
                    ? allUids.Where(x => chosenPurgeUids.Contains(x)).ToArray()
                    : allUids.Where(x => context.Vault.TryGetKeeperRecord(x, out var r) && r.Owner).ToArray();
                if (chosenPurgeUids == null)
                {
                    foreach (var uid in allUids.Except(purgeUids))
                    {
                        var title = context.Vault.TryGetKeeperRecord(uid, out var skipped) ? skipped.Title : uid;
                        Console.WriteLine(
                            $"Skipping \"{title}\" ({uid}): you are not the record owner, so it cannot be deleted for all users.");
                    }
                }

                if (purgeUids.Length == 0)
                {
                    Console.WriteLine("Nothing to delete: only the record owner can delete a record for all users.");
                    return;
                }

                // The prompt choice already was the confirmation.
                if (!options.Force && chosenPurgeUids == null &&
                    !await NsfHelpers.ConfirmAsync(
                        $"This will permanently delete {purgeUids.Length} record(s) for ALL users. Do you want to proceed? (y/N): "))
                {
                    Console.WriteLine("Cancelled.");
                    return;
                }

                var results = await context.Vault.PurgeRecords(purgeUids, true);
                var deleted = results.Count(x => x.Status == "success");
                foreach (var status in results.Where(x => x.Status != "success"))
                {
                    Console.WriteLine(string.IsNullOrEmpty(status.Message)
                        ? $"Record {status.RecordUid}: {status.Status}"
                        : status.Message);
                }

                Console.WriteLine($"{deleted} of {purgeUids.Length} record(s) permanently deleted for all users.");

                var remaining = chosenPurgeUids == null
                    ? new List<RecordPath>()
                    : targets.Where(x => !chosenPurgeUids.Contains(x.RecordUid)).ToList();
                if (remaining.Count > 0)
                {
                    await context.Vault.DeleteRecords(remaining.ToArray(), options.Force || chosenPurgeUids != null);
                }

                return;
            }

            await context.Vault.DeleteRecords(targets.ToArray(), options.Force || removeConfirmed);
        }

        public static async Task ShareRecordShareCommand(this VaultContext context, ShareRecordShareOptions options)
        {
            var record = ResolveKeeperRecord(context, options.RecordName);
            try
            {
                var shareOptions = new SharedFolderRecordOptions
                {
                    CanEdit = options.CanEdit,
                    CanShare = options.CanShare,
                    RotateOnExpiration = options.RotateOnExpiration,
                };
                if (!string.IsNullOrEmpty(options.ExpireAt))
                {
                    var formats = new[]
                    {
                        "yyyy-MM-dd HH:mm:ss",
                        "yyyy-MM-dd hh:mm:ss tt",
                        "yyyy-MM-dd h:mm:ss tt",
                        "yyyy-MM-dd",
                        "yyyy-MM-ddTHH:mm:ssZ",
                        "yyyy-MM-ddTHH:mm:sszzz"
                    };
                    shareOptions.Expiration = DateTimeOffset.ParseExact(
                        options.ExpireAt,
                        formats,
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal
                    );
                }
                else if (!string.IsNullOrEmpty(options.ExpireIn))
                {
                    var ts = ParseUtils.ParseTimePeriod(options.ExpireIn);
                    shareOptions.Expiration = DateTimeOffset.Now + ts;
                }
                await context.Vault.ShareRecordWithUser(record.Uid, options.Email, shareOptions);
                Console.WriteLine($"Successfully shared the record {record.Uid} with user {options.Email}");
            }
            catch (NoActiveShareWithUserException e)
            {
                Console.WriteLine(e.Message);
                Console.Write(
                    $"Do you want to send share invitation request to \"{e.Username}\"? (Yes/No) : ");
                var answer = await Program.GetInputManager().ReadLine();
                if (string.Equals("y", answer, StringComparison.InvariantCultureIgnoreCase))
                {
                    answer = "yes";
                }
                if (string.Equals(answer, "yes", StringComparison.InvariantCultureIgnoreCase))
                {
                    await context.Vault.SendShareInvitationRequest(e.Username);
                    Console.WriteLine($"Invitation has been sent to {e.Username}\nPlease repeat this command when your invitation is accepted.");
                }
            }
        }

        public static async Task ShareRecordCancelCommand(this VaultContext context, ShareRecordCancelOptions options)
        {
            Console.Write(
                $"Do you want to cancel all shares with user \"{options.Email}\"? (Yes/No) : ");
            var answer = await Program.GetInputManager().ReadLine();
            if (string.Compare("y", answer, StringComparison.InvariantCultureIgnoreCase) == 0)
            {
                answer = "yes";
            }

            if (string.Compare(answer, "yes", StringComparison.InvariantCultureIgnoreCase) != 0) return;
            await context.Vault.CancelSharesWithUser(options.Email);
        }

        public static async Task ShareRecordRevokeCommand(this VaultContext context, ShareRecordRevokeOptions options)
        {
            var record = ResolveKeeperRecord(context, options.RecordName);
            if (!options.Force && !await NsfHelpers.ConfirmAsync(
                    $"Are you sure you want to revoke {options.Email}'s access to record '{record.Title}'? (yes/No) "))
            {
                return;
            }

            await context.Vault.RevokeShareFromUser(record.Uid, options.Email);
        }
        public static async Task ShareRecordTransferCommand(this VaultContext context, ShareRecordTransferOptions options)
        {
            var record = ResolveKeeperRecord(context, options.RecordName);
            if (!options.Force && !await NsfHelpers.ConfirmAsync(
                    $"Are you sure you want to transfer ownership of record '{record.Title}' to {options.Email}? This action cannot be undone. (yes/No) "))
            {
                return;
            }

            await context.Vault.TransferRecordToUser(record.Uid, options.Email);
        }

        public static async Task RecordTypeAddCommand(this VaultContext context, RecordTypeAddOptions recordTypeData)
        {
            var data = recordTypeData.data;
            if (string.IsNullOrEmpty(data))
            {
                throw new Exception("\"record-type-add\" command requires data parameter");
            }
            if (data.StartsWith("@"))
            {
                data = ExtractDataFromFile(data);
            }
            var createdRecordTypeID = await context.Vault.AddRecordType(data);
            Console.WriteLine($"Created Record Type ID: {createdRecordTypeID}");
        }

        public static async Task RecordTypeUpdateCommand(this VaultContext context, RecordTypeUpdateOptions recordTypeData)
        {
            if (string.IsNullOrEmpty(recordTypeData.recordTypeId))
            {
                throw new Exception("\"record-type-update\" command requires recordTypeId parameter");
            }
            var data = recordTypeData.data;
            if (string.IsNullOrEmpty(data))
            {
                throw new Exception("\"record-type-update\" command requires data parameter");
            }
            if (data.StartsWith("@"))
            {
                data = ExtractDataFromFile(data);
            }
            var updatedRecordTypeID = await context.Vault.UpdateRecordTypeAsync(recordTypeData.recordTypeId, data);
            Console.WriteLine($"Updated Record Type ID: {updatedRecordTypeID}");
        }

        public static async Task RecordTypeDeleteCommand(this VaultContext context, RecordTypeDeleteOptions recordTypeData)
        {
            if (string.IsNullOrEmpty(recordTypeData.recordTypeId))
            {
                throw new Exception("\"record-type-delete\" command requires recordTypeId parameter");
            }

            var deletedRecordTypeID = await context.Vault.DeleteRecordTypeAsync(recordTypeData.recordTypeId);
            Console.WriteLine($"Deleted Record Type ID: {deletedRecordTypeID}");
        }

        public static async Task<List<string>> RecordTypeLoadCommand(this VaultContext context, RecordTypeLoadOptions recordTypeData)
        {
            var uploadCount = 0;
            var uploadedRecordTypeIds = new List<string>();
            var failedRecordTypeIds = new List<string>();
            var existingRecordTypeIds = new List<string>();

            var newRecordTypes = RecordTypeService.ValidateRecordTypeFile(recordTypeData.filePath);
            var existingRecordTypes = RecordTypeService.MapExistingRecordTypesToDictionary(context.Vault.RecordTypes.ToList());
            if (existingRecordTypes != null)
            {
                foreach (var recordType in newRecordTypes)
                {
                    if (existingRecordTypes.ContainsKey(recordType.RecordTypeName))
                    {
                        existingRecordTypeIds.Add(recordType.RecordTypeName);
                        continue;
                    }

                    try
                    {
                        var parsedRecord = RecordTypeService.CreateRecordTypeObject(recordType);
                        var recordTypeID = await context.Vault.AddRecordType(Encoding.UTF8.GetString(JsonUtils.DumpJson(parsedRecord)));
                        uploadCount = uploadCount + 1;
                        uploadedRecordTypeIds.Add(recordTypeID);
                    }
                    catch
                    {
                        failedRecordTypeIds.Add(recordType.RecordTypeName);
                        continue;
                    }
                }
            }
            Console.WriteLine($"Record types loaded: {uploadCount}");
            Console.WriteLine($"Existing Record Types which are skipped: {(existingRecordTypeIds.Count > 0 ? string.Join(", ", existingRecordTypeIds) : "None")}");
            Console.WriteLine($"Failed Record Types: {(failedRecordTypeIds.Count > 0 ? string.Join(", ", failedRecordTypeIds) : "None")}");
            return uploadedRecordTypeIds;
        }public static async Task DownloadRecordTypes(this VaultContext context, DownloadRecordTypeOptions options)
        {
            var source = options.GetValidatedSource();
            List<InputRecordType> customRecordTypes = new();
            var fileName = options.FileName ?? "record_types.json";
            if (source == DownloadRecordTypeOptions.SourceType.keeper)
            {
                customRecordTypes = await DownloadRecordTypesExtensions.DownloadRecordTypesFromKeeper(context.Vault, options);
            }
            if (customRecordTypes.Count > 0)
            {
                var downloadRecordTypeData = new DownloadRecordType
                {
                    RecordTypes = customRecordTypes
                };
                var serializedRecordTypes = JsonUtils.DumpJson(downloadRecordTypeData);
                try
                {
                    File.WriteAllBytes(fileName, serializedRecordTypes);
                    Console.WriteLine($"Downloaded {downloadRecordTypeData.RecordTypes.Count} record types to \"{Path.GetFullPath(fileName)}\"");
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Failed to write record types to file \"{fileName}\": {ex.Message}");
                }
            }
            else
            {
                Console.Error.WriteLine("No record types are downloaded");
            }
            await context.Vault.SyncDown();
        }

        internal class DownloadRecordTypesExtensions
        {
            public static async Task<List<InputRecordType>> DownloadRecordTypesFromKeeper(VaultOnline vault, DownloadRecordTypeOptions options)
            {
                await vault.SyncDown();
                var recordTypes = vault.RecordTypes.ToList();
                List<InputRecordType> recordTypesForDownload = new();

                foreach (var recordType in recordTypes)
                {
                    if (recordType.Scope != RecordTypeScope.Enterprise)
                    {
                        continue;
                    }
                    var custom = new InputRecordType
                    {
                        RecordTypeName = recordType.Name,
                        Description = recordType.Description,
                        Categories = null,
                    };

                    List<InputRecordTypeField> fieldsList = new();
                    bool needFileRef = options.SSHFileRef;

                    foreach (var field in recordType.Fields)
                    {
                        if (needFileRef && field.FieldName.ToString() == "keyPair")
                        {
                            needFileRef = true;
                            continue;
                        }
                        var fieldObject = new InputRecordTypeField
                        {
                            Type = field.FieldName.ToString(),
                            Label = field.FieldLabel,
                            Required = field.Required
                        };

                        fieldsList.Add(fieldObject);
                    }

                    if (needFileRef)
                    {
                        bool hasFileRef = fieldsList.Any(f => f.Type == "fileRef");
                        if (!hasFileRef)
                        {
                            fieldsList.Add(
                                new InputRecordTypeField
                                {
                                    Type = "fileRef"
                                }
                                );
                        }
                    }
                    custom.Fields = fieldsList;
                    recordTypesForDownload.Add(custom);
                }

                return recordTypesForDownload;
            }
        }

        public static async Task BreachWatchCommand(this VaultContext context, BreachWatchOptions options)
        {
            if (string.IsNullOrEmpty(options.subCommand) || string.Equals(options.subCommand, "list", StringComparison.InvariantCultureIgnoreCase))
            {
                BreachWatchList(context, options);
            }
            else if (string.Equals(options.subCommand, "scan", StringComparison.InvariantCultureIgnoreCase))
            {
                await BreachWatchScan(context, options);
            }
            else if (string.Equals(options.subCommand, "ignore", StringComparison.InvariantCultureIgnoreCase))
            {
                await BreachWatchIgnoreCommand(context, options);
            }
            else if (string.Equals(options.subCommand, "password", StringComparison.InvariantCultureIgnoreCase))
            {
                await BreachWatchPasswordCommand(context, options);
            }
            else
            {
                Console.WriteLine($"Unknown sub-command: {options.subCommand}");
                Console.WriteLine("Available commands: list, scan, password, ignore");
            }
        }

        private static void BreachWatchList(this VaultContext context, BreachWatchOptions options)
        {
            var vault = context.Vault;
            if (vault == null)
            {
                Console.WriteLine("Vault is not initialized");
                throw new VaultException("Vault not initialized");
            }
            bool ownedOnly = options.Owned;
            var recordUids = new HashSet<string>(
                vault.BreachWatchRecords()
                    .Where(x => x.Status == BWStatus.Weak || x.Status == BWStatus.Breached)
                    .Where(x => !BreachWatchIgnore.IsRecordIgnored(vault, x.RecordUid))
                    .Select(x => x.RecordUid)
            );
            var records = vault.KeeperRecords
            .Where(x =>
                recordUids.Contains(x.Uid) &&
                (!ownedOnly || x.Owner == ownedOnly)
            )
            .ToList();
            if (records.Count > 0)
            {
                var table = new Tabulate(4);
                bool showNumbered = options.Numbered;
                bool showAll = options.All;

                if (showNumbered)
                {
                    table.AddHeader("S.No", "Record UID", "Title", "Description");
                }
                else
                {
                    table.AddHeader("Record UID", "Title", "Description");
                }

                var rows = records
                    .Select((x, idx) => showNumbered
                        ? new[] { (idx + 1).ToString(), x.Uid, x.Title, x.KeeperRecordPublicInformation() }
                        : new[] { x.Uid, x.Title, x.KeeperRecordPublicInformation() });

                List<string[]> sortedRows;
                if (showNumbered)
                {
                    sortedRows = rows.OrderBy(x => int.Parse(x[0])).ToList();
                }
                else
                {
                    sortedRows = rows.OrderBy(x => x[0], StringComparer.OrdinalIgnoreCase).ToList();
                }

                int total = rows.Count();


                if (!showAll && total > 32)
                {
                    sortedRows = sortedRows.Take(30).ToList();
                }

                foreach (var row in sortedRows)
                {
                    table.AddRow(row);
                }

                table.Dump();

                if (sortedRows.Count < total)
                {
                    Console.WriteLine();
                    Console.WriteLine($"{total - sortedRows.Count} records skipped.");
                }

                if (sortedRows.Count == 0)
                {
                    Console.WriteLine("No breached records detected");
                }
            }

            var scannedRecordUids = new HashSet<string>(
                vault.BreachWatchRecords()
                    .Select(x => x.RecordUid)
            );

            var notScannedRecords = vault.KeeperRecords
                .Where(x => x.Owner && !scannedRecordUids.Contains(x.Uid))
                .Select(x => x.Uid)
                .ToList();

            bool hasPasswordsToScan = false;
            foreach (var recordUid in notScannedRecords)
            {
                vault.TryLoadKeeperRecord(recordUid, out var record);
                if (record != null)
                {
                    var password = record.ExtractPassword();
                    if (password != null && password != "")
                    {
                        hasPasswordsToScan = true;
                        break;
                    }
                }
            }
            if (hasPasswordsToScan)
            {
                Console.WriteLine("Some passwords in your vault has not been scanned.\n" +
                    "Use \"breachwatch scan\" command to scan your passwords against our database " +
                    "of breached accounts on the Dark Web.");
            }
        }

        private static async Task BreachWatchScan(this VaultContext context, BreachWatchOptions options)
        {
            var vault = context.Vault;
            if (!vault.Auth.IsBreachWatchEnabled())
            {
                Console.WriteLine("BreachWatch is not available for this account type.");
                Console.WriteLine("BreachWatch requires an Enterprise license.");
                return;
            }

            try
            {
                var recordUids = options.Arguments?.Any() == true ? options.Arguments : new List<string>();
                var scannedCount = 0;

                if (recordUids.Any())
                {
                    foreach (var recordUid in recordUids)
                    {
                        if (await ScanSingleRecord(vault, recordUid))
                        {
                            scannedCount++;
                        }
                    }
                }
                else
                {
                    var ownedRecords = vault.KeeperRecords.Where(r => r.Owner);
                    foreach (var record in ownedRecords)
                    {
                        if (await ScanSingleRecord(vault, record.Uid))
                        {
                            scannedCount++;
                        }
                    }
                }

                if (scannedCount > 0)
                {
                    Console.WriteLine($"Successfully scanned and updated {scannedCount} record(s).");
                    Console.WriteLine("Use \"breachwatch list\" to view updated results.");
                }
                else
                {
                    Console.WriteLine("No records found to scan or all eligible records have already been scanned.");
                }
            }
            catch (BreachWatchException ex)
            {
                Console.WriteLine($"BreachWatch scan error: {ex.Message}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error scanning records: {ex.Message}");
            }
        }

        private static async Task<bool> ScanSingleRecord(VaultOnline vault, string recordUid)
        {
            try
            {
                if (!vault.TryGetKeeperRecord(recordUid, out var record))
                {
                    return false;
                }

                var password = ExtractPasswordFromRecord(record);
                if (string.IsNullOrEmpty(password))
                {
                    return false;
                }

                var recordKey = record.RecordKey;
                if (recordKey == null)
                {
                    return false;
                }

                var result = await vault.ScanAndStoreRecordStatusAsync(recordUid, recordKey, password);
                if (result != null)
                {
                    Console.WriteLine($"Scanned record {recordUid}: {result.Status}");
                    return true;
                }

                return false;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error scanning record {recordUid}: {ex.Message}");
                return false;
            }
        }

        private static string ExtractPasswordFromRecord(KeeperRecord record)
        {
            switch (record)
            {
                case PasswordRecord passwordRecord:
                    return passwordRecord.Password;
                case TypedRecord typed:
                    var passwordField = typed.Fields.FirstOrDefault(x => x.FieldName == "password");
                    if (passwordField is TypedField<string> stringField && stringField.Count > 0)
                    {
                        return stringField.Values.FirstOrDefault();
                    }
                    break;
                case FileRecord:
                    return null;
            }
            return null;
        }

        private static async Task BreachWatchIgnoreCommand(this VaultContext context, BreachWatchOptions options)
        {
            var vault = context.Vault;
            if (!vault.Auth.IsBreachWatchEnabled())
            {
                Console.WriteLine("BreachWatch is not available for this account type.");
                Console.WriteLine("BreachWatch requires an Enterprise license.");
                return;
            }

            if (options.Arguments?.Any() != true)
            {
                Console.WriteLine("Record UID is required for 'ignore' command.");
                Console.WriteLine("Usage: breachwatch ignore <record_uid>");
                return;
            }

            try
            {
                foreach (var recordUid in options.Arguments)
                {
                    await BreachWatchIgnore.IgnoreRecord(vault, recordUid);
                    Console.WriteLine($"Record (UID: {recordUid}) has been ignored.");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error ignoring record(s): {ex.Message}");
            }
        }

        private static async Task BreachWatchPasswordCommand(this VaultContext context, BreachWatchOptions options)
        {
            var vault = context.Vault;
            if (!vault.Auth.IsBreachWatchEnabled())
            {
                Console.WriteLine("BreachWatch is not available for this account type.");
                Console.WriteLine("BreachWatch requires an Enterprise license.");
                return;
            }

            var passwords = new List<string>();
            bool echoPassword = true;

            if (options.Arguments != null && options.Arguments.Any())
            {
                passwords.AddRange(options.Arguments);
            }
            else
            {
                echoPassword = false;
                Console.Write("Password to Check: ");
                var password = await Program.GetInputManager().ReadLine(new ReadLineParameters { IsSecured = true });
                if (string.IsNullOrEmpty(password))
                {
                    return;
                }
                passwords.Add(password);
            }

            try
            {
                await KeeperSecurity.BreachWatch.BreachWatch.InitializeBreachWatch(vault.Auth);

                if (KeeperSecurity.BreachWatch.BreachWatch.PasswordToken.Length == 0)
                {
                    return;
                }
                Console.WriteLine($"Scanning {passwords.Count} password(s)...");
                var passwordEntries = passwords.Select(p => (Password: p, Euid: (byte[]) null));
                var results = await KeeperSecurity.BreachWatch.BreachWatch.ScanPasswordsAsync(passwordEntries, default);
                var euids = new List<byte[]>();

                foreach (var result in results)
                {
                    var password = result.Password;
                    var status = result.Status;

                    if (status.Euid != null && !status.Euid.IsEmpty)
                    {
                        euids.Add(status.Euid.ToByteArray());
                    }

                    var displayPassword = echoPassword ? password : new string('*', password.Length);
                    var statusText = status.BreachDetected ? "WEAK" : "GOOD";

                    Console.WriteLine($"{displayPassword,16}: {statusText}");
                }

                if (euids.Count > 0)
                {
                    await KeeperSecurity.BreachWatch.BreachWatch.DeleteEuids(euids);
                }
            }
            catch (BreachWatchException ex) when (ex.Message.Contains("Invalid payload"))
            {
                Console.WriteLine($"BreachWatch Invalid Payload Error: {ex.Message}");
                Console.WriteLine();
                Console.WriteLine("Attempting to re-initialize BreachWatch tokens...");

                try
                {
                    await KeeperSecurity.BreachWatch.BreachWatch.ReInitializeBreachWatch(vault.Auth);
                    Console.WriteLine("BreachWatch tokens re-initialized. Please try the command again.");
                }
                catch (Exception reinitEx)
                {
                    Console.WriteLine($"Failed to re-initialize BreachWatch tokens: {reinitEx.Message}");
                    Console.WriteLine("This may indicate an account permissions issue or temporary server problem.");
                }
            }
            catch (BreachWatchException ex)
            {
                Console.WriteLine($"BreachWatch error: {ex.Message}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error scanning passwords: {ex.Message}");
                if (ex.InnerException != null)
                {
                    Console.WriteLine($"Inner error: {ex.InnerException.Message}");
                }
            }
        }

        private static async Task<string> CreateSelfDestructShare(VaultOnline vault, KeeperRecord record, TimeSpan expireIn)
        {
            if (record is not TypedRecord tr)
            {
                throw new VaultException($"Record Uid \"{record.Uid}\" / Title \"{record.Title}\" should be typed record.");
            }

            var clientKey = CryptoUtils.GenerateEncryptionKey();
            using var hmac = new HMACSHA512(clientKey);
            var clientId = hmac.ComputeHash(Encoding.UTF8.GetBytes("KEEPER_SECRETS_MANAGER_CLIENT_ID"));

            var rq = new AddExternalShareRequest
            {
                RecordUid = ByteString.CopyFrom(tr.Uid.Base64UrlDecode()),
                ClientId = ByteString.CopyFrom(clientId),
                EncryptedRecordKey = ByteString.CopyFrom(CryptoUtils.EncryptAesV2(tr.RecordKey, clientKey)),
                AccessExpireOn = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + (long) expireIn.TotalMilliseconds,
                IsSelfDestruct = true
            };

            await vault.Auth.ExecuteAuthRest("vault/external_share_add", rq);

            var builder = new UriBuilder(vault.Auth.Endpoint.Server)
            {
                Path = "/vault/share",
                Scheme = "https",
                Port = -1,
                Fragment = clientKey.Base64UrlEncode(),
            };
            return builder.ToString();
        }

        internal class RecordTypeService
        {
            public static List<InputRecordType> ValidateRecordTypeFile(string filePath)
            {
                if (string.IsNullOrWhiteSpace(filePath))
                    throw new ArgumentException("File path is required.");

                if (!filePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException("Record type file must be a JSON file.");

                string content;
                try
                {
                    content = File.ReadAllText(filePath);
                }
                catch (FileNotFoundException)
                {
                    throw new ArgumentException($"Record type file not found: {filePath}");
                }

                Dictionary<string, List<InputRecordType>> root = JsonUtils.ParseJson<Dictionary<string, List<InputRecordType>>>(Encoding.UTF8.GetBytes(content));

                List<InputRecordType> recordTypes;
                if (!root.TryGetValue("record_types", out recordTypes))
                {
                    throw new ArgumentException("Missing 'record_types' array in the file.");
                }

                return recordTypes;
            }

            public static Dictionary<string, RecordType> MapExistingRecordTypesToDictionary(List<RecordType> recordTypes)
            {
                {
                    if (recordTypes == null || recordTypes.Count == 0)
                        return new Dictionary<string, RecordType>();

                    return recordTypes.ToDictionary(rt => rt.Name.ToString(), rt => rt);
                }
            }

            public static CustomRecordType CreateRecordTypeObject(InputRecordType inputRecordType)
            {
                if (inputRecordType == null)
                    throw new ArgumentException("Input record type cannot be null.");

                var fields = inputRecordType.Fields.Select(f => new Dictionary<string, string>
                {
                    { "$type", f.Type },
                    { "label", f.Label ?? string.Empty },
                    { "required", f.Required?.ToString() ?? "false" }
                }).ToList();

                var add_fields = new List<RecordTypeField>();
                foreach (var field in fields)
                {
                    var fieldObject = new RecordTypeField { Ref = field.ContainsKey("$type") ? field["$type"] : null };
                    if (field.TryGetValue("required", out var requiredValue) && bool.TryParse(requiredValue, out var isRequired) && isRequired)
                    {
                        fieldObject.Required = isRequired;
                    }
                    add_fields.Add(fieldObject);
                }

                return new CustomRecordType
                {
                    Id = inputRecordType.RecordTypeName,
                    Description = inputRecordType.Description,
                    Categories = inputRecordType.Categories,
                    Fields = add_fields.ToArray()
                };
            }

        }

        [DataContract]
        internal class RecordTypeField
        {
            [DataMember(Name = "$ref", EmitDefaultValue = false)]
            public string Ref { get; set; }

            [DataMember(Name = "label", EmitDefaultValue = false)]
            public string Label { get; set; }

            [DataMember(Name = "required", EmitDefaultValue = false)]
            public bool? Required { get; set; }
        }

        [DataContract]
        internal class CustomRecordType
        {
            [DataMember(Name = "$id", EmitDefaultValue = false)]
            public string Id { get; set; }

            [DataMember(Name = "description", EmitDefaultValue = false)]
            public string Description { get; set; }

            [DataMember(Name = "categories", EmitDefaultValue = false)]
            public string[] Categories { get; set; }

            [DataMember(Name = "fields", EmitDefaultValue = false)]
            public RecordTypeField[] Fields { get; set; }
        }

        [DataContract]
        internal class InputRecordType
        {
            [DataMember(Name = "record_type_name", EmitDefaultValue = false)]
            internal string RecordTypeName { get; set; }

            [DataMember(Name = "description", EmitDefaultValue = false)]
            public string Description { get; set; }

            [DataMember(Name = "categories", EmitDefaultValue = false)]
            public string[] Categories { get; set; }

            [DataMember(Name = "fields", EmitDefaultValue = false)]
            public List<InputRecordTypeField> Fields { get; set; }
        }

        [DataContract]
        internal class InputRecordTypeField
        {
            [DataMember(Name = "$type", IsRequired = true)]
            public string Type { get; set; }

            [DataMember(Name = "label", EmitDefaultValue = false)]
            public string Label { get; set; }

            [DataMember(Name = "required", EmitDefaultValue = false)]
            public bool? Required { get; set; }
        }

        [DataContract]
        internal class DownloadRecordType
        {
            [DataMember(Name = "record_types", IsRequired = true)]
            public List<InputRecordType> RecordTypes { get; set; }
        }

        private static string ExtractDataFromFile(string filePath)
        {
            var path = filePath.Substring(1).Trim('"', '(', ')', '\'');

            try
            {
                path = Path.GetFullPath(path);
            }
            catch (Exception error)
            {
                Console.Error.WriteLine($"Error reading the file at path: {error}");
            }

            if (!File.Exists(path))
            {
                throw new FileNotFoundException($"File not found: {path}");
            }

            return File.ReadAllText(path);
        }

        private static KeeperRecord ResolveKeeperRecord(VaultContext context, string recordName)
        {
            if (string.IsNullOrEmpty(recordName))
            {
                throw new CommandError("Record parameter cannot be empty");
            }

            if (context.Vault.TryGetKeeperRecord(recordName, out var record))
            {
            }
            else if (context.ResolvePath(recordName, out var node, out var title))
            {
                foreach (var uid in node.Records)
                {
                    if (!context.Vault.TryGetKeeperRecord(uid, out var r)) continue;
                    if (string.CompareOrdinal(title, r.Title) != 0) continue;

                    record = r;
                    break;
                }
            }

            if (record == null)
            {
                throw new CommandError($"Cannot resolve record \"{recordName}\"");
            }
            return record;
        }
    }

    class RecordTypeInfoOptions
    {
        [Option('f', "field", Required = false, HelpText = "Show field. ")]
        public bool ShowFields { get; set; }

        [Value(0, Required = false, HelpText = "record or field type name")]
        public string Name { get; set; }
    }

    /// <summary>
    /// Common key/value-pair input options for classic and NSF record add/update commands.
    /// </summary>
    abstract class KeyValuePairsOptions
    {
        [Option('k', "key-value-pairs", Required = false, HelpText = "propertyFile key/value pairs: \"KEY=VALUE; KEY2=VALUE2\" or $JSON:<json>. Repeatable.")]
        public IEnumerable<string> KeyValuePairs { get; set; }

        [Option("key-value-file", Required = false, HelpText = "load a .env, .properties, .json, .yaml, .yml or .toml file as a group named NAME (default: file name): [NAME=]FILE. Repeatable.")]
        public IEnumerable<string> KeyValueFiles { get; set; }

        [Option("no-auto-mask", Required = false, Default = false, HelpText = "keep password-like keys as plain key/value pairs instead of masked password fields.")]
        public bool NoAutoMask { get; set; }
    }

    class AddRecordOptions : KeyValuePairsOptions
    {
        [Option("syntax-help", Required = false, Default = false, HelpText = "Show keyValuePairs field syntax")]
        public bool SyntaxHelp { get; set; }

        [Option("folder", Required = false, HelpText = "folder")]
        public string Folder { get; set; }

        [Option('t', "type", Required = false, Default = "login", HelpText = "record type (default: login).")]
        public string RecordType { get; set; }

        [Option("title", Required = false, HelpText = "record title.")]
        public string Title { get; set; }

        [Option('g', "generate", Required = false, Default = false, HelpText = "generate random password")]
        public bool Generate { get; set; }

        [Option("generate-passphrase", Required = false, Default = false, HelpText = "generate a passphrase")]
        public bool GeneratePassphrase { get; set; }

        [Option("self-destruct", Required = false, Default = null, HelpText = "Time period record share URL is valid. The record will be deleted in your vault in 5 minutes since open. Format: <NUMBER>[m|mi|h|d|mo|y] (e.g., 5m, 2h, 1d). \n Note: 1 month = 30 days and 1year= 365 days ")]
        public string SelfDestruct { get; set; }

        [Option('f', "format", Required = false, Default = "table", HelpText = "output format: table or json")]
        public string Format { get; set; }

        [Value(0, Required = false, MetaName = "Record fields", HelpText = "Record fields")]
        public IEnumerable<string> Fields { get; set; }
    }

    class UpdateRecordOptions : KeyValuePairsOptions
    {
        [Option("title", Required = false, HelpText = "title")]
        public string Title { get; set; }

        [Option('t', "type", Required = false, HelpText = "record type. typed records only.")]
        public string RecordType { get; set; }

        [Option('g', "generate", Required = false, Default = false, HelpText = "generate random password")]
        public bool Generate { get; set; }

        [Option("generate-passphrase", Required = false, Default = false, HelpText = "generate a passphrase")]
        public bool GeneratePassphrase { get; set; }

        [Value(0, Required = true, MetaName = "record", HelpText = "Classic or Keeper Drive record path or UID")]
        public string RecordId { get; set; }

        [Value(1, Required = false, MetaName = "Record fields", HelpText = "Record fields")]
        public IEnumerable<string> Fields { get; set; }
    }

    class DownloadAttachmentOptions
    {
        [Option('o', "output-dir", Required = false, Default = null, HelpText = "Output directory")]
        public string OutputDirectory { get; set; }

        [Option('f', "file", Required = false, Default = null, HelpText = "Attachment UID, name, or title")]
        public string FileName { get; set; }


        [Value(0, Required = true, MetaName = "record path or uid", HelpText = "Keeper Record")]
        public string RecordName { get; set; }
    }

    class UploadAttachmentOptions
    {
        [Option('f', "file", Required = true, Default = null, HelpText = "File path")]
        public string FileName { get; set; }


        [Value(0, Required = true, MetaName = "record path or uid", HelpText = "Keeper Record")]
        public string RecordName { get; set; }
    }

    class DeleteAttachmentOptions
    {
        [Value(0, Required = true, MetaName = "record path or uid", HelpText = "Keeper Record")]
        public string RecordName { get; set; }

        [Option('f', "file", Required = true, Separator = ',', HelpText = "Attachment filename(s) to delete. Can be used multiple times to delete multiple filenames.")]
        public IEnumerable<string> FileNames { get; set; }
    }
    
    class RemoveRecordOptions : VaultForceOptions
    {
        [Value(0, Required = true, MetaName = "record title, uid, or pattern", HelpText = "remove records")]
        public string RecordName { get; set; }

        [Option("purge", Required = false, HelpText = "permanently delete the record for ALL users (default: remove only from your vault)")]
        public bool Purge { get; set; }
    }

    [Verb("cancel", HelpText = "Cancels all shares with a user")]
    class ShareRecordCancelOptions
    {
        [Value(0, Required = true, MetaName = "email", HelpText = "peer account email")]
        public string Email { get; set; }
    }

    [Verb("revoke", HelpText = "Revokes a record share")]
    class ShareRecordRevokeOptions : VaultForceOptions
    {
        [Option('e', "email", Required = true, HelpText = "peer account email")]
        public string Email { get; set; }

        [Value(0, Required = true, MetaName = "record", HelpText = "record path or UID")]
        public string RecordName { get; set; }
    }

    [Verb("transfer", HelpText = "Transfer a record / change record ownership")]
    class ShareRecordTransferOptions : VaultForceOptions
    {
        [Option('e', "email", Required = true, HelpText = "peer account email")]
        public string Email { get; set; }

        [Value(0, Required = true, MetaName = "record", HelpText = "record path or UID")]
        public string RecordName { get; set; }
    }


    [Verb("share", HelpText = "Share a record with a user")]
    class ShareRecordShareOptions
    {
        [Option('s', "share", Required = false, Default = null, HelpText = "can re-share record")]
        public bool? CanShare { get; set; }

        [Option('w', "write", Required = false, Default = null, HelpText = "can modify record")]
        public bool? CanEdit { get; set; }

        [Option("expire-at", Required = false, Default = null, HelpText = "expire share at ISO time: YYYY-MM-DD HH:mm:SS")]
        public string ExpireAt { get; set; }

        [Option("expire-in", Required = false, Default = null, HelpText = "expire share in period: [N]mi|h|d|mo|y")]
        public string ExpireIn { get; set; }

        [Option("rotate-on-expiration", Required = false, Default = false,
            HelpText = "Rotate the password when the share access expires. " +
                       "Requires a future expiration and a pamUser record with rotation configured.")]
        public bool RotateOnExpiration { get; set; }

        [Option('e', "email", Required = true, HelpText = "peer account email")]
        public string Email { get; set; }

        [Value(0, Required = true, MetaName = "record", HelpText = "record path or UID")]
        public string RecordName { get; set; }
    }


    class ShareRecordOptions
    {
        [Option('a', "action", Required = false, Default = "share", HelpText = "user share action: \'share\' (default), \'revoke\', \'transfer\', \'cancel\'")]
        public string Action { get; set; }

        [Option('s', "share", Required = false, Default = null, HelpText = "can re-share record")]
        public bool? CanShare { get; set; }

        [Option('w', "write", Required = false, Default = null, HelpText = "can modify record")]
        public bool? CanEdit { get; set; }

        [Option("expire-at", Required = false, Default = null, HelpText = "expire share at time")]
        public string ExpireAt { get; set; }

        [Option("expire-in", Required = false, Default = null, HelpText = "expire share in period")]
        public string ExpireIn { get; set; }

        [Option('e', "email", Required = true, HelpText = "peer account email")]
        public string Email { get; set; }
        [Value(0, Required = false, MetaName = "record", HelpText = "record path or UID")]
        public string RecordName { get; set; }
    }

    class CmdLineRecordField : IRecordTypeField
    {
        public string FieldName { get; set; }
        public string FieldLabel { get; set; }
        public string FieldIndex { get; set; }
        public string Value { get; set; }
        public bool? CustomSection { get; set; }
    }

    class RecordTypeAddOptions
    {
        [Value(0, Required = true, Default = false, HelpText = "Adds a new record type with given data. Needs a Serialized JSON string. example- record-type-add {\"$id\":\"myCustomType_dotnet_test6\",\"description\":\"My custom record\",\"categories\":[\"note\"],\"fields\":[{\"$ref\":\"login\"},{\"$ref\":\"password\"}]} ")]
        public string data { get; set; }
    }

    class RecordTypeUpdateOptions
    {
        [Value(0, Required = true, Default = false, HelpText = "RecordTypeId of record type to be updated")]
        public string recordTypeId { get; set; }
        [Value(1, Required = true, Default = false, HelpText = "update a new record type with given data. Needs a Serialized JSON string. example- record-type-update <record_type_id> {\"$id\":\"myCustomType_dotnet_test\",\"description\":\"My custom record\",\"categories\":[\"note\"],\"fields\":[{\"$ref\":\"login\"}]} ")]
        public string data { get; set; }
    }

    class RecordTypeDeleteOptions
    {
        [Value(0, Required = true, Default = false, HelpText = "RecordTypeId of record type to be deleted")]
        public string recordTypeId { get; set; }
    }

    class RecordTypeLoadOptions
    {
        [Value(0, Required = true, Default = false, HelpText = "File path to load record type from")]
        public string filePath { get; set; }
    }

    class DownloadRecordTypeOptions
    {
        [Value(0, Required = true, Default = false, HelpText = "Source to download record types from. Currently supported sources are: \"keeper\"")]
        public string Source { get; set; }

        [Option("file-name", Required = false, Default = null, HelpText = "file-name to store the downloaded record types in. default is record-types.json")]
        public string FileName { get; set; }

        [Option("ssh-key-as-file", Required = false, Default = false, HelpText = "Prefer store SSH keys as file attachments rather than fields on a record")]
        public bool SSHFileRef { get; set; }

        public enum SourceType
        {
            keeper
        }

        public SourceType GetValidatedSource()
        {
            if (Enum.TryParse<SourceType>(Source, ignoreCase: true, out var parsed))
            {
                return parsed;
            }
            throw new ArgumentException($"Unsupported source type: {Source}. Supported sources are: {string.Join(", ", Enum.GetNames(typeof(SourceType)))}");
        }
    }

    class BreachWatchOptions
    {
        [Value(0, Required = false, Default = "list", HelpText = "BreachWatch Command. Supported commands are: 'list', 'scan', 'password', 'ignore'")]
        public string subCommand { get; set; }

        [Option("all", Required = false, Default = false, HelpText = "if all breachwatch records are to be shown")]
        public bool All { get; set; }

        [Option("owned", Required = false, Default = false, HelpText = "if only owned breachwatch records are to be shown")]
        public bool Owned { get; set; }

        [Option("numbered", Required = false, Default = false, HelpText = "if records are to be shown as numbered list")]
        public bool Numbered { get; set; }

        [Value(1, Required = false, HelpText = "Arguments for the command (record UIDs for scan/ignore, passwords for password command)")]
        public IEnumerable<string> Arguments { get; set; }
    }


}
