using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using KeeperSecurity.Utils;

namespace KeeperSecurity.Vault
{
    /// <summary>Identifies sensitive Keeper field types and custom field names for display masking.</summary>
    public static class RecordSecurity
    {
        public const string MaskedValue = "********";

        private static readonly HashSet<string> SensitiveFieldTypes = new(StringComparer.OrdinalIgnoreCase)
        {
            "password", "secret", "secret2", "pin", "pinCode", "pin_code", "token", "key",
            "apiKey", "api_key", "privateKey", "private_key", "passphrase", "passkey",
            "otp", "totp", "oneTimeCode", "keyPair", "licenseNumber"
        };

        public static bool IsSensitive(ITypedField field) =>
            field != null && IsSensitive(field.FieldName, field.FieldLabel);

        public static bool IsSensitive(KeeperNSFField field) =>
            field != null && IsSensitive(field.Type, field.Label);

        public static bool IsSensitive(string fieldTypeOrName, string label) =>
            IsSensitive(fieldTypeOrName) || IsSensitive(label);

        public static bool IsSensitive(string fieldTypeOrName) =>
            fieldTypeOrName != null && SensitiveFieldTypes.Contains(fieldTypeOrName);

        public static bool IsPassword(ITypedField field) =>
            field != null && (IsPassword(field.FieldName, field.FieldLabel) || ContainsPasswordPair(field));

        /// <summary>
        /// Identifies a key-value field. All values are sensitive regardless of key names so history and diff views mask the entire field.
        /// </summary>
        public static bool IsKeyValuePairs(ITypedField field) =>
            field is TypedField<FieldTypeKeyValuePairs>
            || string.Equals(field?.FieldName, "keyValuePairs", StringComparison.OrdinalIgnoreCase);

        /// <summary>True when a key/value-pairs field contains a non-empty password-like pair.</summary>
        public static bool ContainsPasswordPair(ITypedField field) =>
            field is TypedField<FieldTypeKeyValuePairs> pairs
            && pairs.Values?.Any(group => group?.Pairs?.Any(pair =>
                KeyValuePairsUtils.IsPasswordKey(pair?.Key) && !string.IsNullOrEmpty(pair.Value)) == true) == true;

        public static bool IsPassword(string fieldTypeOrName, string label = null) =>
            string.Equals(fieldTypeOrName, "password", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(label, "password", StringComparison.OrdinalIgnoreCase);

        public static string Mask(string value, bool unmask) =>
            unmask || string.IsNullOrEmpty(value) ? value : MaskedValue;

        public static bool HasPassword(KeeperRecord record)
        {
            if (record is PasswordRecord password)
            {
                return !string.IsNullOrEmpty(password.Password) ||
                    (password.Custom ?? Enumerable.Empty<CustomField>()).Any(x =>
                        IsPassword(x.Name) && !string.IsNullOrEmpty(x.Value));
            }

            if (record is TypedRecord typed)
            {
                return (typed.Fields ?? Enumerable.Empty<ITypedField>())
                    .Concat(typed.Custom ?? Enumerable.Empty<ITypedField>())
                    .Where(IsPassword)
                    .SelectMany(x => x.GetTypedFieldValues())
                    .Any(x => !string.IsNullOrEmpty(x));
            }

            return false;
        }

        public static bool HasPassword(KeeperNSFRecord record) => record?.Fields?.Any(field =>
            (IsPassword(field.Type, field.Label) || ContainsPasswordPair(field)) &&
            field.Value?.Any(value => !string.IsNullOrEmpty(value)) == true) == true;

        private static bool ContainsPasswordPair(KeeperNSFField field)
        {
            if (field == null || !string.Equals(field.Type, "keyValuePairs", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            foreach (var value in field.Value ?? Array.Empty<string>())
            {
                if (string.IsNullOrEmpty(value)) continue;
                try
                {
                    var group = JsonUtils.ParseJson<FieldTypeKeyValuePairs>(Encoding.UTF8.GetBytes(value));
                    if (group?.Pairs?.Any(pair =>
                            KeyValuePairsUtils.IsPasswordKey(pair?.Key) && !string.IsNullOrEmpty(pair.Value)) == true)
                    {
                        return true;
                    }
                }
                catch (System.Runtime.Serialization.SerializationException)
                {
                    // Ignore malformed cached values; the record rendering path handles those as raw data.
                }
            }

            return false;
        }
    }
}
