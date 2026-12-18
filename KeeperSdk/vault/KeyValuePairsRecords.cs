using System;
using System.Collections.Generic;
using System.Linq;

namespace KeeperSecurity.Vault
{
    /// <summary>
    /// Extensions to edit "keyValuePairs" fields (propertyFile record type) of a typed record.
    /// </summary>
    public static class KeyValuePairsRecordExtensions
    {
        private static bool IsKeyValuePairsField(ITypedField field, bool unlabeledOnly)
        {
            return string.Equals(field.FieldName, "keyValuePairs", StringComparison.InvariantCultureIgnoreCase)
                   && (!unlabeledOnly || string.IsNullOrEmpty(field.FieldLabel));
        }

        private static void RemovePasswordFields(TypedRecord record, string groupName, ISet<string> keepLabels)
        {
            if (string.IsNullOrEmpty(groupName)) return;
            var prefix = groupName + ".";
            record.Custom.RemoveAll(field =>
                string.Equals(field.FieldName, "password", StringComparison.InvariantCultureIgnoreCase)
                && field.FieldLabel?.StartsWith(prefix, StringComparison.InvariantCultureIgnoreCase) == true
                && (keepLabels == null || !keepLabels.Contains(field.FieldLabel)));
        }

        /// <summary>
        /// Adds, replaces or removes "keyValuePairs" groups of a typed record.
        /// <list type="bullet">
        /// <item>Standard field, empty <paramref name="label"/>: adds an unnamed group.</item>
        /// <item>Standard field, <paramref name="label"/> = NAME: adds or replaces group NAME, other groups are preserved.</item>
        /// <item><paramref name="isCustom"/>: uses the custom field labeled <paramref name="label"/>.</item>
        /// </list>
        /// An empty <paramref name="value"/> clears the groups (or removes the named group / custom field).
        /// </summary>
        /// <param name="record">Typed record.</param>
        /// <param name="label">Group name (standard field) or custom field label.</param>
        /// <param name="isCustom">Target a custom field.</param>
        /// <param name="value"><c>@file</c>, <c>$JSON:json</c> or inline <c>KEY=VALUE; KEY2=VALUE2</c>.</param>
        /// <param name="autoMaskPairs">Move password-type pairs (DB_PASSWORD, apiKey ...) into separate password custom fields.</param>
        /// <returns><c>false</c> when the value contains no key/value pairs.</returns>
        /// <exception cref="ArgumentException">The value cannot be parsed.</exception>
        public static bool AssignKeyValuePairs(this TypedRecord record, string label, bool isCustom, string value,
            bool autoMaskPairs = true)
        {
            label ??= "";
            var groupName = isCustom || label.Length == 0 ? null : label;

            TypedField<FieldTypeKeyValuePairs> target = null;
            if (!isCustom)
            {
                target = record.Fields.FirstOrDefault(x => IsKeyValuePairsField(x, false)) as TypedField<FieldTypeKeyValuePairs>;
            }

            target ??= record.Custom.FirstOrDefault(x => IsKeyValuePairsField(x, false)
                    && string.Equals(x.FieldLabel ?? "", isCustom ? label : "", StringComparison.InvariantCultureIgnoreCase))
                as TypedField<FieldTypeKeyValuePairs>;

            if (string.IsNullOrEmpty(value))
            {
                if (target == null) return true;
                if (groupName != null)
                {
                    target.Values.RemoveAll(x => string.Equals(x.Name, groupName, StringComparison.Ordinal));
                    RemovePasswordFields(record, groupName, null);
                }
                else if (isCustom)
                {
                    record.Custom.Remove(target);
                }
                else
                {
                    foreach (var existingGroup in target.Values.Where(x => !string.IsNullOrEmpty(x.Name)).ToArray())
                    {
                        RemovePasswordFields(record, existingGroup.Name, null);
                    }

                    target.Values.Clear();
                    record.Custom.RemoveAll(x => IsKeyValuePairsField(x, true));
                }

                return true;
            }

            List<FieldTypeKeyValuePairs> groups;
            try
            {
                groups = KeyValuePairsLoader.ParseValue(value, groupName);
            }
            catch (ArgumentException e)
            {
                throw new ArgumentException($"Field \"keyValuePairs\": {e.Message}", e);
            }

            var hasPairs = groups.Any(x => x.Pairs.Count > 0);
            if (target == null)
            {
                target = (TypedField<FieldTypeKeyValuePairs>) new RecordTypeField("keyValuePairs", isCustom ? label : "").CreateTypedField();
                record.Custom.Add(target);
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
                        var passwordField = record.Custom.FirstOrDefault(x =>
                            string.Equals(x.FieldName, "password", StringComparison.InvariantCultureIgnoreCase)
                            && string.Equals(x.FieldLabel ?? "", passwordLabel, StringComparison.InvariantCultureIgnoreCase)) as TypedField<string>;
                        if (passwordField == null)
                        {
                            passwordField = (TypedField<string>) new RecordTypeField("password", passwordLabel).CreateTypedField();
                            record.Custom.Add(passwordField);
                        }

                        passwordField.Values.Clear();
                        passwordField.Values.Add(pair.Value);
                    }

                    group.Pairs = plain;
                }

                if (hadInputPairs && !string.IsNullOrEmpty(group.Name))
                {
                    RemovePasswordFields(record, group.Name, passwordLabels);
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

            return hasPairs;
        }
    }
}
