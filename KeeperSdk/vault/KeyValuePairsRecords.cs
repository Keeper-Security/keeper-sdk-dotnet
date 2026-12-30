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

        private static bool IsPropertyFile(TypedRecord record) => KeyValuePairsUtils.IsPropertyFileType(record.TypeName);

        /// <summary>
        /// Gives a propertyFile record its standard "keyValuePairs" field holding at least one group, as the Keeper
        /// Vault does on save. An unlabeled field that only sits in <see cref="TypedRecord.Custom"/> (after a record
        /// type change) moves to <see cref="TypedRecord.Fields"/>. Other record types are not changed.
        /// </summary>
        /// <returns>The field, or <c>null</c> for a record that is not a propertyFile.</returns>
        public static TypedField<FieldTypeKeyValuePairs> EnsureKeyValuePairsField(this TypedRecord record)
        {
            if (record == null || !IsPropertyFile(record)) return null;

            var field = record.Fields.FirstOrDefault(x => IsKeyValuePairsField(x, false)) as TypedField<FieldTypeKeyValuePairs>;
            if (field == null)
            {
                field = record.Custom.FirstOrDefault(x => IsKeyValuePairsField(x, true)) as TypedField<FieldTypeKeyValuePairs>;
                if (field != null)
                {
                    record.Custom.Remove(field);
                }
                else
                {
                    field = (TypedField<FieldTypeKeyValuePairs>) new RecordTypeField("keyValuePairs", "").CreateTypedField();
                }

                record.Fields.Insert(0, field);
            }

            if (field.Values.Count == 0)
            {
                field.Values.Add(KeyValuePairsUtils.NewGroup(null));
            }

            return field;
        }

        /// <summary>A propertyFile always holds at least one group: an emptied field keeps one empty group (same id).</summary>
        private static void KeepOneGroup(TypedRecord record, TypedField<FieldTypeKeyValuePairs> field, string previousFirstId)
        {
            if (field == null || field.Values.Count > 0 || !IsPropertyFile(record) || record.Custom.Contains(field)) return;
            field.Values.Add(KeyValuePairsUtils.NewGroup(null, "", previousFirstId));
        }

        /// <summary>
        /// Adds, replaces or removes "keyValuePairs" groups of a typed record.
        /// <list type="bullet">
        /// <item>Standard field, empty <paramref name="label"/>: sets the first group (a propertyFile always has one).</item>
        /// <item>Standard field, <paramref name="label"/> = group id or unique group name: replaces that group (its id never
        /// changes); an unknown name adds a new group. An ambiguous name is an error that lists the ids.</item>
        /// <item><paramref name="isCustom"/>: uses the custom field labeled <paramref name="label"/>.</item>
        /// </list>
        /// A JSON group that carries an <c>id</c> replaces the group with that id. An empty <paramref name="value"/> clears
        /// the groups (a propertyFile keeps one empty group) or removes the selected group / custom field.
        /// </summary>
        /// <param name="record">Typed record.</param>
        /// <param name="label">Group id or name (standard field) or custom field label.</param>
        /// <param name="isCustom">Target a custom field.</param>
        /// <param name="value"><c>@file</c> or <c>$JSON:json</c>; any other text is an error.</param>
        /// <param name="autoMaskPairs">Opt-in: move password-type pairs (DB_PASSWORD, apiKey ...) into separate password custom fields. Off by default: a property file keeps every variable in its group, as the Keeper Vault does.</param>
        /// <returns><c>false</c> when the value contains no key/value pairs.</returns>
        /// <exception cref="ArgumentException">The record is not a property file, the value cannot be parsed, or a group name is ambiguous.</exception>
        public static bool AssignKeyValuePairs(this TypedRecord record, string label, bool isCustom, string value,
            bool autoMaskPairs = false)
        {
            if (!IsPropertyFile(record))
            {
                throw new ArgumentException(
                    $"Field \"keyValuePairs\" holds property file variables and is only supported on \"{KeyValuePairsUtils.PropertyFileRecordType}\" records.");
            }

            label ??= "";

            TypedField<FieldTypeKeyValuePairs> target = null;
            if (!isCustom)
            {
                target = record.EnsureKeyValuePairsField();
            }

            target ??= record.Custom.FirstOrDefault(x => IsKeyValuePairsField(x, false)
                    && string.Equals(x.FieldLabel ?? "", isCustom ? label : "", StringComparison.InvariantCultureIgnoreCase))
                as TypedField<FieldTypeKeyValuePairs>;

            var previousFirstId = target?.Values.FirstOrDefault()?.Id;

            // The label of a standard field selects a group by id or unique name.
            FieldTypeKeyValuePairs selected = null;
            if (!isCustom && label.Length > 0 && target != null)
            {
                var index = KeyValuePairsUtils.FindGroupIndex(target.Values, label);
                if (index >= 0) selected = target.Values[index];
            }

            var groupName = isCustom || label.Length == 0 ? null : (selected?.Name ?? label);

            if (string.IsNullOrEmpty(value))
            {
                if (target == null) return true;
                if (selected != null)
                {
                    if (autoMaskPairs) RemovePasswordFields(record, selected.Name, null);
                    target.Values.Remove(selected);
                }
                else if (!isCustom && label.Length > 0)
                {
                    // no such group: nothing to remove
                }
                else if (isCustom)
                {
                    record.Custom.Remove(target);
                }
                else
                {
                    foreach (var existingGroup in target.Values.Where(x => !string.IsNullOrEmpty(x.Name)).ToArray())
                    {
                        if (autoMaskPairs) RemovePasswordFields(record, existingGroup.Name, null);
                    }

                    target.Values.Clear();
                    record.Custom.RemoveAll(x => IsKeyValuePairsField(x, true));
                }

                KeepOneGroup(record, target, selected != null ? null : previousFirstId);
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

                // Identity: an explicit id, then the selected group, then a unique name, then (single unnamed group) the first.
                var matchedById = !string.IsNullOrEmpty(group.Id)
                                  && target.Values.Any(x => string.Equals(x.Id, group.Id, StringComparison.Ordinal));
                FieldTypeKeyValuePairs existing = null;
                if (matchedById)
                {
                    existing = target.Values.First(x => string.Equals(x.Id, group.Id, StringComparison.Ordinal));
                }
                else if (selected != null && groups.Count == 1)
                {
                    existing = selected;
                }
                else
                {
                    var index = KeyValuePairsUtils.FindExistingGroup(target.Values, group, groups.Count == 1 && !isCustom);
                    if (index >= 0) existing = target.Values[index];
                }

                // Only replace password fields created and managed by auto-mask.
                if (autoMaskPairs && hadInputPairs && !string.IsNullOrEmpty(existing?.Name ?? group.Name))
                {
                    RemovePasswordFields(record, existing?.Name ?? group.Name, passwordLabels);
                }

                if (group.Pairs.Count == 0)
                {
                    if (hadInputPairs && existing != null)
                    {
                        target.Values.Remove(existing);
                    }

                    continue;
                }

                if (existing != null)
                {
                    existing.Pairs = group.Pairs;
                    if (matchedById) existing.Name = group.Name;
                }
                else if (target.Values.Count == 1 && IsPropertyFile(record) && !isCustom
                         && target.Values[0].Pairs.Count == 0 && string.IsNullOrEmpty(target.Values[0].Name))
                {
                    // the empty default group of a new property file takes the first group that is added
                    target.Values[0].Name = group.Name;
                    target.Values[0].Pairs = group.Pairs;
                }
                else
                {
                    target.Values.Add(group);
                }
            }

            KeepOneGroup(record, target, previousFirstId);
            return hasPairs;
        }
    }
}
