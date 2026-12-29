using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Cli;
using Enterprise;
using Folder.V3.Remove;
using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Utils;
using KeeperSecurity.Vault;
using Record.V3.Details;
using ZeroDep;
using GetShareObjectsRequest = Records.GetShareObjectsRequest;
using GetShareObjectsResponse = Records.GetShareObjectsResponse;

namespace Commander
{
    internal static class NsfHelpers
    {
        internal const int LabelWidth = 21;
        internal const int FolderLabelWidth = 25;
        internal const string KdRootFolderUid = "AAAAAAAAAAAAAAAAAPmtNA";
        internal const string GenerateFieldValueToken = "$GEN";

        private static readonly Dictionary<int, string> AccessRoleLabels = new Dictionary<int, string>
        {
            { 0, "contributor" },
            { 1, "contributor" },
            { 2, "viewer" },
            { 3, "share-manager" },
            { 4, "content-manager" },
            { 5, "content-share-manager" },
            { 6, "full-manager" },
            { 7, "unresolved" },
        };

        private static readonly Dictionary<int, string> AccessTypeLabels = new Dictionary<int, string>
        {
            { 0, "AT_UNKNOWN" },
            { 1, "AT_OWNER" },
            { 2, "AT_USER" },
            { 3, "AT_TEAM" },
            { 4, "AT_ENTERPRISE" },
            { 5, "AT_FOLDER" },
            { 6, "AT_APPLICATION" },
        };

        private static readonly Dictionary<string, string> FieldLabels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "name", "File Name" },
            { "url", "URL" },
            { "otp", "OTP" },
            { "login", "Login" },
            { "password", "Password" },
            { "host", "Host" },
            { "notes", "Notes" },
            { "phone", "Phone" },
            { "address", "Address" },
        };

        private static Dictionary<string, string> _shareObjectsCache;
        private static Dictionary<string, string> _shareObjectsTeamCache;
        private static string _shareObjectsCacheAccountUid;

        internal static string GetAccessRoleLabel(int roleType)
        {
            return AccessRoleLabels.TryGetValue(roleType, out var label) ? label : "unknown";
        }

        internal static (string Type, string Title) GetRecordTypeAndTitle(KeeperNSFRecord record)
        {
            string recordType;
            if (!string.IsNullOrEmpty(record?.Type))
            {
                recordType = record.Type;
            }
            else if (record?.Version == 4)
            {
                recordType = "file";
            }
            else if (record?.Version == 5)
            {
                recordType = "application";
            }
            else
            {
                recordType = "Unknown";
            }

            var title = record?.Title ?? "";
            return (recordType, title);
        }

        /// <summary>
        /// Resolves an NSF folder by UID or exact name. Throws <see cref="AmbiguousFolderException"/>
        /// when the name matches more than one folder. Thin wrapper over the SDK's strict resolver.
        /// </summary>
        internal static FolderNode ResolveNsfFolderByUidOrName(VaultOnline vault, string uidOrName)
        {
            return vault.ResolveKeeperNSFFolderStrict(uidOrName);
        }

        /// <summary>
        /// Same as <see cref="ResolveNsfFolderByUidOrName"/>, but also accepts "", "/" or "root" to mean the Keeper NSF root.
        /// </summary>
        internal static FolderNode ResolveNsfFolderOrRootByUidOrName(VaultOnline vault, string uidOrName)
        {
            return vault.ResolveKeeperNSFFolderOrRootStrict(uidOrName);
        }

        internal static FolderNode ResolveNsfFolderReference(VaultOnline vault, string reference)
        {
            if (vault.TryResolveKeeperNSFFolderReference(reference, out var folder)) return folder;
            if (!string.IsNullOrWhiteSpace(reference) && reference.IndexOfAny(new[] { '/', '\\' }) < 0)
                return vault.ResolveKeeperNSFFolderStrict(reference);
            return null;
        }

        internal static IReadOnlyList<string> GetNsfRecordUidsInFolder(VaultOnline vault, string folderUid, bool recursive)
        {
            var folders = new HashSet<string>(StringComparer.Ordinal) { folderUid };
            if (recursive)
            {
                bool changed;
                do
                {
                    changed = false;
                    foreach (var child in vault.KeeperNSFFolderNodes)
                        if (folders.Contains(child.ParentUid)) changed |= folders.Add(child.FolderUid);
                } while (changed);
            }
            return vault.Storage.KdFolderRecords.GetAllLinks()
                .Where(link => folders.Contains(link.FolderUid)).Select(link => link.RecordUid).Distinct().ToList();
        }

        /// <summary>
        /// Resolves an NSF record by UID or exact title. Throws <see cref="AmbiguousNsfRecordException"/>
        /// when the title matches more than one record. Thin wrapper over the SDK's strict resolver.
        /// </summary>
        internal static KeeperNSFRecord ResolveNsfRecordByUidOrTitle(VaultOnline vault, string uidOrTitle)
        {
            return vault.ResolveKeeperNSFRecordStrict(uidOrTitle);
        }

        internal static (KeeperNSFRecord Record, FolderNode Folder) ResolveNsfObject(VaultOnline vault, string uid, string name)
        {
            if (!string.IsNullOrEmpty(uid))
            {
                if (vault.TryGetKeeperNSFFolder(uid, out var folder))
                {
                    return (null, folder);
                }

                if (vault.TryGetKeeperNSFRecord(uid, out var record))
                {
                    return (record, null);
                }

                return (null, null);
            }

            if (!string.IsNullOrEmpty(name))
            {
                var folderMatch = ResolveNsfFolderByUidOrName(vault, name);
                if (folderMatch != null)
                {
                    return (null, folderMatch);
                }

                var recordMatch = ResolveNsfRecordByUidOrTitle(vault, name);
                if (recordMatch != null)
                {
                    return (recordMatch, null);
                }

                var partialFolderMatches = vault.KeeperNSFFolderNodes
                    .Where(f => f.Name != null && f.Name.IndexOf(name, StringComparison.OrdinalIgnoreCase) >= 0)
                    .ToList();
                if (partialFolderMatches.Count > 1)
                {
                    throw new AmbiguousFolderException(name, partialFolderMatches, "Nested Shared Folders");
                }
                if (partialFolderMatches.Count == 1)
                {
                    return (null, partialFolderMatches[0]);
                }

                var partialRecordMatches = vault.KeeperNSFRecordEntries
                    .Where(r => r.Title != null && r.Title.IndexOf(name, StringComparison.OrdinalIgnoreCase) >= 0)
                    .ToList();
                if (partialRecordMatches.Count > 1)
                {
                    throw new AmbiguousNsfRecordException(name, partialRecordMatches);
                }
                if (partialRecordMatches.Count == 1)
                {
                    return (partialRecordMatches[0], null);
                }
            }

            return (null, null);
        }

        internal static Dictionary<string, FolderNode> GetFolderNodeMap(VaultOnline vault)
        {
            return vault.KeeperNSFFolderNodes
                .Where(n => n?.FolderUid != null)
                .ToDictionary(n => n.FolderUid, n => n, StringComparer.Ordinal);
        }

        internal static string GetFolderPath(VaultOnline vault, string folderUid, Dictionary<string, FolderNode> folderMap = null)
        {
            return KeeperNSFFolderConversionHelpers.GetKeeperNSFFolderPath(vault, folderUid, folderMap);
        }

        internal static string ResolveFolderParentUid(string rawParent, Dictionary<string, FolderNode> folderMap)
        {
            if (string.IsNullOrEmpty(rawParent)
                || rawParent == KdRootFolderUid
                || folderMap == null
                || !folderMap.ContainsKey(rawParent))
            {
                return null;
            }

            return rawParent;
        }

        internal static string FormatNsfFolderPath(string path)
        {
            if (string.IsNullOrEmpty(path) || path == "/")
            {
                return "/";
            }

            return path.TrimStart('/');
        }

        internal static string GetAccessTypeLabel(int accessType)
        {
            return AccessTypeLabels.TryGetValue(accessType, out var label) ? label : "AT_UNKNOWN";
        }

        internal static bool IsFolderOwner(string accessTypeUid, string username, string ownerAccountUid, string ownerUsername)
        {
            if (!string.IsNullOrEmpty(ownerAccountUid) && accessTypeUid == ownerAccountUid)
            {
                return true;
            }

            return !string.IsNullOrEmpty(ownerUsername)
                   && !string.IsNullOrEmpty(username)
                   && string.Equals(username, ownerUsername, StringComparison.OrdinalIgnoreCase);
        }

        internal static string GetFieldLabel(string fieldType)
        {
            if (FieldLabels.TryGetValue(fieldType, out var label))
            {
                return label;
            }

            return string.IsNullOrWhiteSpace(fieldType)
                ? fieldType
                : CultureInfo.CurrentCulture.TextInfo.ToTitleCase(fieldType.ToLower());
        }

        internal static Dictionary<string, object> ParseFieldSpecs(IEnumerable<string> fieldSpecs, bool generatePassword,
            out int parsedCount, bool autoMaskPairs = false)
        {
            var fieldDict = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            parsedCount = 0;

            if (fieldSpecs != null)
            {
                foreach (var spec in fieldSpecs)
                {
                    if (string.IsNullOrWhiteSpace(spec))
                    {
                        continue;
                    }

                    var eqIdx = spec.IndexOf('=');
                    if (eqIdx <= 0)
                    {
                        Console.WriteLine("Warning: Skipping invalid field. Expected format: key=value");
                        continue;
                    }

                    var key = spec.Substring(0, eqIdx).Trim();
                    var val = spec.Substring(eqIdx + 1).Trim();
                    if (string.IsNullOrEmpty(key))
                    {
                        continue;
                    }

                    if (!KeeperNSFFieldKey.IsCustom(key) && !KeeperNSFFieldKey.IsStandard(key)
                        && key.StartsWith("keyValuePairs.", StringComparison.OrdinalIgnoreCase))
                    {
                        key = "c." + key;
                    }

                    var fieldType = GetNsfFieldType(key);
                    // An empty value removes a custom password field (c.password.<label>=); the standard password stays required.
                    KeeperNSFFieldKey.Split(key, out _, out var passwordFieldLabel, out var passwordIsCustom, out _);
                    if (string.Equals(fieldType, "password", StringComparison.OrdinalIgnoreCase)
                        && string.IsNullOrEmpty(val)
                        && !(passwordIsCustom && !string.IsNullOrEmpty(passwordFieldLabel)))
                    {
                        throw new ArgumentException($"Password value cannot be empty. Use --generate or password={GenerateFieldValueToken}.");
                    }

                    if (generatePassword && IsPasswordGenerationToken(key, val))
                    {
                        throw new ArgumentException($"Do not combine --generate with password={GenerateFieldValueToken}.");
                    }
                    if (string.Equals(fieldType, "keyValuePairs", StringComparison.OrdinalIgnoreCase))
                    {
                        KeeperNSFFieldKey.Split(key, out _, out var fieldLabel, out var isCustom, out var isStandard);
                        if (string.IsNullOrEmpty(val))
                        {
                            var emptyKey = isCustom || isStandard ? key : "f.keyValuePairs";
                            fieldDict[emptyKey] = "";
                        }
                        else
                        {
                            var groupName = isStandard && !string.IsNullOrEmpty(fieldLabel) ? fieldLabel : null;
                            var groups = KeyValuePairsLoader.ParseValue(val, groupName);
                            var hadPairs = groups.Any(x => x.Pairs.Count > 0);
                            var outputGroups = new List<object>();
                            foreach (var group in groups)
                            {
                                var groupHadPairs = group.Pairs.Count > 0;
                                if (autoMaskPairs)
                                {
                                    KeyValuePairsUtils.SplitPasswordPairs(group.Pairs, out var plain, out var passwords);
                                    foreach (var pair in passwords)
                                    {
                                        if (string.IsNullOrEmpty(pair.Value)) continue;
                                        var passwordLabel = string.IsNullOrEmpty(group.Name)
                                            ? pair.Key
                                            : $"{group.Name}.{pair.Key}";
                                        fieldDict[$"c.password.{passwordLabel}"] = pair.Value;
                                    }

                                    group.Pairs = plain;
                                }

                                if (group.Pairs.Count > 0 || autoMaskPairs && groupHadPairs)
                                {
                                    outputGroups.Add(group);
                                }
                            }

                            if (!hadPairs)
                            {
                                Console.WriteLine($"Warning: Field \"keyValuePairs\": no key/value pairs found in \"{val}\"");
                            }

                            if (outputGroups.Count > 0)
                            {
                                var outputKey = isCustom ? key : "f.keyValuePairs";
                                if (fieldDict.TryGetValue(outputKey, out var previous) && previous is object[] previousGroups)
                                {
                                    fieldDict[outputKey] = previousGroups.Concat(outputGroups).ToArray();
                                }
                                else
                                {
                                    fieldDict[outputKey] = outputGroups.ToArray();
                                }
                            }
                        }
                    }
                    else
                    {
                        fieldDict[key] = ResolveFieldValue(key, val);
                    }

                    parsedCount++;
                }
            }

            return fieldDict.Count > 0 ? fieldDict : null;
        }

        /// <summary>
        /// Index of the group an update replaces: the same id, otherwise a unique name (or an id given as the name),
        /// otherwise the first group for a single unnamed update. -1 means the update is a new group.
        /// </summary>
        private static int FindExistingGroup(IList<FieldTypeKeyValuePairs> groups, FieldTypeKeyValuePairs update,
            bool singleUpdate)
        {
            if (!string.IsNullOrEmpty(update.Id))
            {
                for (var i = 0; i < groups.Count; i++)
                {
                    if (string.Equals(groups[i].Id, update.Id, StringComparison.Ordinal)) return i;
                }
            }

            if (!string.IsNullOrEmpty(update.Name)) return KeyValuePairsUtils.FindGroupIndex(groups, update.Name);
            return singleUpdate && groups.Count > 0 ? 0 : -1;
        }

        /// <summary>The update keeps the replaced group's id (and its name unless the update was matched by its own id).</summary>
        private static void AdoptExistingGroup(FieldTypeKeyValuePairs existing, FieldTypeKeyValuePairs update)
        {
            if (!string.Equals(existing.Id, update.Id, StringComparison.Ordinal))
            {
                update.Name = existing.Name;
                update.Id = existing.Id;
            }
        }

        internal static void MergeNsfKeyValuePairs(KeeperNSFRecord record, IDictionary<string, object> fields)
        {
            if (record?.Fields == null || fields == null) return;

            var keyValueFields = fields.Keys.ToArray()
                .Select(key =>
                {
                    KeeperNSFFieldKey.Split(key, out var fieldType, out var label, out var isCustom, out var isStandard);
                    return (Key: key, FieldType: fieldType, Label: label, IsCustom: isCustom, IsStandard: isStandard);
                })
                .Where(x => string.Equals(x.FieldType, "keyValuePairs", StringComparison.OrdinalIgnoreCase))
                .ToArray();

            var standardFields = keyValueFields.Where(x => x.IsStandard).ToArray();
            if (standardFields.Length > 0)
            {
                // NSF stores named groups inside the standard keyValuePairs field's group values;
                // the field itself normally has no label.
                var existingField = record.Fields.FirstOrDefault(x =>
                    string.Equals(x.Type, "keyValuePairs", StringComparison.OrdinalIgnoreCase)
                    && !x.IsCustom
                    && string.IsNullOrEmpty(x.Label));
                existingField ??= record.Fields.FirstOrDefault(x =>
                    string.Equals(x.Type, "keyValuePairs", StringComparison.OrdinalIgnoreCase) && !x.IsCustom);

                var currentGroups = existingField?.Value?
                    .Where(x => !string.IsNullOrEmpty(x))
                    .Select(x => JsonUtils.ParseJson<FieldTypeKeyValuePairs>(Encoding.UTF8.GetBytes(x)))
                    .Where(x => x != null)
                    .ToList() ?? new List<FieldTypeKeyValuePairs>();

                var affectedGroupNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string firstGroupId = currentGroups.FirstOrDefault()?.Id;
                foreach (var entry in standardFields.Where(x => fields[x.Key] is object[]))
                {
                    var updates = ((object[])fields[entry.Key]).OfType<FieldTypeKeyValuePairs>().ToArray();
                    foreach (var update in updates)
                    {
                        var existingIndex = FindExistingGroup(currentGroups, update, updates.Length == 1);
                        affectedGroupNames.Add(existingIndex >= 0 ? currentGroups[existingIndex].Name ?? "" : update.Name ?? "");
                        if (existingIndex >= 0)
                        {
                            AdoptExistingGroup(currentGroups[existingIndex], update);
                            if (update.Pairs?.Count > 0)
                            {
                                currentGroups[existingIndex] = update;
                            }
                            else
                            {
                                currentGroups.RemoveAt(existingIndex);
                            }
                        }
                        else if (update.Pairs?.Count > 0)
                        {
                            currentGroups.Add(update);
                        }
                    }
                }

                var clearAll = standardFields.Any(x =>
                    string.IsNullOrEmpty(x.Label) && fields[x.Key] is string value && value.Length == 0);
                if (clearAll)
                {
                    firstGroupId = currentGroups.FirstOrDefault()?.Id;
                    foreach (var group in currentGroups)
                    {
                        affectedGroupNames.Add(group.Name ?? "");
                    }

                    currentGroups.Clear();
                }
                else
                {
                    foreach (var entry in standardFields.Where(x =>
                                 !string.IsNullOrEmpty(x.Label)
                                 && fields[x.Key] is string value
                                 && value.Length == 0))
                    {
                        var removeIndex = KeyValuePairsUtils.FindGroupIndex(currentGroups, entry.Label);
                        if (removeIndex < 0) continue;
                        affectedGroupNames.Add(currentGroups[removeIndex].Name ?? "");
                        currentGroups.RemoveAt(removeIndex);
                    }
                }

                foreach (var groupName in affectedGroupNames.Where(x => !string.IsNullOrEmpty(x)))
                {
                    var prefix = groupName + ".";
                    var replacementPasswordLabels = new HashSet<string>(fields.Keys
                        .Where(x => x.StartsWith("c.password.", StringComparison.OrdinalIgnoreCase))
                        .Select(x => x.Substring("c.password.".Length)), StringComparer.OrdinalIgnoreCase);
                    foreach (var oldPasswordField in record.Fields.Where(x =>
                                 x.IsCustom
                                 && string.Equals(x.Type, "password", StringComparison.OrdinalIgnoreCase)
                                 && x.Label?.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) == true))
                    {
                        if (!replacementPasswordLabels.Contains(oldPasswordField.Label))
                        {
                            fields[$"c.password.{oldPasswordField.Label}"] = "";
                        }
                    }
                }

                foreach (var entry in standardFields)
                {
                    fields.Remove(entry.Key);
                }

                if (currentGroups.Count == 0 && KeyValuePairsUtils.IsPropertyFileType(record.Type))
                {
                    // a property file always holds at least one group
                    currentGroups.Add(KeyValuePairsUtils.NewGroup(null, "", firstGroupId));
                }

                fields["f.keyValuePairs"] = currentGroups.Cast<object>().ToArray();
            }

            foreach (var entry in keyValueFields.Where(x => x.IsCustom))
            {
                if (fields[entry.Key] is not object[] updates) continue;

                var existingField = record.Fields.FirstOrDefault(x =>
                    string.Equals(x.Type, "keyValuePairs", StringComparison.OrdinalIgnoreCase)
                    && x.IsCustom
                    && string.Equals(x.Label ?? "", entry.Label ?? "", StringComparison.OrdinalIgnoreCase));
                var currentGroups = existingField?.Value?
                    .Where(x => !string.IsNullOrEmpty(x))
                    .Select(x => JsonUtils.ParseJson<FieldTypeKeyValuePairs>(Encoding.UTF8.GetBytes(x)))
                    .Where(x => x != null)
                    .ToList() ?? new List<FieldTypeKeyValuePairs>();

                var customUpdates = updates.OfType<FieldTypeKeyValuePairs>().ToArray();
                foreach (var update in customUpdates)
                {
                    var existingIndex = FindExistingGroup(currentGroups, update, false);
                    if (existingIndex >= 0)
                    {
                        AdoptExistingGroup(currentGroups[existingIndex], update);
                        currentGroups[existingIndex] = update;
                    }
                    else
                    {
                        currentGroups.Add(update);
                    }
                }

                fields[entry.Key] = currentGroups.Cast<object>().ToArray();
            }
        }

        /// <summary>A new property file record holds one (empty) group, as the Keeper Vault creates it.</summary>
        internal static Dictionary<string, object> EnsurePropertyFileGroup(Dictionary<string, object> fields, string recordType)
        {
            if (!KeyValuePairsUtils.IsPropertyFileType(recordType)) return fields;
            fields ??= new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            if (!fields.ContainsKey("f.keyValuePairs"))
            {
                fields["f.keyValuePairs"] = new object[] { KeyValuePairsUtils.NewGroup(null) };
            }

            return fields;
        }

        internal static void RemoveEmptyNsfKeyValuePairGroups(IDictionary<string, object> fields)
        {
            if (fields == null || !fields.TryGetValue("f.keyValuePairs", out var value)
                || value is not object[] groups)
            {
                return;
            }

            var nonEmpty = groups.OfType<FieldTypeKeyValuePairs>()
                .Where(x => x.Pairs?.Count > 0)
                .Cast<object>()
                .ToArray();
            if (nonEmpty.Length == 0)
            {
                fields.Remove("f.keyValuePairs");
            }
            else
            {
                fields["f.keyValuePairs"] = nonEmpty;
            }
        }

        private static object ResolveFieldValue(string fieldKey, string rawValue)
        {
            if (string.IsNullOrEmpty(rawValue))
            {
                return rawValue;
            }

            var fieldType = GetNsfFieldType(fieldKey);
            if (string.Equals(fieldType, "password", StringComparison.OrdinalIgnoreCase)
                && rawValue.StartsWith(GenerateFieldValueToken, StringComparison.Ordinal))
            {
                if (string.Equals(rawValue, GenerateFieldValueToken, StringComparison.Ordinal)
                    || rawValue.StartsWith(GenerateFieldValueToken + ":", StringComparison.Ordinal))
                {
                    // The command resolves the token after selecting the record's policy.
                    return rawValue;
                }

                throw new ArgumentException(
                    $"Unsupported password generation token '{rawValue}'. Use {GenerateFieldValueToken} or --generate.");
            }

            if (rawValue.StartsWith("$JSON:", StringComparison.Ordinal))
            {
                var jsonStr = rawValue.Substring(6);
                if (string.IsNullOrEmpty(jsonStr))
                {
                    Console.WriteLine("Warning: JSON value cannot be empty. Format: $JSON:<json_object>");
                    return rawValue;
                }

                try
                {
                    return Json.Deserialize(jsonStr);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: Invalid JSON value: {ex.Message}");
                    return rawValue;
                }
            }

            return rawValue;
        }

        private static bool IsPasswordGenerationToken(string fieldKey, string rawValue)
        {
            var fieldType = GetNsfFieldType(fieldKey);
            return string.Equals(fieldType, "password", StringComparison.OrdinalIgnoreCase)
                && (string.Equals(rawValue, GenerateFieldValueToken, StringComparison.Ordinal)
                    || rawValue.StartsWith(GenerateFieldValueToken + ":", StringComparison.Ordinal));
        }

        private static string GetNsfFieldType(string fieldKey)
        {
            return KeeperNSFFieldKey.GetFieldType(fieldKey);
        }

        internal static int FindNsfFieldSeparator(string fieldKey)
        {
            return KeeperNSFFieldKey.FindSeparator(fieldKey);
        }

        internal static void WriteRemoveImpact(RemoveResponse response, string itemLabel = "Record")
        {
            if (!string.IsNullOrEmpty(response?.ErrorMessage))
            {
                Console.WriteLine($"Error: {response.ErrorMessage}");
            }

            if (response?.Results == null)
            {
                return;
            }

            foreach (var result in response.Results)
            {
                var recordUid = result.ItemUid.Length > 0
                    ? result.ItemUid.ToByteArray().Base64UrlEncode()
                    : "(unknown)";
                var folderUid = result.FolderUid.Length > 0
                    ? result.FolderUid.ToByteArray().Base64UrlEncode()
                    : "";

                Console.WriteLine();
                Console.WriteLine($"{itemLabel}: {recordUid}");
                if (!string.IsNullOrEmpty(folderUid))
                {
                    Console.WriteLine($"  Folder context: {folderUid}");
                }

                Console.WriteLine($"  Status: {result.Status}");
                if (result.Error != null && !string.IsNullOrEmpty(result.Error.Message))
                {
                    Console.WriteLine($"  Error: {result.Error.Message}");
                }

                if (result.Impact != null)
                {
                    var impact = result.Impact;
                    Console.WriteLine("  Impact:");
                    Console.WriteLine($"    Folders:          {impact.FoldersCount}");
                    Console.WriteLine($"    Records:          {impact.RecordsCount}");
                    Console.WriteLine($"    Affected users:   {impact.AffectedUsersCount}");
                    Console.WriteLine($"    Affected teams:   {impact.AffectedTeamsCount}");
                    if (impact.RecordInfo != null && impact.RecordInfo.Count > 0)
                    {
                        Console.WriteLine($"    Other locations:  {impact.RecordInfo[0].LocationsCount}");
                    }

                    foreach (var warning in impact.Warnings)
                    {
                        Console.WriteLine($"    Warning: {warning}");
                    }
                }
            }
        }

        internal static async Task<bool> ConfirmAsync(string prompt, bool defaultYes = false)
        {
            Console.Write(prompt);
            var answer = (await Program.GetInputManager().ReadLine())?.Trim().ToLowerInvariant() ?? "";
            if (string.IsNullOrEmpty(answer))
            {
                return defaultYes;
            }

            return answer.StartsWith("y", StringComparison.Ordinal);
        }

        internal static void WriteCsv(string path, IEnumerable<string[]> rows)
        {
            var sb = new StringBuilder();
            foreach (var row in rows)
            {
                sb.AppendLine(string.Join(",", row.Select(EscapeCsv)));
            }

            System.IO.File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
        }

        private static string EscapeCsv(string value)
        {
            if (value == null)
            {
                return "";
            }

            if (value.Contains('"') || value.Contains(',') || value.Contains('\n'))
            {
                return "\"" + value.Replace("\"", "\"\"") + "\"";
            }

            return value;
        }

        internal static void ResetShareObjectsCache()
        {
            _shareObjectsCache = null;
            _shareObjectsTeamCache = null;
            _shareObjectsCacheAccountUid = null;
        }

        internal static async Task<string> ResolveUsernameAsync(VaultOnline vault, string accessTypeUid, string emailHint = null)
        {
            if (!string.IsNullOrEmpty(emailHint))
            {
                return emailHint;
            }

            var currentAccountUid = vault.Auth.AuthContext.AccountUid.Base64UrlEncode();
            if (accessTypeUid == currentAccountUid)
            {
                return vault.Auth.Username;
            }

            if (vault.TryGetUsername(accessTypeUid, out var username))
            {
                return username;
            }

            try
            {
                await EnsureShareObjectsCacheAsync(vault);
            }
            catch
            {
                return accessTypeUid;
            }

            return _shareObjectsCache.TryGetValue(accessTypeUid, out var cached) ? cached : accessTypeUid;
        }

        private static async Task EnsureShareObjectsCacheAsync(VaultOnline vault, bool refresh = false)
        {
            var currentAccountUid = vault.Auth.AuthContext.AccountUid.Base64UrlEncode();
            if (refresh || (_shareObjectsCacheAccountUid != null && _shareObjectsCacheAccountUid != currentAccountUid))
            {
                ResetShareObjectsCache();
            }

            if (_shareObjectsCache == null)
            {
                var rs = await vault.Auth.ExecuteAuthRest<GetShareObjectsRequest, GetShareObjectsResponse>(
                    "vault/get_share_objects", new GetShareObjectsRequest());
                _shareObjectsCache = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (var userList in new[]
                         {
                             rs.ShareRelationships, rs.ShareFamilyUsers, rs.ShareEnterpriseUsers,
                             rs.ShareMCEnterpriseUsers
                         })
                {
                    foreach (var su in userList)
                    {
                        if (su.UserAccountUid != null && !su.UserAccountUid.IsEmpty)
                        {
                            var suUid = su.UserAccountUid.ToByteArray().Base64UrlEncode();
                            if (!string.IsNullOrEmpty(su.Username) && !_shareObjectsCache.ContainsKey(suUid))
                            {
                                _shareObjectsCache[suUid] = su.Username;
                            }
                        }
                    }
                }

                _shareObjectsTeamCache = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (var teamList in new[] { rs.ShareTeams, rs.ShareMCTeams })
                {
                    foreach (var st in teamList)
                    {
                        if (st.TeamUid != null && !st.TeamUid.IsEmpty)
                        {
                            var teamUid = st.TeamUid.ToByteArray().Base64UrlEncode();
                            if (!string.IsNullOrEmpty(st.Teamname) && !_shareObjectsTeamCache.ContainsKey(teamUid))
                            {
                                _shareObjectsTeamCache[teamUid] = st.Teamname;
                            }
                        }
                    }
                }

                _shareObjectsCacheAccountUid = currentAccountUid;
            }
        }

        internal static async Task<ISet<string>> GetKnownShareContactsAsync(VaultOnline vault)
        {
            await EnsureShareObjectsCacheAsync(vault, refresh: true);
            return new HashSet<string>(_shareObjectsCache.Values, StringComparer.OrdinalIgnoreCase);
        }

        internal static async Task<string> ResolveAccessorNameAsync(
            VaultOnline vault,
            string accessTypeUid,
            string accessTypeLabel,
            string emailHint = null)
        {
            if (accessTypeLabel == "AT_TEAM")
            {
                if (!string.IsNullOrEmpty(emailHint))
                {
                    return emailHint;
                }

                if (vault.TryGetTeam(accessTypeUid, out var team) && !string.IsNullOrEmpty(team.Name))
                {
                    return team.Name;
                }

                await ResolveUsernameAsync(vault, accessTypeUid);

                if (_shareObjectsTeamCache != null && _shareObjectsTeamCache.TryGetValue(accessTypeUid, out var teamName))
                {
                    return teamName;
                }

                try
                {
                    var availableTeams = await SharedFolderSkipSyncDown.GetAvailableTeamsForShareAsync(vault.Auth);
                    var match = availableTeams.FirstOrDefault(t =>
                        string.Equals(t.TeamUid, accessTypeUid, StringComparison.OrdinalIgnoreCase));
                    if (match != null && !string.IsNullOrEmpty(match.Name))
                    {
                        return match.Name;
                    }
                }
                catch
                {
                    // fall through
                }

                return accessTypeUid;
            }

            var username = await ResolveUsernameAsync(vault, accessTypeUid, emailHint);
            return !string.IsNullOrEmpty(username) ? username : accessTypeUid;
        }

        internal static void DisplayPermissionChanges(KeeperNSFPermissionResult result, bool isDryRun)
        {
            if (result.Skipped.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine($"  SKIPPED ({result.Skipped.Count}):");
                foreach (var s in result.Skipped)
                {
                    var email = s.Email ?? "-";
                    var curRole = s.CurrentRole ?? "-";
                    Console.WriteLine($"    {s.RecordUid}  {email}  [{curRole}]  {s.Message}");
                }
            }

            if (result.Grants.Count > 0)
            {
                var header = isDryRun ? "PLANNED GRANTS" : "GRANT";
                Console.WriteLine();
                Console.WriteLine($"  {header} ({result.Grants.Count}):");
                foreach (var g in result.Grants)
                {
                    var statusIcon = isDryRun ? "" : (g.Success ? "[OK] " : "[FAIL] ");
                    var inherited = g.ChangeType == "create" ? " (inherited override)" : "";
                    Console.WriteLine($"    {statusIcon}{g.RecordUid}  {g.Email}  {g.CurrentRole} -> {g.NewRole}{inherited}");
                    if (!isDryRun && !g.Success && !string.IsNullOrEmpty(g.Message))
                    {
                        Console.WriteLine($"         Error: {g.Message}");
                    }
                }
            }

            if (result.Revokes.Count > 0)
            {
                var header = isDryRun ? "PLANNED REVOKES" : "REVOKE";
                Console.WriteLine();
                Console.WriteLine($"  {header} ({result.Revokes.Count}):");
                foreach (var r in result.Revokes)
                {
                    var statusIcon = isDryRun ? "" : (r.Success ? "[OK] " : "[FAIL] ");
                    Console.WriteLine($"    {statusIcon}{r.RecordUid}  {r.Email}  [{r.CurrentRole}]");
                    if (!isDryRun && !r.Success && !string.IsNullOrEmpty(r.Message))
                    {
                        Console.WriteLine($"         Error: {r.Message}");
                    }
                }
            }

            if (result.Denies.Count > 0)
            {
                var header = isDryRun ? "PLANNED DENIES" : "DENY";
                Console.WriteLine();
                Console.WriteLine($"  {header} ({result.Denies.Count}):");
                foreach (var d in result.Denies)
                {
                    var statusIcon = isDryRun ? "" : (d.Success ? "[OK] " : "[FAIL] ");
                    var inherited = d.ChangeType == "deny" ? " (inherited override)" : "";
                    Console.WriteLine($"    {statusIcon}{d.RecordUid}  {d.Email}  [{d.CurrentRole}]{inherited}");
                    if (!isDryRun && !d.Success && !string.IsNullOrEmpty(d.Message))
                    {
                        Console.WriteLine($"         Error: {d.Message}");
                    }
                }
            }
        }
    }
}
