using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace KeeperSecurity.Vault
{
    /// <summary>How a repeated variable name with different values is settled when files are imported.</summary>
    public enum PropertyFileConflictPolicy
    {
        /// <summary>Fail and list the names.</summary>
        Fail,
        /// <summary>Keep the group's value, or the first one in the files.</summary>
        KeepExisting,
        /// <summary>Keep the last value in the files.</summary>
        KeepImported,
    }

    /// <summary>How <see cref="PropertyFileEditor.ImportVariables"/> combines imported variables with a group.</summary>
    public enum PropertyFileImportMode
    {
        /// <summary>The group holds exactly the imported variables (the Vault's programmatic import).</summary>
        Replace,
        /// <summary>Same names are updated in place, new names are added at the end; names can be removed.</summary>
        Merge,
        /// <summary>Imported variables are added after the existing ones; conflicts follow a policy (the Vault's import dialog).</summary>
        Append,
    }

    /// <summary>
    /// Edits the variable groups and variables of a propertyFile record the way the Keeper Vault does:
    /// variables are trimmed, identical repeats collapse, a name never repeats with different values, and a group's
    /// id never changes. All operations change the in-memory record; saving it is up to the caller.
    /// </summary>
    public static class PropertyFileEditor
    {
        /// <summary>The mask shown instead of a value.</summary>
        public const string Mask = "********";

        /// <summary>Raised for a request that cannot be applied; the message never carries a value.</summary>
        public static ArgumentException Error(string message) => new ArgumentException(message);

        /// <summary>The record's variable groups, ready to edit (a property file always holds at least one).</summary>
        /// <exception cref="ArgumentException">The record is not a property file.</exception>
        public static IList<FieldTypeKeyValuePairs> RequireGroups(TypedRecord record)
        {
            if (record == null || !KeyValuePairsUtils.IsPropertyFileType(record.TypeName))
            {
                throw Error($"The record is not a property file (record type \"{KeyValuePairsUtils.PropertyFileRecordType}\").");
            }

            return record.EnsureKeyValuePairsField().Values;
        }

        /// <summary>
        /// Saves the current groups so they can be restored if an edit fails.
        /// Prevents failed changes from being included in the next successful save.
        /// </summary>
        /// <returns>An action that restores the original groups.</returns>
        /// <exception cref="ArgumentException">The record is not a property file.</exception>
        public static Action Snapshot(TypedRecord record)
        {
            var groups = RequireGroups(record);
            var saved = groups.Select(g => new FieldTypeKeyValuePairs
            {
                Id = g.Id,
                Name = g.Name,
                Pairs = g.Pairs.Select(Copy).ToList(),
            }).ToList();
            return () =>
            {
                groups.Clear();
                foreach (var g in saved)
                {
                    groups.Add(new FieldTypeKeyValuePairs { Id = g.Id, Name = g.Name, Pairs = g.Pairs.Select(Copy).ToList() });
                }
            };
        }

        /// <summary>The group named by an id or a unique name; the first group when <paramref name="selector"/> is empty.</summary>
        /// <exception cref="ArgumentException">Not found, or the name is ambiguous (the message lists the ids).</exception>
        public static FieldTypeKeyValuePairs FindGroup(IList<FieldTypeKeyValuePairs> groups, string selector)
        {
            var index = KeyValuePairsUtils.FindGroupIndex(groups, selector);
            if (index < 0)
            {
                throw Error(string.IsNullOrEmpty(selector)
                    ? "The record has no variable groups."
                    : $"Variable group \"{selector}\" was not found.");
            }

            return groups[index];
        }

        /// <summary>A short label for messages: the name, or the id for an unnamed group.</summary>
        public static string GroupLabel(FieldTypeKeyValuePairs group) =>
            string.IsNullOrEmpty(group.Name) ? $"(unnamed) {group.Id}" : $"{group.Name} ({group.Id})";

        private static string Context(FieldTypeKeyValuePairs group) => $"variable group {GroupLabel(group)}";

        private static string NormalizeKey(string key)
        {
            var trimmed = KeyValuePairsUtils.JsTrim(key);
            if (trimmed.Length == 0) throw Error("A variable name cannot be empty.");
            return trimmed;
        }

        /// <summary>
        /// Sets variables by name (compared after trimming). Every row of an existing name gets the new value (and the
        /// new note when one is given), so setting a repeated name also resolves it; a new name is added at the end.
        /// </summary>
        /// <param name="group">The group to change.</param>
        /// <param name="updates">Key, value and note. A null value keeps the existing value (a note-only change); a null note keeps the existing note.</param>
        /// <returns>The number of variables updated and added.</returns>
        public static (int Updated, int Added) SetVariables(FieldTypeKeyValuePairs group,
            IEnumerable<(string Key, string Value, string Notes)> updates)
        {
            var result = group.Pairs.Select(Copy).ToList();
            int updated = 0, added = 0;
            foreach (var update in updates)
            {
                var key = NormalizeKey(update.Key);
                var matches = result.Where(p => KeyValuePairsUtils.JsTrim(p.Key) == key).ToList();
                if (matches.Count > 0)
                {
                    foreach (var existing in matches)
                    {
                        if (update.Value != null) existing.Value = update.Value;
                        if (update.Notes != null) existing.Notes = update.Notes;
                    }

                    updated++;
                }
                else
                {
                    if (update.Value == null) throw Error($"Variable \"{key}\" was not found; give a value to add it.");
                    result.Add(KeyValuePairsUtils.NewPair(key, update.Value, update.Notes ?? ""));
                    added++;
                }
            }

            group.Pairs = KeyValuePairsUtils.PersistPairs(result, Context(group));
            return (updated, added);
        }

        /// <summary>Sets one variable (see <see cref="SetVariables"/>). Returns <c>true</c> when it was added, <c>false</c> when it was updated.</summary>
        public static bool SetVariable(FieldTypeKeyValuePairs group, string key, string value, string notes = null) =>
            SetVariables(group, new[] { (key, value, notes) }).Added > 0;

        /// <summary>Removes every row of the given names. Returns the names that were not found.</summary>
        public static List<string> RemoveVariables(FieldTypeKeyValuePairs group, IEnumerable<string> keys)
        {
            var wanted = keys.Select(NormalizeKey).ToList();
            var present = new HashSet<string>(group.Pairs.Select(p => KeyValuePairsUtils.JsTrim(p.Key)), StringComparer.Ordinal);
            var missing = wanted.Where(k => !present.Contains(k)).ToList();
            var remove = new HashSet<string>(wanted, StringComparer.Ordinal);
            group.Pairs = KeyValuePairsUtils.PersistPairs(
                group.Pairs.Where(p => !remove.Contains(KeyValuePairsUtils.JsTrim(p.Key))).Select(Copy).ToList(), Context(group));
            return missing;
        }

        /// <summary>Renames a variable, keeping its value, note and position.</summary>
        public static void RenameVariable(FieldTypeKeyValuePairs group, string oldKey, string newKey)
        {
            oldKey = NormalizeKey(oldKey);
            newKey = NormalizeKey(newKey);
            var present = new HashSet<string>(group.Pairs.Select(p => KeyValuePairsUtils.JsTrim(p.Key)), StringComparer.Ordinal);
            if (!present.Contains(oldKey)) throw Error($"Variable \"{oldKey}\" was not found.");
            if (oldKey != newKey && present.Contains(newKey)) throw Error($"Variable \"{newKey}\" already exists in the group.");
            group.Pairs = KeyValuePairsUtils.PersistPairs(group.Pairs.Select(p =>
            {
                var copy = Copy(p);
                if (KeyValuePairsUtils.JsTrim(copy.Key) == oldKey) copy.Key = newKey;
                return copy;
            }).ToList(), Context(group));
        }

        /// <summary>Adds a group with a new id at the end of the record (an empty default group stays).</summary>
        public static FieldTypeKeyValuePairs AddGroup(TypedRecord record, string name, IEnumerable<KeyValuePairEntry> pairs)
        {
            var groups = RequireGroups(record);
            var group = KeyValuePairsUtils.NewGroup(new List<KeyValuePairEntry>(), name);
            group.Pairs = KeyValuePairsUtils.PersistPairs(pairs ?? Enumerable.Empty<KeyValuePairEntry>(), Context(group));
            groups.Add(group);
            return group;
        }

        /// <summary>Renames a group; its id does not change.</summary>
        public static void RenameGroup(FieldTypeKeyValuePairs group, string name) => group.Name = KeyValuePairsUtils.JsTrim(name);

        /// <summary>
        /// Removes the selected groups, or all of them. A property file always keeps one group: removing the last one
        /// leaves an empty group with the same id.
        /// </summary>
        /// <returns>The number of groups removed.</returns>
        public static int RemoveGroups(TypedRecord record, string selector, bool all)
        {
            if (all == !string.IsNullOrEmpty(selector)) throw Error("Give either a group or all groups.");
            var groups = RequireGroups(record);
            int removed;
            if (all)
            {
                removed = groups.Count;
                groups.Clear();
            }
            else
            {
                groups.Remove(FindGroup(groups, selector));
                removed = 1;
            }

            // A property file always keeps one group. If removed, an empty group with a new ID is created.
            if (groups.Count == 0) groups.Add(KeyValuePairsUtils.NewGroup(null));
            return removed;
        }

        // -- duplicates and import -----------------------------------------------------------------------

        private sealed class Occurrence
        {
            public string Value, Notes;
            public int Index;
        }

        private sealed class Conflict
        {
            public string Key;
            public List<Occurrence> Unique, All;
        }

        private static KeyValuePairEntry Copy(KeyValuePairEntry p) =>
            new KeyValuePairEntry { Key = p.Key, Value = p.Value ?? "", Notes = p.Notes ?? "", ExtensionData = p.ExtensionData };

        private static List<Occurrence> DedupeByValue(IEnumerable<Occurrence> occurrences)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            return occurrences.Where(o => seen.Add(KeyValuePairsUtils.JsTrim(o.Value))).ToList();
        }

        private static List<Conflict> BuildInlineConflicts(IList<KeyValuePairEntry> pairs)
        {
            var byKey = new List<(string Key, List<Occurrence> Occs)>();
            var index = new Dictionary<string, int>(StringComparer.Ordinal);
            for (var i = 0; i < pairs.Count; i++)
            {
                var key = KeyValuePairsUtils.JsTrim(pairs[i].Key);
                if (key.Length == 0) continue;
                if (!index.TryGetValue(key, out var at))
                {
                    at = byKey.Count;
                    index[key] = at;
                    byKey.Add((key, new List<Occurrence>()));
                }

                byKey[at].Occs.Add(new Occurrence { Value = pairs[i].Value ?? "", Notes = pairs[i].Notes ?? "", Index = i });
            }

            var conflicts = new List<Conflict>();
            foreach (var (key, occs) in byKey)
            {
                if (occs.Count < 2) continue;
                var unique = DedupeByValue(occs);
                if (unique.Count > 1) conflicts.Add(new Conflict { Key = key, Unique = unique, All = occs });
            }

            return conflicts;
        }

        private static Dictionary<string, List<int>> IndicesByKey(IList<KeyValuePairEntry> pairs, out List<string> order)
        {
            var result = new Dictionary<string, List<int>>(StringComparer.Ordinal);
            order = new List<string>();
            for (var i = 0; i < pairs.Count; i++)
            {
                var key = KeyValuePairsUtils.JsTrim(pairs[i].Key);
                if (key.Length == 0) continue;
                if (!result.TryGetValue(key, out var list))
                {
                    list = new List<int>();
                    result[key] = list;
                    order.Add(key);
                }

                list.Add(i);
            }

            return result;
        }

        // splits imported variables into those that can be added as they are and conflicts
        private static List<KeyValuePairEntry> DetectImportConflicts(IList<KeyValuePairEntry> imported,
            IList<KeyValuePairEntry> existing, out List<Conflict> conflicts)
        {
            var existingByKey = IndicesByKey(existing, out _);
            var importedByKey = IndicesByKey(imported, out var importedOrder);
            var consumed = new HashSet<int>();
            conflicts = new List<Conflict>();
            foreach (var key in importedOrder)
            {
                var importedIndices = importedByKey[key];
                existingByKey.TryGetValue(key, out var existingIndices);
                existingIndices ??= new List<int>();
                if (existingIndices.Count == 0 && importedIndices.Count < 2) continue;
                var occs = existingIndices.Select(i => new Occurrence { Value = existing[i].Value ?? "", Notes = existing[i].Notes ?? "", Index = i })
                    .Concat(importedIndices.Select(i => new Occurrence { Value = imported[i].Value ?? "", Notes = imported[i].Notes ?? "", Index = i }))
                    .ToList();
                var unique = DedupeByValue(occs);
                foreach (var i in importedIndices) consumed.Add(i);
                if (unique.Count > 1) conflicts.Add(new Conflict { Key = key, Unique = unique, All = occs });
                else if (existingIndices.Count == 0) consumed.Remove(importedIndices[0]);
            }

            return imported.Where((_, i) => !consumed.Contains(i)).Select(Copy).ToList();
        }

        private static List<KeyValuePairEntry> ApplyResolutions(IEnumerable<KeyValuePairEntry> pairs,
            List<(string Key, string Value, string Notes)> resolutions)
        {
            var resolved = new HashSet<string>(resolutions.Select(r => r.Key), StringComparer.Ordinal);
            var result = pairs.Where(p => !resolved.Contains(KeyValuePairsUtils.JsTrim(p.Key))).Select(Copy).ToList();
            foreach (var (key, value, notes) in resolutions) result.Add(KeyValuePairsUtils.NewPair(key, value, notes));
            return result;
        }

        private static List<(string Key, string Value, string Notes)> ResolveConflicts(List<Conflict> conflicts,
            PropertyFileConflictPolicy policy)
        {
            if (conflicts.Count > 0 && policy == PropertyFileConflictPolicy.Fail)
            {
                throw Error("These variable names already hold a different value, or repeat with different values: " +
                            string.Join(", ", conflicts.Select(c => c.Key)) +
                            ". Choose which value to keep (keep-existing or keep-imported), or change the variables first.");
            }

            return conflicts.Select(c =>
            {
                var chosen = policy == PropertyFileConflictPolicy.KeepExisting ? c.Unique[0] : c.All[c.All.Count - 1];
                return (c.Key, chosen.Value, chosen.Notes);
            }).ToList();
        }

        /// <summary>
        /// The Vault's duplicate dialog for one group: keeps one value for every name that repeats with different values.
        /// </summary>
        /// <param name="group">The group to fix.</param>
        /// <param name="keepFirst"><c>true</c> keeps the first value of a name, <c>false</c> the last.</param>
        /// <returns>The names that were resolved.</returns>
        public static List<string> ResolveDuplicates(FieldTypeKeyValuePairs group, bool keepFirst)
        {
            var working = KeyValuePairsUtils.CollapseIdentical(group.Pairs);
            var conflicts = BuildInlineConflicts(working);
            var resolutions = ResolveConflicts(conflicts,
                keepFirst ? PropertyFileConflictPolicy.KeepExisting : PropertyFileConflictPolicy.KeepImported);
            group.Pairs = KeyValuePairsUtils.CollapseIdentical(ApplyResolutions(working, resolutions));
            return conflicts.Select(c => c.Key).ToList();
        }

        /// <summary>
        /// Resolves duplicate names in the specified group or across all groups in the record.
        /// </summary>
        /// <returns>The names that were resolved.</returns>
        /// <exception cref="ArgumentException">No conflicting duplicate names exist or the specified group is not found.</exception>
        public static List<string> ResolveDuplicates(TypedRecord record, string group, bool keepFirst)
        {
            var groups = RequireGroups(record);
            var selected = string.IsNullOrEmpty(group) ? groups.ToList() : new List<FieldTypeKeyValuePairs> { FindGroup(groups, group) };
            var resolved = selected.SelectMany(g => ResolveDuplicates(g, keepFirst)).ToList();
            if (resolved.Count == 0) throw Error("No variable name repeats with different values. Nothing to resolve.");
            return resolved;
        }

        /// <summary>
        /// Imports variables into a group. <see cref="PropertyFileImportMode.Replace"/> and <see cref="PropertyFileImportMode.Merge"/>
        /// are the Vault's programmatic import; <see cref="PropertyFileImportMode.Append"/> is its import dialog: variables are added
        /// after the existing ones, a name that already holds the same value is added once, and a name with a different value is a
        /// conflict settled by <paramref name="policy"/> (the resolved variable moves to the end).
        /// </summary>
        /// <param name="group">The group to change.</param>
        /// <param name="incoming">The imported variables, in order.</param>
        /// <param name="mode">How to combine them with the group.</param>
        /// <param name="removeKeys">Names to delete (merge only).</param>
        /// <param name="policy">Conflict policy (append only).</param>
        public static void ImportVariables(FieldTypeKeyValuePairs group, IList<KeyValuePairEntry> incoming,
            PropertyFileImportMode mode, IEnumerable<string> removeKeys = null, PropertyFileConflictPolicy policy = PropertyFileConflictPolicy.Fail)
        {
            var context = Context(group);
            if (mode == PropertyFileImportMode.Append)
            {
                var existing = group.Pairs.ToList();
                List<KeyValuePairEntry> rows;
                if (incoming.Count == 0)
                {
                    rows = existing.Select(Copy).ToList();
                }
                else
                {
                    var nonConflicting = DetectImportConflicts(incoming, existing, out var conflicts);
                    var resolutions = ResolveConflicts(conflicts, policy);
                    rows = (resolutions.Count > 0 ? ApplyResolutions(existing, resolutions) : existing.Select(Copy).ToList())
                        .Concat(nonConflicting).ToList();
                }

                group.Pairs = KeyValuePairsUtils.PersistPairs(rows, context);
                return;
            }

            List<KeyValuePairEntry> pairs;
            if (mode == PropertyFileImportMode.Replace)
            {
                pairs = incoming.Select(Copy).ToList();
            }
            else
            {
                var removed = new HashSet<string>(removeKeys ?? Enumerable.Empty<string>(), StringComparer.Ordinal);
                var incomingByKey = new Dictionary<string, KeyValuePairEntry>(StringComparer.Ordinal);
                foreach (var p in incoming) incomingByKey[p.Key] = p;
                var existingKeys = new HashSet<string>(group.Pairs.Select(p => p.Key), StringComparer.Ordinal);
                pairs = group.Pairs.Where(p => !removed.Contains(p.Key))
                    .Select(p => Copy(incomingByKey.TryGetValue(p.Key, out var replacement) ? replacement : p)).ToList();
                pairs.AddRange(incoming.Where(p => !existingKeys.Contains(p.Key)).Select(Copy));
            }

            if (pairs.Count > KeyValuePairsUtils.MaxVariables)
            {
                throw Error($"The import would exceed the limit of {KeyValuePairsUtils.MaxVariables} variables in {context}.");
            }

            // saved as computed: the strict parse already refused repeated names
            group.Pairs = pairs;
        }

        // -- reading files -------------------------------------------------------------------------------

        private static string FormatOrThrow(string path, string format)
        {
            format = string.IsNullOrEmpty(format) ? PropertyFileParsers.FormatForFile(path) : format.ToLowerInvariant();
            if (format == null || !PropertyFileParsers.Formats.Contains(format))
            {
                throw Error($"Cannot tell the format of \"{Path.GetFileName(path)}\" from its name. Use one of: {string.Join(", ", PropertyFileParsers.Formats)}");
            }

            return format;
        }

        // <summary>
        /// Expands ~, ~/ or ~\ to the user's home folder.
        /// Other forms, such as ~name are treated as relative paths.
        /// </summary>
        public static string ExpandPath(string path)
        {
            if (path == "~" || path.StartsWith("~/", StringComparison.Ordinal) || path.StartsWith("~\\", StringComparison.Ordinal))
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), path.Substring(1).TrimStart('/', '\\'));
            }

            return path;
        }

        /// <summary>
        /// Strictly reads a property file (all or nothing: any unusable line, repeated name, or a file over 512 KiB or
        /// 10,000 variables fails with line-numbered errors that never include values).
        /// </summary>
        public static List<KeyValuePairEntry> ReadFileStrict(string path, string format = null)
        {
            path = ExpandPath(path);
            format = FormatOrThrow(path, format);
            if (!File.Exists(path)) throw Error($"File \"{path}\" does not exist or is not a regular file.");
            var content = ReadContent(path, PropertyFileParsers.MaxImportContentBytes,
                $"\"{Path.GetFileName(path)}\": the file is larger than {PropertyFileParsers.MaxImportContentBytes} bytes.");
            return PropertyFileParsers.ParseStrict(format, content);
        }

        private static string ReadContent(string path, int maxBytes, string tooLarge)
        {
            try
            {
                if (new FileInfo(path).Length > maxBytes) throw Error(tooLarge);
                return PropertyFileParsers.DecodeContent(File.ReadAllBytes(path));
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException)
            {
                throw Error($"Cannot read \"{Path.GetFileName(path)}\": {e.Message}");
            }
        }

        /// <summary>Largest file the lenient (import dialog style) read accepts.</summary>
        public const int MaxLenientImportBytes = 10 * 1024 * 1024;

        /// <summary>
        /// Reads a property file the way the Vault's import dialog does: lines that cannot be used are skipped and reported
        /// as warnings (naming lines, never values); repeated names are kept. A file that is empty, looks like HTML or XML,
        /// or has nothing importable fails.
        /// </summary>
        public static List<KeyValuePairEntry> ReadFileLenient(string path, out List<string> warnings, string format = null)
        {
            path = ExpandPath(path);
            format = FormatOrThrow(path, format);
            if (!File.Exists(path)) throw Error($"File \"{path}\" does not exist or is not a regular file.");
            var name = Path.GetFileName(path);
            var content = ReadContent(path, MaxLenientImportBytes, $"File \"{name}\" is larger than {MaxLenientImportBytes} bytes.");
            if (KeyValuePairsUtils.JsTrim(content).Length == 0) throw Error($"\"{name}\": the file is empty.");
            if (PropertyFileParsers.LooksLikeMarkup(content)) throw Error($"\"{name}\": the file appears to be HTML or XML, not a key-value config file.");
            var result = PropertyFileParsers.Parse(format, content);
            if (!result.Ok) throw Error($"\"{name}\": {result.Reason}");
            warnings = result.Warnings.Select(w => $"\"{name}\": {w}").ToList();
            return result.Pairs.Select(p => KeyValuePairsUtils.NewPair(p.Key, p.Value, p.Notes)).ToList();
        }

        // -- export --------------------------------------------------------------------------------------

        private static readonly Regex EnvUnsafe = new Regex("[\\s\"'`#\\\\]", RegexOptions.Compiled);
        private static readonly Regex NewLine = new Regex("\r\n|\r|\n", RegexOptions.Compiled);

        private static string EnvValue(string value)
        {
            // a bare "==" would be read back as a base64 token; unquoted values are trimmed and cut at whitespace + "#"
            if (!string.IsNullOrEmpty(value) && !EnvUnsafe.IsMatch(value) && value.IndexOfAny(KeyValuePairsUtils.JsWhitespaceChars) < 0
                && value.Any(c => c != '='))
            {
                return value;
            }

            return "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n").Replace("\r", "\\r").Replace("\t", "\\t") + "\"";
        }

        private static IEnumerable<string> CommentLines(string notes) =>
            string.IsNullOrEmpty(notes)
                ? Enumerable.Empty<string>()
                : NewLine.Split(notes).Select(l => ("# " + l).TrimEnd(KeyValuePairsUtils.JsWhitespaceChars));

        /// <summary>A .env document that the Vault's .env parser reads back to the same variables and notes.</summary>
        public static string ToEnv(IEnumerable<KeyValuePairEntry> pairs)
        {
            var lines = new List<string>();
            foreach (var pair in pairs)
            {
                lines.AddRange(CommentLines(pair.Notes));
                lines.Add($"{pair.Key}={EnvValue(pair.Value ?? "")}");
            }

            return lines.Count == 0 ? "" : string.Join("\n", lines) + "\n";
        }

        private static string PropertiesEscape(string text, bool isKey)
        {
            var sb = new StringBuilder();
            for (var i = 0; i < text.Length; i++)
            {
                var ch = text[i];
                if (ch == '\\') sb.Append("\\\\");
                else if (ch == '\n') sb.Append("\\n");
                else if (ch == '\r') sb.Append("\\r");
                else if (ch == '\t') sb.Append("\\t");
                else if (ch == '\f') sb.Append("\\f");
                else if (isKey && "=: #!".IndexOf(ch) >= 0) sb.Append('\\').Append(ch);
                else if (!isKey && i == 0 && " #!=:".IndexOf(ch) >= 0) sb.Append('\\').Append(ch);
                else if (ch < 0x20) sb.Append("\\u").Append(((int) ch).ToString("x4"));
                else sb.Append(ch);
            }

            return sb.ToString();
        }

        /// <summary>A .properties document that the Vault's parser reads back to the same variables and notes.</summary>
        public static string ToProperties(IEnumerable<KeyValuePairEntry> pairs)
        {
            var lines = new List<string>();
            foreach (var pair in pairs)
            {
                lines.AddRange(CommentLines(pair.Notes));
                lines.Add($"{PropertiesEscape(pair.Key, true)}={PropertiesEscape(pair.Value ?? "", false)}");
            }

            return lines.Count == 0 ? "" : string.Join("\n", lines) + "\n";
        }

        /// <summary>A JSON string literal.</summary>
        public static string JsonQuote(string s)
        {
            var sb = new StringBuilder("\"");
            foreach (var ch in s)
            {
                switch (ch)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (ch < ' ') sb.Append("\\u").Append(((int) ch).ToString("x4"));
                        else sb.Append(ch);
                        break;
                }
            }

            return sb.Append('"').ToString();
        }

        /// <summary>A JSON array the Vault's JSON parser reads back to the same variables and notes.</summary>
        public static string ToJsonPairs(IEnumerable<KeyValuePairEntry> pairs)
        {
            var items = pairs.Select(p =>
            {
                var item = $"  {{\n    \"key\": {JsonQuote(p.Key)},\n    \"value\": {JsonQuote(p.Value ?? "")}";
                if (!string.IsNullOrEmpty(p.Notes)) item += $",\n    \"notes\": {JsonQuote(p.Notes)}";
                return item + "\n  }";
            }).ToList();
            return items.Count == 0 ? "[]\n" : "[\n" + string.Join(",\n", items) + "\n]\n";
        }

        /// <summary>A JSON array holding one group, as accepted by <c>keyValuePairs=$JSON:</c>.</summary>
        public static string ToJsonGroup(string name, IEnumerable<KeyValuePairEntry> pairs)
        {
            // Single line on purpose: the text goes through a "name=value" field parser whose "." does not match line breaks.
            var items = pairs.Select(p =>
            {
                var item = "{\"key\": " + JsonQuote(p.Key) + ", \"value\": " + JsonQuote(p.Value ?? "");
                if (!string.IsNullOrEmpty(p.Notes)) item += ", \"notes\": " + JsonQuote(p.Notes);
                return item + "}";
            });
            return "[{\"name\": " + JsonQuote(name ?? "") + ", \"pairs\": [" + string.Join(", ", items) + "]}]";
        }

        // -- command line input and output shared by Commander and PowerCommander ----------------------------

        private const string Base64Prefix = "$BASE64:";

        /// <summary>A value as typed on a command line: <c>$BASE64:&lt;text&gt;</c> carries values with awkward characters.</summary>
        /// <exception cref="ArgumentException">The base64 text is not valid UTF-8 base64.</exception>
        public static string DecodeValue(string value)
        {
            if (value == null || !value.StartsWith(Base64Prefix, StringComparison.Ordinal)) return value ?? "";
            try
            {
                return new UTF8Encoding(false, true).GetString(Convert.FromBase64String(value.Substring(Base64Prefix.Length)));
            }
            catch (Exception)
            {
                throw Error("A $BASE64: value is not valid base64 text.");
            }
        }

        private static (string Key, string Value) SplitAssignment(string text, string what)
        {
            var eq = text.IndexOf('=');
            if (eq < 0) throw Error($"Expected {what}, got \"{text}\".");
            return (text.Substring(0, eq), DecodeValue(text.Substring(eq + 1)));
        }

        /// <summary>
        /// Reads <c>KEY=VALUE</c> arguments and <c>KEY=NOTE</c> note arguments (empty arguments are ignored).
        /// </summary>
        /// <param name="variables">The <c>KEY=VALUE</c> arguments.</param>
        /// <param name="notes">The <c>KEY=NOTE</c> arguments.</param>
        /// <param name="allowNoteOnly">A note for a variable that is not given only changes the note (value <c>null</c>); otherwise it is an error.</param>
        /// <exception cref="ArgumentException">An argument is malformed, a name is empty or repeated, or a note names a variable that is not given.</exception>
        public static List<(string Key, string Value, string Notes)> ParseAssignments(IEnumerable<string> variables,
            IEnumerable<string> notes, bool allowNoteOnly)
        {
            var noteFor = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var note in (notes ?? Enumerable.Empty<string>()).Where(x => !string.IsNullOrEmpty(x)))
            {
                var (key, text) = SplitAssignment(note, "a note as KEY=NOTE");
                // the Vault trims a note when it is edited
                noteFor[KeyValuePairsUtils.JsTrim(key)] = KeyValuePairsUtils.JsTrim(text);
            }

            var result = new List<(string, string, string)>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var variable in (variables ?? Enumerable.Empty<string>()).Where(x => !string.IsNullOrEmpty(x)))
            {
                var (key, value) = SplitAssignment(variable, "KEY=VALUE");
                key = KeyValuePairsUtils.JsTrim(key);
                if (key.Length == 0) throw Error("A variable name cannot be empty.");
                if (!seen.Add(key)) throw Error($"Variable \"{key}\" is given more than once.");
                result.Add((key, value, noteFor.TryGetValue(key, out var n) ? n : null));
            }

            if (allowNoteOnly)
            {
                foreach (var pair in noteFor.Where(x => !seen.Contains(x.Key))) result.Add((pair.Key, null, pair.Value));
            }
            else
            {
                var unknown = noteFor.Keys.Where(k => !seen.Contains(k)).ToList();
                if (unknown.Count > 0) throw Error($"Notes name variables that are not given: {string.Join(", ", unknown)}");
            }

            return result;
        }

        /// <summary>
        /// Creates a new group's pairs from file values and KEY=VALUE arguments.
        /// Arguments override file values, and notes can refer to variables loaded from files.
        /// </summary>
        /// <param name="files">Files to read.</param>
        /// <param name="variables">KEY=VALUE arguments.</param>
        /// <param name="notes">KEY=NOTE arguments.</param>
        /// <param name="format">File format, or null to detect it from the file name.</param>
        /// <exception cref="ArgumentException">A file or argument is invalid, or a note refers to a missing variable.</exception>
        public static List<KeyValuePairEntry> NewVariables(IEnumerable<string> files, IEnumerable<string> variables,
            IEnumerable<string> notes, string format = null)
        {
            var pairs = new List<KeyValuePairEntry>();
            var fileList = (files ?? Enumerable.Empty<string>()).Where(x => !string.IsNullOrEmpty(x)).ToList();
            foreach (var file in fileList)
            {
                pairs.AddRange(ReadFileStrict(file, string.IsNullOrEmpty(format) ? null : format));
            }

            var updates = ParseAssignments(variables, notes, fileList.Count > 0);
            foreach (var update in updates.Where(u => u.Value == null))
            {
                if (!pairs.Any(p => KeyValuePairsUtils.JsTrim(p.Key) == update.Key))
                {
                    throw Error($"Note for \"{update.Key}\": the variable is not in the file or the arguments.");
                }
            }

            var group = KeyValuePairsUtils.NewGroup(pairs);
            SetVariables(group, updates);
            return group.Pairs;
        }

        /// <summary>Refuses to go on when the record was changed since the caller looked at it.</summary>
        /// <exception cref="ArgumentException">The revisions differ.</exception>
        public static void CheckRevision(long actual, long? expected)
        {
            if (expected.HasValue && actual != expected.Value)
            {
                throw Error($"The record has changed: its revision is {actual}, not {expected}. Nothing was saved.");
            }
        }

        /// <summary>The groups of a record as JSON: id, name and number of variables (no values).</summary>
        public static string ToJsonGroupList(string recordUid, string title, long revision, IEnumerable<FieldTypeKeyValuePairs> groups)
        {
            var items = groups.Select(g => $"    {{\"id\": {JsonQuote(g.Id)}, \"name\": {JsonQuote(g.Name)}, \"variables\": {g.Pairs.Count}}}");
            return JsonRecordEnvelope(recordUid, title, revision, items);
        }

        /// <summary>The groups of a record as JSON with every variable (real values).</summary>
        public static string ToJsonGroups(string recordUid, string title, long revision, IEnumerable<FieldTypeKeyValuePairs> groups)
        {
            var items = groups.Select(g => "    {\"id\": " + JsonQuote(g.Id) + ", \"name\": " + JsonQuote(g.Name) + ", \"pairs\": " +
                                           ToJsonPairs(g.Pairs).TrimEnd().Replace("\n", "\n    ") + "}");
            return JsonRecordEnvelope(recordUid, title, revision, items) + "\n";
        }

        private static string JsonRecordEnvelope(string recordUid, string title, long revision, IEnumerable<string> groupItems) =>
            "{\n" + $"  \"record_uid\": {JsonQuote(recordUid ?? "")},\n  \"title\": {JsonQuote(title ?? "")},\n  \"revision\": {revision},\n" +
            "  \"groups\": [\n" + string.Join(",\n", groupItems) + "\n  ]\n}";

        /// <summary>
        /// The variables of the groups as <c>env</c> or <c>properties</c> text: the same projection as a Keeper Desktop mount
        /// (every group in order, names trimmed, blank names skipped).
        /// </summary>
        /// <exception cref="ArgumentException"><paramref name="format"/> is neither <c>env</c> nor <c>properties</c>.</exception>
        public static string ToMountedText(IEnumerable<FieldTypeKeyValuePairs> groups, string format)
        {
            var pairs = groups.SelectMany(g => g.Pairs)
                .Select(p => KeyValuePairsUtils.NewPair(p.Key, p.Value, p.Notes))
                .Where(p => p.Key.Length > 0).ToList();
            switch ((format ?? "").ToLowerInvariant())
            {
                case "env": return ToEnv(pairs);
                case "properties": return ToProperties(pairs);
                default: throw Error("The format must be env or properties.");
            }
        }

        /// <summary>
        /// Reads files into a variable group of a record: validates the combination of options, reads the files (strict for
        /// replace and merge, lenient for append), picks or creates the group and imports.
        /// </summary>
        /// <param name="record">The property file record.</param>
        /// <param name="files">The files to read; several only with append.</param>
        /// <param name="format">The file format, or <c>null</c> to take it from the file name.</param>
        /// <param name="mode">How to combine the variables with the group.</param>
        /// <param name="group">The group id or name (default: the first group); not with <paramref name="newGroup"/>.</param>
        /// <param name="newGroup">The name of a new group to import into, or <c>null</c>.</param>
        /// <param name="removeKeys">Names to delete (merge only).</param>
        /// <param name="policy">Conflict policy (append only).</param>
        /// <param name="onWarning">Receives a message for every line skipped by the lenient read.</param>
        /// <returns>The group that was changed and the number of variables read.</returns>
        /// <exception cref="ArgumentException">The options do not fit together, or a file or the result is not valid.</exception>
        public static (FieldTypeKeyValuePairs Group, int Imported) ImportFiles(TypedRecord record, IEnumerable<string> files,
            string format, PropertyFileImportMode mode, string group = null, string newGroup = null,
            IEnumerable<string> removeKeys = null, PropertyFileConflictPolicy policy = PropertyFileConflictPolicy.Fail,
            Action<string> onWarning = null)
        {
            var paths = (files ?? Enumerable.Empty<string>()).Where(f => !string.IsNullOrEmpty(f)).ToList();
            if (paths.Count == 0) throw Error("A file is required.");
            if (paths.Count > 1 && mode != PropertyFileImportMode.Append) throw Error("Several files can only be used with the append mode.");
            var remove = (removeKeys ?? Enumerable.Empty<string>()).Select(KeyValuePairsUtils.JsTrim).ToList();
            if (remove.Any(k => k.Length == 0)) throw Error("A name to remove cannot be empty.");
            if (remove.Count > 0 && mode != PropertyFileImportMode.Merge) throw Error("Names can only be removed with the merge mode.");
            if (policy != PropertyFileConflictPolicy.Fail && mode != PropertyFileImportMode.Append) throw Error("A conflict policy can only be used with the append mode.");
            if (newGroup != null && !string.IsNullOrEmpty(group)) throw Error("Give either an existing group or a new group.");
            if (newGroup != null && mode == PropertyFileImportMode.Merge) throw Error("A new group cannot be combined with the merge mode.");

            var incoming = new List<KeyValuePairEntry>();
            foreach (var path in paths)
            {
                if (mode == PropertyFileImportMode.Append)
                {
                    incoming.AddRange(ReadFileLenient(path, out var warnings, format));
                    if (onWarning != null)
                    {
                        foreach (var warning in warnings) onWarning(warning);
                    }
                }
                else
                {
                    incoming.AddRange(ReadFileStrict(path, format));
                }
            }

            if (remove.Intersect(incoming.Select(p => p.Key)).Any()) throw Error("A name cannot be both imported and removed.");

            var groups = RequireGroups(record);
            if (newGroup != null)
            {
                // the new group joins the record only after the import succeeded
                var created = KeyValuePairsUtils.NewGroup(new List<KeyValuePairEntry>(), newGroup);
                ImportVariables(created, incoming, mode, remove, policy);
                groups.Add(created);
                return (created, incoming.Count);
            }

            var target = FindGroup(groups, group);
            ImportVariables(target, incoming, mode, remove, policy);
            return (target, incoming.Count);
        }

        /// <summary>
        /// Creates a new property file record with one group containing the specified variables.
        /// The record is not yet saved in the vault.
        /// </summary>
        /// <param name="vault">The vault used to get the record fields.</param>
        /// <param name="title">The record title (trimmed).</param>
        /// <param name="groupName">The group name (trimmed); may be empty.</param>
        /// <param name="pairs">The variables, saved using the Vault's rules.</param>
        /// <exception cref="ArgumentException">The title is empty or the variables are invalid.</exception>
        public static TypedRecord NewRecord(VaultData vault, string title, string groupName, IEnumerable<KeyValuePairEntry> pairs)
        {
            title = KeyValuePairsUtils.JsTrim(title);
            if (title.Length == 0) throw Error("A title is required.");
            var record = new TypedRecord(KeyValuePairsUtils.PropertyFileRecordType) { Title = title };
            KeeperSecurity.Utils.RecordTypesUtils.AdjustTypedRecord(vault, record);
            var groups = RequireGroups(record);
            var group = KeyValuePairsUtils.NewGroup(new List<KeyValuePairEntry>(), groupName);
            group.Pairs = KeyValuePairsUtils.PersistPairs(pairs ?? Enumerable.Empty<KeyValuePairEntry>(), Context(group));
            groups.Clear();
            groups.Add(group);
            return record;
        }

        /// <summary>The value to display: masked unless <paramref name="unmask"/> (an empty value stays empty).</summary>
        public static string MaskValue(string value, bool unmask) => unmask || string.IsNullOrEmpty(value) ? value ?? "" : Mask;
    }
}
