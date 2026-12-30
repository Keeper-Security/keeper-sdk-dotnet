using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using KeeperSecurity.Utils;

namespace KeeperSecurity.Vault
{
    /// <summary>
    /// Helpers for the "keyValuePairs" field type (propertyFile record type).
    /// </summary>
    public static class KeyValuePairsUtils
    {
        private static readonly HashSet<string> PasswordWords = new HashSet<string>(StringComparer.Ordinal)
        {
            "password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "apikey",
            "credential", "credentials", "privatekey", "secretkey", "accesskey",
        };

        private static readonly HashSet<string> PasswordWordPairs = new HashSet<string>(StringComparer.Ordinal)
        {
            "api key", "private key", "secret key", "access key", "client secret",
        };

        /// <summary>The record type that holds "keyValuePairs" variable groups.</summary>
        public const string PropertyFileRecordType = "propertyFile";

        /// <summary>True when <paramref name="recordType"/> is the propertyFile record type.</summary>
        public static bool IsPropertyFileType(string recordType) =>
            string.Equals(recordType, PropertyFileRecordType, StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// Finds the existing group to replace: first by ID, then by name or the first group if the update is a single unnamed group.
        /// Returns -1 if no existing group matches.
        /// </summary>
        /// <exception cref="ArgumentException">Multiple groups have the same name.</exception>
        public static int FindExistingGroup(IList<FieldTypeKeyValuePairs> groups, FieldTypeKeyValuePairs update, bool singleUpdate)
        {
            if (!string.IsNullOrEmpty(update.Id))
            {
                for (var i = 0; i < groups.Count; i++)
                {
                    if (string.Equals(groups[i].Id, update.Id, StringComparison.Ordinal)) return i;
                }
            }

            if (!string.IsNullOrEmpty(update.Name)) return FindGroupIndex(groups, update.Name);
            return singleUpdate && groups.Count > 0 ? 0 : -1;
        }

        /// <summary>
        /// Keeps the replaced group's ID and name unless matched by ID.
        /// </summary>
        public static void AdoptExistingGroup(FieldTypeKeyValuePairs existing, FieldTypeKeyValuePairs update)
        {
            if (!string.Equals(existing.Id, update.Id, StringComparison.Ordinal))
            {
                update.Name = existing.Name;
                update.Id = existing.Id;
            }
        }

        /// <summary>
        /// Index of the group named by <paramref name="selector"/>: its id, otherwise its name when exactly one group
        /// has it (an exact match first, then a case-insensitive one). An empty selector selects the first group.
        /// Returns -1 when nothing matches.
        /// </summary>
        /// <exception cref="ArgumentException">More than one group has the name; the message lists the group ids.</exception>
        public static int FindGroupIndex(IList<FieldTypeKeyValuePairs> groups, string selector)
        {
            if (groups == null || groups.Count == 0) return -1;
            if (string.IsNullOrEmpty(selector)) return 0;

            for (var i = 0; i < groups.Count; i++)
            {
                if (!string.IsNullOrEmpty(groups[i]?.Id) && string.Equals(groups[i].Id, selector, StringComparison.Ordinal)) return i;
            }

            foreach (var comparison in new[] { StringComparison.Ordinal, StringComparison.OrdinalIgnoreCase })
            {
                var matches = Enumerable.Range(0, groups.Count)
                    .Where(i => groups[i] != null && string.Equals(groups[i].Name ?? "", selector, comparison))
                    .ToList();
                if (matches.Count == 1) return matches[0];
                if (matches.Count > 1)
                {
                    throw new ArgumentException(
                        $"More than one variable group is named \"{selector}\". Use the group id: " +
                        string.Join(", ", matches.Select(i => groups[i].Id)));
                }
            }

            return -1;
        }

        /// <summary>A group holds at most this many variables.</summary>
        public const int MaxVariables = 10000;

        // ECMAScript WhiteSpace + LineTerminator: exactly what the Vault's String.prototype.trim() removes.
        // C# Trim() differs: it also removes U+001C-U+001F and U+0085 but keeps U+FEFF.
        internal static readonly char[] JsWhitespaceChars =
            ("\t\n\u000b\u000c\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a" +
             "\u2028\u2029\u202f\u205f\u3000\ufeff").ToCharArray();

        /// <summary>Trims like JavaScript's <c>String.prototype.trim()</c>, as the Keeper Vault does.</summary>
        public static string JsTrim(string text) => text?.Trim(JsWhitespaceChars) ?? "";

        /// <summary>
        /// The Vault's save normalization of a group's variables (<c>toPersistablePairs</c>): names are trimmed and rows
        /// without a name are dropped. A later row is dropped when its name was seen before with the same value as the
        /// first row of that name; any other repeat is kept (it is a conflict). Values and notes are kept as written.
        /// </summary>
        public static List<KeyValuePairEntry> CollapseIdentical(IEnumerable<KeyValuePairEntry> pairs)
        {
            var firstValue = new Dictionary<string, string>(StringComparer.Ordinal);
            var result = new List<KeyValuePairEntry>();
            foreach (var pair in pairs ?? Enumerable.Empty<KeyValuePairEntry>())
            {
                var key = JsTrim(pair?.Key);
                if (key.Length == 0) continue;
                var value = pair.Value ?? "";
                if (firstValue.TryGetValue(key, out var first) && string.Equals(first, value, StringComparison.Ordinal)) continue;
                if (!firstValue.ContainsKey(key)) firstValue[key] = value;
                result.Add(new KeyValuePairEntry { Key = key, Value = value, Notes = pair.Notes ?? "", ExtensionData = pair.ExtensionData });
            }

            return result;
        }

        /// <summary>Names that repeat with values that differ (compared after trimming), in order of first appearance.</summary>
        public static List<string> FindConflictingKeys(IEnumerable<KeyValuePairEntry> pairs)
        {
            var values = new List<(string Key, HashSet<string> Values)>();
            var index = new Dictionary<string, int>(StringComparer.Ordinal);
            var counts = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var pair in pairs ?? Enumerable.Empty<KeyValuePairEntry>())
            {
                var key = JsTrim(pair?.Key);
                if (key.Length == 0) continue;
                if (!index.TryGetValue(key, out var i))
                {
                    i = values.Count;
                    index[key] = i;
                    values.Add((key, new HashSet<string>(StringComparer.Ordinal)));
                    counts[key] = 0;
                }

                counts[key]++;
                values[i].Values.Add(JsTrim(pair.Value));
            }

            return values.Where(x => counts[x.Key] > 1 && x.Values.Count > 1).Select(x => x.Key).ToList();
        }

        /// <summary>
        /// Saves a group the way the Vault editor does: normalizes it with <see cref="CollapseIdentical"/>, then refuses
        /// names that repeat with different values and groups over <see cref="MaxVariables"/> variables.
        /// </summary>
        /// <exception cref="ArgumentException">A name repeats with different values, or there are too many variables.</exception>
        public static List<KeyValuePairEntry> PersistPairs(IEnumerable<KeyValuePairEntry> pairs, string context = "the group")
        {
            var result = CollapseIdentical(pairs);
            var conflicts = FindConflictingKeys(result);
            if (conflicts.Count > 0)
            {
                throw new ArgumentException(
                    $"Variable names repeat with different values in {context}: {string.Join(", ", conflicts)}. " +
                    "The Keeper Vault does not save a group like this; keep one value per name.");
            }

            if (result.Count > MaxVariables)
            {
                throw new ArgumentException($"A variable group can hold at most {MaxVariables} variables.");
            }

            return result;
        }

        /// <summary>
        /// Creates a new pair; the key is trimmed.
        /// </summary>
        public static KeyValuePairEntry NewPair(string key, string value = "", string notes = "")
        {
            return new KeyValuePairEntry
            {
                Key = JsTrim(key),
                Value = value ?? "",
                Notes = notes ?? "",
            };
        }

        /// <summary>
        /// Creates a new group with a generated id.
        /// </summary>
        public static FieldTypeKeyValuePairs NewGroup(List<KeyValuePairEntry> pairs, string name = "", string id = null)
        {
            return new FieldTypeKeyValuePairs
            {
                Id = string.IsNullOrEmpty(id) ? CryptoUtils.GenerateUid() : id,
                Name = JsTrim(name),
                Pairs = pairs ?? new List<KeyValuePairEntry>(),
            };
        }

        /// <summary>
        /// Parses inline <c>KEY=VALUE</c> entries separated by ';' or new lines.
        /// </summary>
        /// <exception cref="ArgumentException">An entry has an empty key.</exception>
        public static List<KeyValuePairEntry> ParseText(string text)
        {
            var pairs = new List<KeyValuePairEntry>();
            if (string.IsNullOrEmpty(text)) return pairs;

            foreach (var line in text.Split('\n'))
            {
                foreach (var part in line.Split(';'))
                {
                    var entry = JsTrim(part);
                    if (entry.Length == 0) continue;
                    var eq = entry.IndexOf('=');
                    var key = eq >= 0 ? entry.Substring(0, eq) : entry;
                    if (JsTrim(key).Length == 0)
                    {
                        throw new ArgumentException("Invalid key/value pair: the key cannot be empty.");
                    }

                    pairs.Add(NewPair(key, eq >= 0 ? JsTrim(entry.Substring(eq + 1)) : ""));
                }
            }

            return pairs;
        }

        /// <summary>
        /// Splits a key on non-alphanumerics and camelCase: "dbAdmin_PASSWORD" -> db, admin, password
        /// </summary>
        private static List<string> KeyWords(string key)
        {
            var words = new List<string>();
            var current = new StringBuilder();
            var prev = '\0';
            foreach (var ch in key ?? "")
            {
                if (!char.IsLetterOrDigit(ch))
                {
                    if (current.Length > 0) words.Add(current.ToString());
                    current.Clear();
                }
                else if (char.IsUpper(ch) && char.IsLower(prev) && current.Length > 0)
                {
                    words.Add(current.ToString());
                    current.Clear();
                    current.Append(ch);
                }
                else
                {
                    current.Append(ch);
                }

                prev = ch;
            }

            if (current.Length > 0) words.Add(current.ToString());
            return words.Select(x => x.ToLowerInvariant()).ToList();
        }

        /// <summary>
        /// True when the key names a password-type value, e.g. DB_PASSWORD, apiKey, client-secret.
        /// </summary>
        public static bool IsPasswordKey(string key)
        {
            var words = KeyWords(key);
            if (words.Any(w => PasswordWords.Contains(w))) return true;
            for (var i = 0; i + 1 < words.Count; i++)
            {
                if (PasswordWordPairs.Contains(words[i] + " " + words[i + 1])) return true;
            }

            return false;
        }

        /// <summary>
        /// Splits pairs into plain pairs and password pairs based on the key name.
        /// </summary>
        public static void SplitPasswordPairs(IEnumerable<KeyValuePairEntry> pairs,
            out List<KeyValuePairEntry> plain, out List<KeyValuePairEntry> passwords)
        {
            plain = new List<KeyValuePairEntry>();
            passwords = new List<KeyValuePairEntry>();
            foreach (var pair in pairs)
            {
                (IsPasswordKey(pair.Key) ? passwords : plain).Add(pair);
            }
        }

        /// <summary>
        /// Exports a group as <c>KEY=VALUE; KEY2=VALUE2</c>.
        /// </summary>
        public static string ExportGroup(FieldTypeKeyValuePairs group)
        {
            if (group?.Pairs == null) return "";
            return string.Join("; ", group.Pairs
                .Where(p => p != null && (!string.IsNullOrEmpty(p.Key) || !string.IsNullOrEmpty(p.Value)))
                .Select(p => $"{p.Key}={p.Value}"));
        }

        /// <summary>
        /// Returns a copy of the group with every value masked (a variable is never masked differently because of its name).
        /// </summary>
        public static FieldTypeKeyValuePairs MaskGroup(FieldTypeKeyValuePairs group, bool unmask = false)
        {
            return new FieldTypeKeyValuePairs
            {
                Id = group.Id,
                Name = group.Name,
                Pairs = group.Pairs?.Select(pair => new KeyValuePairEntry
                {
                    Key = pair.Key,
                    Value = RecordSecurity.Mask(pair.Value, unmask),
                    Notes = pair.Notes,
                    ExtensionData = pair.ExtensionData,
                }).ToList() ?? new List<KeyValuePairEntry>(),
                ExtensionData = group.ExtensionData,
            };
        }

        /// <summary>
        /// Converts a <c>[NAME=]FILE</c> argument into a field key and value:
        /// <c>keyValuePairs</c> / <c>@FILE</c>, or <c>f.keyValuePairs.NAME</c> / <c>@FILE</c> when NAME is given.
        /// '=' separates NAME only when the whole argument is not an existing file.
        /// </summary>
        public static void GetFileFieldSpec(string file, out string fieldKey, out string value)
        {
            var eq = file.IndexOf('=');
            if (eq <= 0 || System.IO.File.Exists(file))
            {
                fieldKey = "keyValuePairs";
                value = $"@{file}";
            }
            else
            {
                fieldKey = $"f.keyValuePairs.{file.Substring(0, eq)}";
                value = $"@{file.Substring(eq + 1)}";
            }
        }
    }
}
