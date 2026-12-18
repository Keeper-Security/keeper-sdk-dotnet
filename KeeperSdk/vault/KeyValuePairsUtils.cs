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

        /// <summary>
        /// Creates a new pair; the key is trimmed.
        /// </summary>
        public static KeyValuePairEntry NewPair(string key, string value = "", string notes = "")
        {
            return new KeyValuePairEntry
            {
                Key = (key ?? "").Trim(),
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
                Name = (name ?? "").Trim(),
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
                    var entry = part.Trim();
                    if (entry.Length == 0) continue;
                    var eq = entry.IndexOf('=');
                    var key = eq >= 0 ? entry.Substring(0, eq) : entry;
                    if (key.Trim().Length == 0)
                    {
                        throw new ArgumentException($"Invalid key/value pair \"{entry}\": key cannot be empty");
                    }

                    pairs.Add(NewPair(key, eq >= 0 ? entry.Substring(eq + 1).Trim() : ""));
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
        /// Returns a copy of the group with the values of password-type keys masked.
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
                    Value = IsPasswordKey(pair.Key) ? RecordSecurity.Mask(pair.Value, unmask) : pair.Value,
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
