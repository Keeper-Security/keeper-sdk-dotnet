using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using Tomlyn;

namespace KeeperSecurity.Vault
{
    /// <summary>
    /// Loads "keyValuePairs" groups (propertyFile record type) from inline text, JSON or property files
    /// (.env, .properties, .json, .toml, .yaml, .yml). Each source becomes one group.
    /// </summary>
    public static class KeyValuePairsLoader
    {
        private static readonly HashSet<string> PairProperties =
            new HashSet<string>(new[] { "key", "value", "notes" }, StringComparer.Ordinal);

        private static readonly HashSet<string> GroupProperties =
            new HashSet<string>(new[] { "id", "name", "pairs" }, StringComparer.Ordinal);

        /// <summary>
        /// Minimal JSON text reader: objects -> ordered dictionaries, arrays -> lists,
        /// numbers -> their literal text, true/false -> bool, null -> null.
        /// </summary>
        internal sealed class JsonTextReader
        {
            /// <summary>
            /// Maximum allowed nesting depth for objects and arrays.
            /// Prevents stack overflow during recursive parsing.
            /// </summary>
            internal const int MaxDepth = 100;

            private readonly string _text;
            private int _pos;
            private int _depth;

            public JsonTextReader(string text)
            {
                _text = text ?? "";
            }

            public object ReadDocument()
            {
                var value = ReadValue();
                SkipWhitespace();
                if (_pos < _text.Length) throw Error("unexpected character");
                return value;
            }

            private Exception Error(string message)
            {
                return new FormatException($"{message} at position {_pos}");
            }

            private void SkipWhitespace()
            {
                while (_pos < _text.Length && char.IsWhiteSpace(_text[_pos])) _pos++;
            }

            private object ReadValue()
            {
                SkipWhitespace();
                if (_pos >= _text.Length) throw Error("unexpected end of data");
                switch (_text[_pos])
                {
                    case '{':
                    case '[':
                        if (++_depth > MaxDepth) throw Error($"nesting is deeper than {MaxDepth} levels");
                        try
                        {
                            return _text[_pos] == '{' ? (object) ReadObject() : ReadArray();
                        }
                        finally
                        {
                            _depth--;
                        }

                    case '"': return ReadString();
                    case 't': ReadLiteral("true"); return true;
                    case 'f': ReadLiteral("false"); return false;
                    case 'n': ReadLiteral("null"); return null;
                    default: return ReadNumber();
                }
            }

            private void ReadLiteral(string literal)
            {
                if (string.CompareOrdinal(_text, _pos, literal, 0, literal.Length) != 0) throw Error("invalid token");
                _pos += literal.Length;
            }

            // Accepts only valid JSON numbers. Invalid formats like "1.2.3", "01", and "+1" are rejected.
            private static readonly System.Text.RegularExpressions.Regex NumberPattern = new System.Text.RegularExpressions.Regex(
                @"\G-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", System.Text.RegularExpressions.RegexOptions.Compiled);

            private string ReadNumber()
            {
                var match = NumberPattern.Match(_text, _pos);
                if (!match.Success) throw Error("unexpected character");
                _pos += match.Length;
                return match.Value;
            }

            private Dictionary<string, object> ReadObject()
            {
                var result = new Dictionary<string, object>();
                _pos++;
                SkipWhitespace();
                if (_pos < _text.Length && _text[_pos] == '}')
                {
                    _pos++;
                    return result;
                }

                while (true)
                {
                    SkipWhitespace();
                    if (_pos >= _text.Length || _text[_pos] != '"') throw Error("property name expected");
                    var key = ReadString();
                    SkipWhitespace();
                    if (_pos >= _text.Length || _text[_pos] != ':') throw Error("':' expected");
                    _pos++;
                    result[key] = ReadValue();
                    SkipWhitespace();
                    if (_pos >= _text.Length) throw Error("unexpected end of data");
                    if (_text[_pos] == ',') { _pos++; continue; }
                    if (_text[_pos] == '}') { _pos++; return result; }
                    throw Error("',' or '}' expected");
                }
            }

            private List<object> ReadArray()
            {
                var result = new List<object>();
                _pos++;
                SkipWhitespace();
                if (_pos < _text.Length && _text[_pos] == ']')
                {
                    _pos++;
                    return result;
                }

                while (true)
                {
                    result.Add(ReadValue());
                    SkipWhitespace();
                    if (_pos >= _text.Length) throw Error("unexpected end of data");
                    if (_text[_pos] == ',') { _pos++; continue; }
                    if (_text[_pos] == ']') { _pos++; return result; }
                    throw Error("',' or ']' expected");
                }
            }

            private string ReadString()
            {
                var sb = new StringBuilder();
                _pos++;
                while (_pos < _text.Length)
                {
                    var ch = _text[_pos++];
                    if (ch == '"') return sb.ToString();
                    if (ch != '\\')
                    {
                        sb.Append(ch);
                        continue;
                    }

                    if (_pos >= _text.Length) break;
                    var escaped = _text[_pos++];
                    switch (escaped)
                    {
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (_pos + 4 > _text.Length || !IsHex(_text.Substring(_pos, 4))) throw Error("invalid unicode escape");
                            sb.Append((char) int.Parse(_text.Substring(_pos, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                            _pos += 4;
                            break;
                        default: sb.Append(escaped); break;
                    }
                }

                throw Error("unterminated string");
            }
        }

        private static bool IsHex(string s)
        {
            return s.All(c => Uri.IsHexDigit(c));
        }

        private static bool IsGroup(object obj)
        {
            return obj is IDictionary d && d.Contains("pairs") && d["pairs"] is IList
                   && d.Keys.Cast<object>().All(k => GroupProperties.Contains(k as string ?? ""));
        }

        /// <summary>.env: see <see cref="PropertyFileParsers.ParseEnv"/>. Lines that cannot be used are skipped.</summary>
        public static List<KeyValuePairEntry> ParseEnv(string text) => PropertyFileParsers.ParseEnv(text).Pairs.ToList();

        /// <summary>Java .properties: see <see cref="PropertyFileParsers.ParseProperties"/>. Lines that cannot be used are skipped.</summary>
        public static List<KeyValuePairEntry> ParseProperties(string text) => PropertyFileParsers.ParseProperties(text).Pairs.ToList();

        /// <summary>
        /// Converts parsed JSON content into pairs: an array of <c>{key|label|name, value, notes}</c> objects, or a
        /// name -> value mapping (nested objects flatten as <c>a.b</c>; arrays and nulls are not imported).
        /// </summary>
        /// <exception cref="ArgumentException">An item cannot be used.</exception>
        public static List<KeyValuePairEntry> FromObject(object obj)
        {
            var result = PropertyFileParsers.ParseJsonValue(obj);
            if (!result.Ok)
            {
                throw new ArgumentException(result.Reason);
            }

            if (result.Issues.Count > 0)
            {
                throw new ArgumentException(string.Join(" ", result.Warnings));
            }

            return result.Pairs.ToList();
        }

        /// <summary>
        /// Converts parsed JSON content into groups. Group objects ({"id": "...", "name": "...", "pairs": [...]})
        /// or a list of them are kept as separate groups (a missing id is generated); anything else becomes a single
        /// group called <paramref name="name"/>.
        /// </summary>
        /// <exception cref="ArgumentException">A group id or name is invalid, or an id is repeated.</exception>
        public static List<FieldTypeKeyValuePairs> ToGroups(object obj, string name)
        {
            if (IsGroup(obj))
            {
                obj = new List<object> { obj };
            }

            if (obj is IList list && list.Count > 0 && list.Cast<object>().All(IsGroup))
            {
                var seen = new HashSet<string>(StringComparer.Ordinal);
                var groups = new List<FieldTypeKeyValuePairs>();
                var number = 0;
                foreach (IDictionary g in list)
                {
                    number++;
                    string id = null;
                    if (g.Contains("id") && g["id"] != null)
                    {
                        if (!(g["id"] is string text) || text.Length == 0 || text.Contains("#"))
                        {
                            throw new ArgumentException($"Variable group {number}: \"id\" must be a non-empty string without \"#\".");
                        }

                        id = text;
                    }

                    if (g.Contains("name") && g["name"] != null && !(g["name"] is string))
                    {
                        throw new ArgumentException($"Variable group {number}: \"name\" must be a string.");
                    }

                    var pairsList = (IList) g["pairs"];
                    var group = KeyValuePairsUtils.NewGroup(pairsList.Count == 0 ? new List<KeyValuePairEntry>() : FromObject(pairsList),
                        g.Contains("name") ? g["name"] as string : "", id);
                    if (!seen.Add(group.Id))
                    {
                        throw new ArgumentException($"Variable group {number}: id \"{group.Id}\" is repeated.");
                    }

                    groups.Add(group);
                }

                return groups;
            }

            return new List<FieldTypeKeyValuePairs> { KeyValuePairsUtils.NewGroup(FromObject(obj), name) };
        }

        public static List<FieldTypeKeyValuePairs> FromJson(string json, string name)
        {
            object obj;
            try
            {
                obj = new JsonTextReader(PropertyFileParsers.StripComments(json)).ReadDocument();
            }
            catch (Exception e)
            {
                throw new ArgumentException($"Invalid JSON: {e.Message}");
            }

            return ToGroups(obj, name);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static IDictionary ParseTomlTable(string text)
        {
            return (IDictionary) Normalize(TomlSerializer.Deserialize<Dictionary<string, object>>(text));
        }

        /// <summary>Converts parsed TOML content into plain dictionaries and lists.</summary>
        private static object Normalize(object value)
        {
            switch (value)
            {
                case null:
                    return null;
                case string _:
                    return value;
                case IDictionary d:
                    var dict = new Dictionary<string, object>();
                    foreach (DictionaryEntry e in d)
                    {
                        dict[Convert.ToString(e.Key, CultureInfo.InvariantCulture)] = Normalize(e.Value);
                    }

                    return dict;
                case IEnumerable<KeyValuePair<string, object>> kvs:
                    return kvs.ToDictionary(x => x.Key, x => Normalize(x.Value));
                case IEnumerable items:
                    return items.Cast<object>().Select(Normalize).ToList();
                default:
                    return value;
            }
        }

        /// <summary>
        /// Loads a property file as groups; the format is selected by the file name (.env, .properties, .json, .yaml,
        /// .yml, .toml). The import is strict and all-or-nothing: if any line cannot be imported, a name repeats, or the
        /// file is over 512 KiB or 10,000 variables, nothing is loaded and the errors are listed by line (never with
        /// values). The group is named <paramref name="name"/>, or after the file when omitted.
        /// </summary>
        public static List<FieldTypeKeyValuePairs> ParseFile(string fileName, string name)
        {
            if (fileName.StartsWith("~", StringComparison.Ordinal) && fileName != "~"
                && !fileName.StartsWith("~/", StringComparison.Ordinal) && !fileName.StartsWith("~\\", StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    $"Property file \"{fileName}\": named-user home expansion (~username) is not supported.");
            }

            var path = PropertyFileEditor.ExpandPath(fileName);

            if (!File.Exists(path))
            {
                throw new ArgumentException($"Property file \"{fileName}\" not found");
            }

            var format = PropertyFileParsers.FormatForFile(path);
            if (format == null)
            {
                var extension = Path.GetExtension(path).ToLowerInvariant();
                throw new ArgumentException(
                    $"Property file \"{fileName}\": unsupported type \"{(extension.Length == 0 ? "(none)" : extension)}\". Supported: .env, .properties, .json, .yaml, .yml, .toml");
            }

            byte[] data;
            try
            {
                if (new FileInfo(path).Length > PropertyFileParsers.MaxImportContentBytes)
                {
                    throw new ArgumentException($"Property file \"{fileName}\": the file is larger than {PropertyFileParsers.MaxImportContentBytes} bytes.");
                }

                data = File.ReadAllBytes(path);
            }
            catch (IOException e)
            {
                throw new ArgumentException($"Property file \"{fileName}\" could not be read: {e.Message}", e);
            }
            catch (UnauthorizedAccessException e)
            {
                throw new ArgumentException($"Property file \"{fileName}\" cannot be accessed: {e.Message}", e);
            }

            List<KeyValuePairEntry> pairs;
            try
            {
                pairs = PropertyFileParsers.ParseStrict(format, PropertyFileParsers.DecodeContent(data));
            }
            catch (PropertyFileContentException e)
            {
                throw new ArgumentException($"Property file \"{fileName}\": {e.Message}");
            }

            return new List<FieldTypeKeyValuePairs> { KeyValuePairsUtils.NewGroup(pairs, name ?? Path.GetFileName(path)) };
        }

        /// <summary>
        /// Parses a command line value: "@file" or "$JSON:json" (any other text is an error)
        /// into groups named <paramref name="groupName"/> (files default to the file name). Every group is saved with the Vault's
        /// rules (<see cref="KeyValuePairsUtils.PersistPairs"/>): names are trimmed, identical repeats collapse and a name that
        /// repeats with different values is an error.
        /// </summary>
        public static List<FieldTypeKeyValuePairs> ParseValue(string value, string groupName)
        {
            var groups = ParseValueUnchecked(value, groupName);
            for (var i = 0; i < groups.Count; i++)
            {
                var context = groups.Count > 1 ? $"variable group {i + 1}" : "the group";
                groups[i].Pairs = KeyValuePairsUtils.PersistPairs(groups[i].Pairs, context);
            }

            return groups;
        }

        private static List<FieldTypeKeyValuePairs> ParseValueUnchecked(string value, string groupName)
        {
            if (value.StartsWith("$JSON:", StringComparison.OrdinalIgnoreCase))
            {
                return FromJson(value.Substring(6), groupName ?? "");
            }

            if (value.StartsWith("@", StringComparison.Ordinal))
            {
                return ParseFile(value.Substring(1).Trim(), groupName);
            }

            // Inline "KEY=VALUE; ..." text is not accepted: ';' is a legal character in a value (CONN=Server=a;Database=b),
            // so the text cannot be split safely. The Python Commander accepts only $JSON: here too.
            throw new ArgumentException(
                "use keyValuePairs=$JSON:<groups or variables>, or the \"property-file\" command to edit groups and variables.");
        }
    }
}
