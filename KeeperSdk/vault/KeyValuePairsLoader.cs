using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using Tomlyn;
using YamlDotNet.Serialization;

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

        private static string ToStr(object value)
        {
            switch (value)
            {
                case null: return "";
                case string s: return s;
                case bool b: return b ? "true" : "false";
                case IDictionary _:
                case IList _:
                    return ToJson(value);
                case IFormattable f: return f.ToString(null, CultureInfo.InvariantCulture);
                default: return value.ToString();
            }
        }

        /// <summary>
        /// Minimal JSON text reader: objects -> ordered dictionaries, arrays -> lists,
        /// numbers -> their literal text, true/false -> bool, null -> null.
        /// </summary>
        private sealed class JsonTextReader
        {
            private readonly string _text;
            private int _pos;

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
                    case '{': return ReadObject();
                    case '[': return ReadArray();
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

            private string ReadNumber()
            {
                var start = _pos;
                while (_pos < _text.Length && "+-0123456789.eE".IndexOf(_text[_pos]) >= 0) _pos++;
                if (_pos == start) throw Error("unexpected character");
                return _text.Substring(start, _pos - start);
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

        private static string ToJson(object value)
        {
            switch (value)
            {
                case null: return "null";
                case string s: return JsonQuote(s);
                case bool b: return b ? "true" : "false";
                case IDictionary d:
                    return "{" + string.Join(",", d.Cast<DictionaryEntry>()
                        .Select(e => JsonQuote(ToStr(e.Key)) + ":" + ToJson(e.Value))) + "}";
                case IEnumerable items:
                    return "[" + string.Join(",", items.Cast<object>().Select(ToJson)) + "]";
                case IFormattable f: return f.ToString(null, CultureInfo.InvariantCulture);
                default: return JsonQuote(value.ToString());
            }
        }

        private static string JsonQuote(string s)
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
                        if (ch < ' ') sb.Append("\\u").Append(((int) ch).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(ch);
                        break;
                }
            }

            return sb.Append('"').ToString();
        }

        private static bool IsEmptyContainer(object value)
        {
            return (value is IDictionary d && d.Count == 0) || (value is IList l && !(value is string) && l.Count == 0);
        }

        private static bool IsPairObject(object obj)
        {
            return obj is IDictionary d && d.Contains("key") && d.Keys.Cast<object>().All(k => PairProperties.Contains(k as string ?? ""));
        }

        private static bool IsGroup(object obj)
        {
            return obj is IDictionary d && d["pairs"] is IList
                   && d.Keys.Cast<object>().All(k => GroupProperties.Contains(k as string ?? ""));
        }

        private static void Flatten(string prefix, object value, List<KeyValuePairEntry> pairs)
        {
            if (value is IDictionary d && d.Count > 0)
            {
                foreach (DictionaryEntry e in d)
                {
                    var k = ToStr(e.Key);
                    Flatten(prefix.Length > 0 ? $"{prefix}.{k}" : k, e.Value, pairs);
                }
            }
            else if (value is IList l && !(value is string) && l.Count > 0)
            {
                for (var i = 0; i < l.Count; i++)
                {
                    Flatten($"{prefix}[{i}]", l[i], pairs);
                }
            }
            else if (prefix.Length > 0)
            {
                pairs.Add(KeyValuePairsUtils.NewPair(prefix, IsEmptyContainer(value) ? "" : ToStr(value)));
            }
        }

        /// <summary>
        /// Converts parsed JSON content into pairs: a pair object, a list of pair objects,
        /// or a key -> value mapping (nested keys are flattened: address.city).
        /// </summary>
        public static List<KeyValuePairEntry> FromObject(object obj)
        {
            if (IsPairObject(obj))
            {
                obj = new List<object> { obj };
            }

            if (obj is IList list)
            {
                var invalid = list.Cast<object>().FirstOrDefault(x => !IsPairObject(x));
                if (invalid != null || list.Count > 0 && list.Cast<object>().Any(x => x == null))
                {
                    throw new ArgumentException(
                        $"Invalid key/value pair: {ToJson(invalid)}. Expected an object like {{\"key\": \"...\", \"value\": \"...\"}}");
                }

                return list.Cast<IDictionary>().Select(x => KeyValuePairsUtils.NewPair(
                    ToStr(x["key"]), ToStr(x.Contains("value") ? x["value"] : null),
                    ToStr(x.Contains("notes") ? x["notes"] : null))).ToList();
            }

            if (obj is IDictionary)
            {
                var pairs = new List<KeyValuePairEntry>();
                Flatten("", obj, pairs);
                return pairs;
            }

            throw new ArgumentException("Expected an object or an array of {\"key\": \"...\", \"value\": \"...\"} objects");
        }

        /// <summary>
        /// Converts parsed JSON content into groups. Group objects ({"name": "...", "pairs": [...]})
        /// or a list of them are kept as separate groups; anything else becomes a single group called <paramref name="name"/>.
        /// </summary>
        public static List<FieldTypeKeyValuePairs> ToGroups(object obj, string name)
        {
            if (IsGroup(obj))
            {
                obj = new List<object> { obj };
            }

            if (obj is IList list && list.Count > 0 && list.Cast<object>().All(IsGroup))
            {
                return list.Cast<IDictionary>().Select(g => KeyValuePairsUtils.NewGroup(
                    FromObject(g["pairs"]),
                    g.Contains("name") ? ToStr(g["name"]) : "",
                    g.Contains("id") ? ToStr(g["id"]) : null)).ToList();
            }

            return new List<FieldTypeKeyValuePairs> { KeyValuePairsUtils.NewGroup(FromObject(obj), name) };
        }

        public static List<FieldTypeKeyValuePairs> FromJson(string json, string name)
        {
            object obj;
            try
            {
                obj = new JsonTextReader(json).ReadDocument();
            }
            catch (Exception e)
            {
                throw new ArgumentException($"Invalid JSON: {e.Message}");
            }

            return ToGroups(obj, name);
        }

        private static string Unquote(string value)
        {
            if (value.Length >= 2 && value[0] == value[value.Length - 1] && (value[0] == '"' || value[0] == '\''))
            {
                var inner = value.Substring(1, value.Length - 2);
                if (value[0] == '"')
                {
                    inner = inner.Replace("\\n", "\n").Replace("\\\"", "\"").Replace("\\\\", "\\");
                }

                return inner;
            }

            return value;
        }

        private static string[] SplitLines(string text)
        {
            return text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        }

        /// <summary>
        /// dotenv: KEY=VALUE lines, # comments, optional "export" prefix.
        /// In unquoted values '#' starts a comment only after whitespace.
        /// </summary>
        public static List<KeyValuePairEntry> ParseEnv(string text)
        {
            var pairs = new List<KeyValuePairEntry>();
            foreach (var raw in SplitLines(text))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                if (line.StartsWith("export ", StringComparison.Ordinal))
                {
                    line = line.Substring(7).TrimStart();
                }

                var eq = line.IndexOf('=');
                if (eq < 0) continue;
                var key = line.Substring(0, eq);
                if (key.Trim().Length == 0) continue;
                var value = line.Substring(eq + 1).Trim();
                if (value.Length > 0 && (value[0] == '"' || value[0] == '\''))
                {
                    var quote = value[0];
                    var end = value.IndexOf(quote, 1);
                    while (end > 0 && quote == '"' && value[end - 1] == '\\')
                    {
                        end = value.IndexOf(quote, end + 1);
                    }

                    if (end > 0)
                    {
                        value = Unquote(value.Substring(0, end + 1));
                    }
                }
                else
                {
                    for (var i = 1; i < value.Length; i++)
                    {
                        if (value[i] == '#' && char.IsWhiteSpace(value[i - 1]))
                        {
                            value = value.Substring(0, i).TrimEnd();
                            break;
                        }
                    }
                }

                pairs.Add(KeyValuePairsUtils.NewPair(key, value));
            }

            return pairs;
        }

        /// <summary>Skips comments and joins lines ending with an odd number of backslashes.</summary>
        private static List<string> JoinContinuedLines(string text)
        {
            var lines = new List<string>();
            var buffer = new StringBuilder();
            var continued = false;
            foreach (var raw in SplitLines(text))
            {
                var line = continued ? raw.Trim() : raw.TrimStart();
                if (!continued && (line.Length == 0 || line[0] == '#' || line[0] == '!')) continue;
                var trailing = line.Length - line.TrimEnd('\\').Length;
                if (trailing % 2 == 1)
                {
                    buffer.Append(line.Substring(0, line.Length - 1));
                    continued = true;
                    continue;
                }

                lines.Add(buffer + line);
                buffer.Clear();
                continued = false;
            }

            if (continued) lines.Add(buffer.ToString());
            return lines;
        }

        private static bool IsHex(string s)
        {
            return s.All(c => Uri.IsHexDigit(c));
        }

        /// <summary>Decodes Java .properties escapes: \t \n \r \f, \uXXXX; any other \X is X.</summary>
        private static string UnescapeProperty(string text)
        {
            var sb = new StringBuilder();
            var i = 0;
            while (i < text.Length)
            {
                var ch = text[i];
                if (ch != '\\' || i + 1 >= text.Length)
                {
                    sb.Append(ch);
                    i++;
                    continue;
                }

                var escaped = text[i + 1];
                var code = i + 6 <= text.Length ? text.Substring(i + 2, 4) : "";
                if (escaped == 'u' && code.Length == 4 && IsHex(code))
                {
                    sb.Append((char) int.Parse(code, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    i += 6;
                    continue;
                }

                switch (escaped)
                {
                    case 't': sb.Append('\t'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 'f': sb.Append('\f'); break;
                    default: sb.Append(escaped); break;
                }

                i += 2;
            }

            return sb.ToString();
        }

        /// <summary>Java .properties: '=', ':' or whitespace separators, #/! comments, line continuation.</summary>
        public static List<KeyValuePairEntry> ParseProperties(string text)
        {
            var pairs = new List<KeyValuePairEntry>();
            foreach (var line in JoinContinuedLines(text))
            {
                var keyEnd = line.Length;
                var i = 0;
                while (i < line.Length)
                {
                    var ch = line[i];
                    if (ch == '\\')
                    {
                        i += 2;
                        continue;
                    }

                    if (ch == '=' || ch == ':' || char.IsWhiteSpace(ch))
                    {
                        keyEnd = i;
                        break;
                    }

                    i++;
                }

                keyEnd = Math.Min(keyEnd, line.Length);
                var rest = line.Substring(keyEnd).TrimStart();
                if (rest.Length > 0 && (rest[0] == '=' || rest[0] == ':'))
                {
                    rest = rest.Substring(1).TrimStart();
                }

                var key = UnescapeProperty(line.Substring(0, keyEnd));
                if (key.Length > 0)
                {
                    pairs.Add(KeyValuePairsUtils.NewPair(key, UnescapeProperty(rest)));
                }
            }

            return pairs;
        }

        /// <summary>Converts parsed YAML/TOML content into plain dictionaries and lists.</summary>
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
                        dict[ToStr(e.Key)] = Normalize(e.Value);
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

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static object ParseYaml(string text)
        {
            try
            {
                var data = new DeserializerBuilder().Build().Deserialize<object>(text);
                return data == null ? new List<object>() : Normalize(data);
            }
            catch (Exception e)
            {
                throw new ArgumentException($"Invalid YAML: {e.Message}");
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static object ParseToml(string text)
        {
            try
            {
                return Normalize(TomlSerializer.Deserialize<Dictionary<string, object>>(text));
            }
            catch (Exception e)
            {
                throw new ArgumentException($"Invalid TOML: {e.Message}");
            }
        }

        /// <summary>
        /// Loads a property file as groups; the format is selected by file extension
        /// (.env, .properties, .json). The group is named <paramref name="name"/> or, when omitted, after the file.
        /// </summary>
        public static List<FieldTypeKeyValuePairs> ParseFile(string fileName, string name)
        {
            var path = fileName;
            if (path == "~" || path.StartsWith("~/", StringComparison.Ordinal)
                            || path.StartsWith("~\\", StringComparison.Ordinal))
            {
                path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    path.Substring(1).TrimStart('/', '\\'));
            }
            else if (path.StartsWith("~", StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    $"Property file \"{fileName}\": named-user home expansion (~username) is not supported.");
            }

            if (!File.Exists(path))
            {
                throw new ArgumentException($"Property file \"{fileName}\" not found");
            }

            var extension = Path.GetExtension(path).ToLowerInvariant();
            if (extension.Length == 0 && string.Equals(Path.GetFileName(path), ".env", StringComparison.OrdinalIgnoreCase))
            {
                extension = ".env";
            }

            var groupName = name ?? Path.GetFileName(path);
            string content;
            try
            {
                content = File.ReadAllText(path, new UTF8Encoding(false));
            }
            catch (IOException e)
            {
                throw new ArgumentException($"Property file \"{fileName}\" could not be read: {e.Message}", e);
            }
            catch (UnauthorizedAccessException e)
            {
                throw new ArgumentException($"Property file \"{fileName}\" cannot be accessed: {e.Message}", e);
            }

            try
            {
                switch (extension)
                {
                    case ".env":
                        return new List<FieldTypeKeyValuePairs> { KeyValuePairsUtils.NewGroup(ParseEnv(content), groupName) };
                    case ".properties":
                        return new List<FieldTypeKeyValuePairs> { KeyValuePairsUtils.NewGroup(ParseProperties(content), groupName) };
                    case ".json":
                        return FromJson(content, groupName);
                    case ".yaml":
                    case ".yml":
                        return ToGroups(ParseYaml(content), groupName);
                    case ".toml":
                        return ToGroups(ParseToml(content), groupName);
                    default:
                        throw new ArgumentException(
                            $"unsupported type \"{(extension.Length == 0 ? "(none)" : extension)}\". Supported: .env, .properties, .json, .yaml, .yml, .toml");
                }
            }
            catch (ArgumentException e)
            {
                throw new ArgumentException($"Property file \"{fileName}\": {e.Message}");
            }
        }

        /// <summary>
        /// Parses a command line value: "@file", "$JSON:json" or inline "KEY=VALUE; KEY2=VALUE2" text
        /// into groups named <paramref name="groupName"/> (files default to the file name).
        /// </summary>
        public static List<FieldTypeKeyValuePairs> ParseValue(string value, string groupName)
        {
            if (value.StartsWith("$JSON:", StringComparison.OrdinalIgnoreCase))
            {
                return FromJson(value.Substring(6), groupName ?? "");
            }

            if (value.StartsWith("@", StringComparison.Ordinal))
            {
                return ParseFile(value.Substring(1).Trim(), groupName);
            }

            return new List<FieldTypeKeyValuePairs>
            {
                KeyValuePairsUtils.NewGroup(KeyValuePairsUtils.ParseText(value), groupName ?? "")
            };
        }
    }
}
