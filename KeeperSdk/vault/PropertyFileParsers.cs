using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using YamlDotNet.RepresentationModel;

namespace KeeperSecurity.Vault
{
    /// <summary>The values of <see cref="PropertyFileIssue.Code"/>.</summary>
    public static class PropertyFileIssueCodes
    {
        /// <summary>A line that is not a <c>KEY=VALUE</c> line.</summary>
        public const string MissingSeparator = "missing_separator";

        /// <summary>A variable with an empty name.</summary>
        public const string EmptyKey = "empty_key";

        /// <summary>Syntax the format does not support here.</summary>
        public const string UnsupportedSyntax = "unsupported_syntax";

        /// <summary>A value that is not a single value (a list, empty or nested).</summary>
        public const string UnsupportedValue = "unsupported_value";

        /// <summary>A value that cannot be used.</summary>
        public const string InvalidValue = "invalid_value";

        /// <summary>Content that cannot be parsed.</summary>
        public const string InvalidSyntax = "invalid_syntax";

        /// <summary>A variable name that repeats.</summary>
        public const string DuplicateKey = "duplicate_key";

        /// <summary>No variables found.</summary>
        public const string EmptyContent = "empty_content";

        /// <summary>Content over the size limit.</summary>
        public const string TooLarge = "too_large";

        /// <summary>More variables than a group can hold.</summary>
        public const string TooManyVariables = "too_many_variables";

        /// <summary>Content that is not UTF-8 text.</summary>
        public const string BinaryContent = "binary_content";

        /// <summary>Content that looks like HTML or XML.</summary>
        public const string MarkupContent = "markup_content";
    }

    /// <summary>A line or item the parser could not use. Never carries a key, a value or source text.</summary>
    public sealed class PropertyFileIssue
    {
        /// <summary>One of the <see cref="PropertyFileIssueCodes"/> values.</summary>
        public string Code { get; set; }
        /// <summary>1-based source line.</summary>
        public int? Line { get; set; }
        /// <summary>0-based item index (JSON arrays).</summary>
        public int? Index { get; set; }
        /// <summary>Line of the first occurrence of a repeated name.</summary>
        public int? FirstLine { get; set; }
        /// <summary>Index of the first occurrence of a repeated name.</summary>
        public int? FirstIndex { get; set; }
        /// <summary>The limit that was exceeded.</summary>
        public int? Limit { get; set; }
    }

    /// <summary>Result of parsing a property file: the variables, where each came from, and what was skipped.</summary>
    public sealed class PropertyFileParseResult
    {
        public bool Ok { get; set; }
        public List<KeyValuePairEntry> Pairs { get; } = new List<KeyValuePairEntry>();
        /// <summary>Source line or index of each pair (same order as <see cref="Pairs"/>).</summary>
        public List<PropertyFileIssue> Positions { get; } = new List<PropertyFileIssue>();
        public List<PropertyFileIssue> Issues { get; } = new List<PropertyFileIssue>();
        public List<string> Warnings { get; } = new List<string>();
        public string Reason { get; set; } = "";

        internal static PropertyFileParseResult Failure(string reason, IEnumerable<PropertyFileIssue> issues = null)
        {
            var result = new PropertyFileParseResult { Ok = false, Reason = reason };
            if (issues != null) result.Issues.AddRange(issues);
            return result;
        }

        internal void Add(string key, string value, IEnumerable<string> notes, PropertyFileIssue position)
        {
            var noteList = notes?.ToList();
            Pairs.Add(new KeyValuePairEntry
            {
                Key = key, Value = value, Notes = noteList != null && noteList.Count > 0 ? string.Join("\n", noteList) : ""
            });
            Positions.Add(position ?? new PropertyFileIssue());
        }

        internal void Skip(int? line, string code, string warning)
        {
            Warnings.Add(line.HasValue ? $"Line {line}: {warning}" : warning);
            Issues.Add(new PropertyFileIssue { Code = code, Line = line });
        }
    }

    /// <summary>The content is not a valid property file. Lists positions only, never keys, values or line text.</summary>
    public sealed class PropertyFileContentException : ArgumentException
    {
        public IReadOnlyList<PropertyFileIssue> Errors { get; }
        public int ErrorCount { get; }

        internal PropertyFileContentException(IReadOnlyList<PropertyFileIssue> errors, int errorCount)
            : base(PropertyFileParsers.DescribeErrors(errors, errorCount))
        {
            Errors = errors;
            ErrorCount = errorCount;
        }
    }

    /// <summary>
    /// Parsers for property files (.env, .properties, .json, .yaml, .toml), ported from the Keeper Vault's
    /// property-file parsers so that a file imported here produces the same variables as the Vault.
    /// </summary>
    public static class PropertyFileParsers
    {
        /// <summary>Largest content a strict import accepts (half the Vault's 1 MiB frame limit).</summary>
        public const int MaxImportContentBytes = 512 * 1024;
        /// <summary>Most errors a strict import reports.</summary>
        public const int MaxImportErrors = 50;
        private const int MaxFlattenedNodes = 100_000;

        /// <summary>
        /// Checks whether [ or { nesting exceeds the maximum JSON depth.
        /// Ignores quoted text and comments. Prevents stack overflow in YAML and TOML parsing.
        /// </summary>
        private static bool IsNestedTooDeeply(string content)
        {
            var depth = 0;
            var quote = '\0';
            foreach (var ch in content)
            {
                if (ch == '\n')
                {
                    quote = '\0';
                    continue;
                }

                if (quote != '\0')
                {
                    if (ch == quote) quote = '\0';
                }
                else if (ch == '"' || ch == '\'')
                {
                    quote = ch;
                }
                else if (ch == '[' || ch == '{')
                {
                    if (++depth > KeyValuePairsLoader.JsonTextReader.MaxDepth) return true;
                }
                else if ((ch == ']' || ch == '}') && depth > 0)
                {
                    depth--;
                }
            }

            return false;
        }

        public static readonly string[] Formats = { "env", "properties", "json", "yaml", "toml" };

        private static readonly string Ws = "[" + string.Concat(KeyValuePairsUtils.JsWhitespaceChars.Select(c => "\\u" + ((int) c).ToString("x4"))) + "]";
        private const string JsDot = "[^\\n\\r\\u2028\\u2029]";
        private static readonly Regex LineSplit = new Regex("\r\n|\r|\n", RegexOptions.Compiled);
        private static readonly Regex ExportPrefix = new Regex("^export" + Ws + "+", RegexOptions.Compiled);
        private static readonly Regex InlineComment = new Regex(Ws + "+#" + JsDot + "*\\z", RegexOptions.Compiled);
        private static readonly Regex OnlyEquals = new Regex("^=+$", RegexOptions.Compiled);
        private static readonly Regex EnvEscape = new Regex("\\\\([nrt\"\\\\])", RegexOptions.Compiled);
        private static readonly Regex Markup = new Regex("^<(!DOCTYPE|[?!]xml|/?html(?:" + Ws + "|>))",
            RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static string Trim(string s) => KeyValuePairsUtils.JsTrim(s);
        private static string TrimStart(string s) => (s ?? "").TrimStart(KeyValuePairsUtils.JsWhitespaceChars);
        private static string TrimEnd(string s) => (s ?? "").TrimEnd(KeyValuePairsUtils.JsWhitespaceChars);

        /// <summary>True when the content looks like HTML or XML rather than a property file.</summary>
        public static bool LooksLikeMarkup(string content) => Markup.IsMatch(TrimStart(content));

        /// <summary>The format named by a file name (<c>.env</c>, <c>.env.*</c>, .properties, .json, .yaml, .yml, .toml), or null.</summary>
        public static string FormatForFile(string path)
        {
            var name = Path.GetFileName(path ?? "").ToLowerInvariant();
            if (name == ".env" || name.StartsWith(".env.", StringComparison.Ordinal)) return "env";
            switch (Path.GetExtension(name))
            {
                case ".env": return "env";
                case ".properties": return "properties";
                case ".json": return "json";
                case ".yaml":
                case ".yml": return "yaml";
                case ".toml": return "toml";
                default: return null;
            }
        }

        /// <summary>UTF-8 text with a leading BOM removed; undecodable bytes become U+FFFD (rejected later as binary).</summary>
        public static string DecodeContent(byte[] data)
        {
            var text = new UTF8Encoding(false, false).GetString(data);
            return text.Length > 0 && text[0] == '\ufeff' ? text.Substring(1) : text;
        }

        /// <summary>Parses content leniently: lines that cannot be used are skipped and reported in the result.</summary>
        public static PropertyFileParseResult Parse(string format, string content)
        {
            content ??= "";
            switch ((format ?? "").ToLowerInvariant())
            {
                case "env": return ParseEnv(content);
                case "properties": return ParseProperties(content);
                case "json": return ParseJson(content);
                case "yaml": return ParseYaml(content);
                case "toml": return ParseToml(content);
                default:
                    throw new ArgumentException($"Unsupported format \"{format}\". Supported: {string.Join(", ", Formats)}");
            }
        }

        // -- strict import -------------------------------------------------------------------------------

        private static PropertyFileContentException ContentFailure(List<PropertyFileIssue> errors) =>
            new PropertyFileContentException(errors.Take(MaxImportErrors).ToList(), errors.Count);

        private static PropertyFileIssue Issue(string code, int? limit = null) => new PropertyFileIssue { Code = code, Limit = limit };

        private static string DescribeError(PropertyFileIssue error)
        {
            string text;
            switch (error.Code)
            {
                case PropertyFileIssueCodes.MissingSeparator: text = "not a key/value line"; break;
                case PropertyFileIssueCodes.EmptyKey: text = "empty variable name"; break;
                case PropertyFileIssueCodes.UnsupportedSyntax: text = "unsupported syntax"; break;
                case PropertyFileIssueCodes.UnsupportedValue: text = "value is not a single value (list, empty or nested)"; break;
                case PropertyFileIssueCodes.InvalidValue: text = "invalid value"; break;
                case PropertyFileIssueCodes.InvalidSyntax: text = "the content could not be parsed"; break;
                case PropertyFileIssueCodes.DuplicateKey: text = "variable name repeated"; break;
                case PropertyFileIssueCodes.EmptyContent: text = "no variables found"; break;
                case PropertyFileIssueCodes.TooLarge: text = "content is too large"; break;
                case PropertyFileIssueCodes.TooManyVariables: text = "too many variables"; break;
                case PropertyFileIssueCodes.BinaryContent: text = "content is not UTF-8 text"; break;
                case PropertyFileIssueCodes.MarkupContent: text = "content looks like HTML or XML"; break;
                default: text = error.Code ?? "error"; break;
            }

            if (error.Code == PropertyFileIssueCodes.DuplicateKey && (error.FirstLine ?? error.FirstIndex) is int first)
            {
                text += $" (first seen at {(error.FirstLine.HasValue ? "line" : "item")} {first})";
            }

            if (error.Limit.HasValue) text += $" (limit: {error.Limit})";
            if (error.Line.HasValue) return $"line {error.Line}: {text}";
            if (error.Index.HasValue) return $"item {error.Index}: {text}";
            return text;
        }

        internal static string DescribeErrors(IReadOnlyList<PropertyFileIssue> errors, int errorCount)
        {
            var lines = new List<string>
            {
                $"The content is not a valid property file ({errorCount} error{(errorCount == 1 ? "" : "s")}):"
            };
            lines.AddRange(errors.Select(e => "  " + DescribeError(e)));
            if (errorCount > errors.Count) lines.Add($"  ... and {errorCount - errors.Count} more");
            return string.Join("\n", lines);
        }

        /// <summary>
        /// All-or-nothing parse: anything the lenient parser would skip, and any repeated name, fails the import.
        /// Limits: <see cref="MaxImportContentBytes"/> and <see cref="KeyValuePairsUtils.MaxVariables"/> variables.
        /// </summary>
        /// <exception cref="PropertyFileContentException">Lists positions only, never keys, values or line text.</exception>
        public static List<KeyValuePairEntry> ParseStrict(string format, string content)
        {
            content ??= "";
            if (Encoding.UTF8.GetByteCount(content) > MaxImportContentBytes)
            {
                throw ContentFailure(new List<PropertyFileIssue> { Issue(PropertyFileIssueCodes.TooLarge, MaxImportContentBytes) });
            }

            if (content.IndexOf('\0') >= 0 || content.IndexOf('\ufffd') >= 0)
            {
                throw ContentFailure(new List<PropertyFileIssue> { Issue(PropertyFileIssueCodes.BinaryContent) });
            }

            if (LooksLikeMarkup(content))
            {
                throw ContentFailure(new List<PropertyFileIssue> { Issue(PropertyFileIssueCodes.MarkupContent) });
            }

            var result = Parse(format, content);
            if (!result.Ok)
            {
                throw ContentFailure(result.Issues.Count > 0 ? result.Issues.ToList() : new List<PropertyFileIssue> { Issue(PropertyFileIssueCodes.EmptyContent) });
            }

            var errors = result.Issues.ToList();
            var firstSeen = new Dictionary<string, PropertyFileIssue>(StringComparer.Ordinal);
            for (var i = 0; i < result.Pairs.Count; i++)
            {
                var position = i < result.Positions.Count ? result.Positions[i] : new PropertyFileIssue();
                if (!firstSeen.TryGetValue(result.Pairs[i].Key, out var first))
                {
                    firstSeen[result.Pairs[i].Key] = position;
                    continue;
                }

                errors.Add(new PropertyFileIssue
                {
                    Code = PropertyFileIssueCodes.DuplicateKey, Line = position.Line, Index = position.Index,
                    FirstLine = first.Line, FirstIndex = first.Index
                });
            }

            if (result.Pairs.Count > KeyValuePairsUtils.MaxVariables)
            {
                errors.Add(Issue(PropertyFileIssueCodes.TooManyVariables, KeyValuePairsUtils.MaxVariables));
            }

            if (result.Pairs.Count == 0) errors.Add(Issue(PropertyFileIssueCodes.EmptyContent));
            if (errors.Count > 0)
            {
                throw ContentFailure(errors.OrderBy(e => e.Line ?? e.Index ?? int.MaxValue).ToList());
            }

            return result.Pairs.Select(p => KeyValuePairsUtils.NewPair(p.Key, p.Value, p.Notes)).ToList();
        }

        // -- .env ----------------------------------------------------------------------------------------

        private static (string Value, int LastLine)? EnvReadQuoted(string[] lines, int start, string first, char quote)
        {
            var text = first;
            var begin = 0;
            var line = start;
            while (true)
            {
                var k = begin;
                while (k < text.Length)
                {
                    if (quote == '"' && text[k] == '\\')
                    {
                        k += 2;
                        continue;
                    }

                    if (text[k] == quote) return (text.Substring(0, k), line);
                    k++;
                }

                if (line + 1 >= lines.Length) return null;
                begin = text.Length;
                text += "\n" + lines[line + 1];
                line++;
            }
        }

        /// <summary><c>KEY=value</c> lines; <c>export</c> is stripped; quotes may span lines; <c>#</c> lines are notes for the next key.</summary>
        public static PropertyFileParseResult ParseEnv(string content)
        {
            var result = new PropertyFileParseResult { Ok = true };
            var pending = new List<string>();
            var lines = LineSplit.Split(content ?? "");

            void Skip(int lineNo, string code, string warning)
            {
                result.Skip(lineNo, code, warning);
                pending.Clear();
            }

            var i = 0;
            while (i < lines.Length)
            {
                var line = Trim(lines[i]);
                if (line.Length == 0)
                {
                    pending.Clear();
                    i++;
                    continue;
                }

                if (line[0] == '#')
                {
                    pending.Add(Trim(line.Substring(1)));
                    i++;
                    continue;
                }

                var stripped = ExportPrefix.Replace(line, "");
                var eq = stripped.IndexOf('=');
                if (eq == -1)
                {
                    Skip(i + 1, PropertyFileIssueCodes.MissingSeparator, "not a KEY=value line - skipped.");
                    i++;
                    continue;
                }

                var key = Trim(stripped.Substring(0, eq));
                if (key.Length == 0)
                {
                    Skip(i + 1, PropertyFileIssueCodes.EmptyKey, "empty key - skipped.");
                    i++;
                    continue;
                }

                var rest = TrimStart(stripped.Substring(eq + 1));
                if (OnlyEquals.IsMatch(rest))
                {
                    Skip(i + 1, PropertyFileIssueCodes.MissingSeparator, "not a KEY=value line - skipped.");
                    i++;
                    continue;
                }

                if (rest.Length > 0 && (rest[0] == '"' || rest[0] == '\'' || rest[0] == '`'))
                {
                    var quoted = EnvReadQuoted(lines, i, rest.Substring(1), rest[0]);
                    if (quoted == null)
                    {
                        Skip(i + 1, PropertyFileIssueCodes.InvalidValue, "a quoted value is never closed - skipped.");
                        i++;
                        continue;
                    }

                    var value = quoted.Value.Value;
                    if (rest[0] == '"')
                    {
                        value = EnvEscape.Replace(value, m => m.Groups[1].Value switch
                        {
                            "n" => "\n", "r" => "\r", "t" => "\t", "\"" => "\"", _ => "\\"
                        });
                    }

                    result.Add(key, value, pending, new PropertyFileIssue { Line = i + 1 });
                    pending.Clear();
                    i = quoted.Value.LastLine + 1;
                    continue;
                }

                result.Add(key, Trim(InlineComment.Replace(rest, "", 1)), pending, new PropertyFileIssue { Line = i + 1 });
                pending.Clear();
                i++;
            }

            if (result.Pairs.Count == 0) return PropertyFileParseResult.Failure("No key=value pairs found in .env file.", result.Issues);
            return result;
        }

        // -- .properties ---------------------------------------------------------------------------------

        private static bool EndsWithContinuation(string line)
        {
            var count = line.Length - line.TrimEnd('\\').Length;
            return count % 2 == 1;
        }

        private static List<(string Text, int Line, bool Comment)> PropertiesLogicalLines(string content)
        {
            var physical = LineSplit.Split(content);
            var result = new List<(string, int, bool)>();
            var i = 0;
            while (i < physical.Length)
            {
                var start = i;
                var text = TrimStart(physical[i]);
                if (text.StartsWith("#", StringComparison.Ordinal) || text.StartsWith("!", StringComparison.Ordinal))
                {
                    result.Add((TrimEnd(text), start + 1, true));
                    i++;
                    continue;
                }

                while (EndsWithContinuation(text) && i + 1 < physical.Length)
                {
                    i++;
                    text = text.Substring(0, text.Length - 1) + TrimStart(physical[i]);
                }

                if (EndsWithContinuation(text)) text = text.Substring(0, text.Length - 1);
                result.Add((Trim(text).Length == 0 ? "" : text, start + 1, false));
                i++;
            }

            return result;
        }

        private static (string Key, string Value, char? Separator) PropertiesSplit(string text)
        {
            const string whitespace = " \t\f";
            var k = 0;
            while (k < text.Length)
            {
                var ch = text[k];
                if (ch == '\\')
                {
                    k += 2;
                    continue;
                }

                if (ch == '=' || ch == ':' || whitespace.IndexOf(ch) >= 0) break;
                k++;
            }

            var rawKey = text.Substring(0, Math.Min(k, text.Length));
            var v = k;
            while (v < text.Length && whitespace.IndexOf(text[v]) >= 0) v++;
            char? separator = null;
            if (v < text.Length && (text[v] == '=' || text[v] == ':'))
            {
                separator = text[v];
                v++;
            }

            while (v < text.Length && whitespace.IndexOf(text[v]) >= 0) v++;
            return (rawKey, v >= text.Length ? "" : text.Substring(v), separator);
        }

        private static readonly Regex PropertiesEscape = new Regex("\\\\(u[0-9a-fA-F]{4}|[\\s\\S])", RegexOptions.Compiled);

        private static string PropertiesDecode(string text) => PropertiesEscape.Replace(text, m =>
        {
            var escaped = m.Groups[1].Value;
            if (escaped.Length == 5) return ((char) int.Parse(escaped.Substring(1), NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToString();
            switch (escaped)
            {
                case "t": return "\t";
                case "n": return "\n";
                case "r": return "\r";
                case "f": return "\f";
                default: return escaped;
            }
        });

        /// <summary>java.util.Properties rules; <c>#</c>/<c>!</c> comment lines are notes for the next key.</summary>
        public static PropertyFileParseResult ParseProperties(string content)
        {
            var result = new PropertyFileParseResult { Ok = true };
            var pending = new List<string>();
            foreach (var (text, line, comment) in PropertiesLogicalLines(content ?? ""))
            {
                if (text.Length == 0)
                {
                    pending.Clear();
                    continue;
                }

                if (comment)
                {
                    pending.Add(Trim(text.Substring(1)));
                    continue;
                }

                var (rawKey, rawValue, separator) = PropertiesSplit(text);
                if (separator == '=' && OnlyEquals.IsMatch(rawValue))
                {
                    result.Skip(line, PropertyFileIssueCodes.MissingSeparator, "not a key=value line - skipped.");
                    pending.Clear();
                    continue;
                }

                var key = PropertiesDecode(rawKey);
                if (key.Length == 0)
                {
                    result.Skip(line, PropertyFileIssueCodes.EmptyKey, "empty key - skipped.");
                    pending.Clear();
                    continue;
                }

                result.Add(key, PropertiesDecode(rawValue), pending, new PropertyFileIssue { Line = line });
                pending.Clear();
            }

            if (result.Pairs.Count == 0)
            {
                return PropertyFileParseResult.Failure(result.Warnings.Count > 0
                    ? "No key-value pairs found in .properties file."
                    : "The .properties file appears to be empty or contains only comments.", result.Issues);
            }

            return result;
        }

        // -- JSON ----------------------------------------------------------------------------------------

        internal static string StripComments(string src)
        {
            var sb = new StringBuilder(src.Length);
            var i = 0;
            var inString = false;
            var n = src.Length;
            while (i < n)
            {
                var ch = src[i];
                if (inString)
                {
                    if (ch == '\\')
                    {
                        sb.Append(src, i, Math.Min(2, n - i));
                        i += 2;
                        continue;
                    }

                    if (ch == '"') inString = false;
                    sb.Append(ch);
                    i++;
                    continue;
                }

                if (ch == '"')
                {
                    inString = true;
                    sb.Append(ch);
                    i++;
                    continue;
                }

                if (ch == '/' && i + 1 < n && src[i + 1] == '/')
                {
                    while (i < n && src[i] != '\n') i++;
                    continue;
                }

                if (ch == '/' && i + 1 < n && src[i + 1] == '*')
                {
                    i += 2;
                    while (i < n && !(src[i] == '*' && i + 1 < n && src[i + 1] == '/')) i++;
                    i += 2;
                    continue;
                }

                sb.Append(ch);
                i++;
            }

            return sb.ToString();
        }

        // numbers arrive as their source text, so a string covers both; null is "not a single value"
        private static string JsonScalar(object value)
        {
            switch (value)
            {
                case string s: return s;
                case bool b: return b ? "true" : "false";
                default: return null;
            }
        }

        private static void JsonFlatten(IDictionary obj, string prefix, PropertyFileParseResult output)
        {
            foreach (DictionaryEntry entry in obj)
            {
                var key = entry.Key as string ?? "";
                var fullKey = prefix.Length > 0 ? $"{prefix}.{key}" : key;
                var val = entry.Value;
                if (Trim(key).Length == 0)
                {
                    output.Warnings.Add("A key is empty - skipped.");
                    output.Issues.Add(new PropertyFileIssue { Code = PropertyFileIssueCodes.EmptyKey });
                    continue;
                }

                if (val is IDictionary d)
                {
                    if (d.Count == 0)
                    {
                        output.Warnings.Add($"Key \"{fullKey}\" is an empty object - skipped.");
                        output.Issues.Add(new PropertyFileIssue { Code = PropertyFileIssueCodes.UnsupportedValue });
                    }
                    else
                    {
                        JsonFlatten(d, fullKey, output);
                    }

                    continue;
                }

                if (val is IList)
                {
                    output.Warnings.Add($"Key \"{fullKey}\" is an array - skipped (only scalar values are imported).");
                    output.Issues.Add(new PropertyFileIssue { Code = PropertyFileIssueCodes.UnsupportedValue });
                    continue;
                }

                var value = JsonScalar(val);
                if (value == null)
                {
                    output.Warnings.Add($"Key \"{fullKey}\" has a null value - skipped.");
                    output.Issues.Add(new PropertyFileIssue { Code = PropertyFileIssueCodes.UnsupportedValue });
                    continue;
                }

                output.Add(fullKey, value, null, null);
            }
        }

        private static PropertyFileParseResult JsonArray(IList items)
        {
            var output = new PropertyFileParseResult { Ok = true };
            for (var i = 0; i < items.Count; i++)
            {
                if (!(items[i] is IDictionary item))
                {
                    output.Warnings.Add($"Item at index {i} is not an object - skipped.");
                    output.Issues.Add(new PropertyFileIssue { Code = PropertyFileIssueCodes.UnsupportedSyntax, Index = i });
                    continue;
                }

                string key = null;
                foreach (var name in new[] { "key", "label", "name" })
                {
                    key = item.Contains(name) ? JsonScalar(item[name]) : null;
                    if (key != null) break;
                }

                key = Trim(key ?? "");
                if (key.Length == 0)
                {
                    output.Warnings.Add($"Item at index {i} has no \"key\", \"label\", or \"name\" field - skipped.");
                    output.Issues.Add(new PropertyFileIssue { Code = PropertyFileIssueCodes.EmptyKey, Index = i });
                    continue;
                }

                var raw = item.Contains("value") ? item["value"] : null;
                var value = raw == null ? "" : JsonScalar(raw);
                if (value == null)
                {
                    output.Warnings.Add($"Item at index {i} has an object or array value - skipped.");
                    output.Issues.Add(new PropertyFileIssue { Code = PropertyFileIssueCodes.UnsupportedValue, Index = i });
                    continue;
                }

                var notes = item.Contains("notes") ? item["notes"] as string : null;
                output.Pairs.Add(new KeyValuePairEntry { Key = key, Value = value, Notes = string.IsNullOrEmpty(notes) ? "" : notes });
                output.Positions.Add(new PropertyFileIssue { Index = i });
            }

            if (output.Pairs.Count == 0)
            {
                return PropertyFileParseResult.Failure("JSON array contained no valid { key/label, value } objects.", output.Issues);
            }

            return output;
        }

        /// <summary>
        /// Variables of an already parsed JSON value: an object of name to value (nested objects flatten as
        /// <c>a.b</c>; arrays and nulls are skipped) or an array of <c>{key|label|name, value, notes?}</c> objects.
        /// </summary>
        public static PropertyFileParseResult ParseJsonValue(object parsed)
        {
            if (parsed is IList list)
            {
                return list.Count == 0
                    ? PropertyFileParseResult.Failure("JSON array is empty - no pairs to import.")
                    : JsonArray(list);
            }

            if (parsed is IDictionary dict)
            {
                if (dict.Count == 0) return PropertyFileParseResult.Failure("JSON object is empty - no pairs to import.");
                var output = new PropertyFileParseResult { Ok = true };
                JsonFlatten(dict, "", output);
                return output.Pairs.Count == 0
                    ? PropertyFileParseResult.Failure("No importable key-value pairs found in JSON object.", output.Issues)
                    : output;
            }

            return PropertyFileParseResult.Failure("JSON root must be an object or array, not a primitive value.",
                new[] { new PropertyFileIssue { Code = PropertyFileIssueCodes.InvalidSyntax } });
        }

        /// <summary>JSON text (JSONC comments allowed) as variables; see <see cref="ParseJsonValue"/>.</summary>
        public static PropertyFileParseResult ParseJson(string content)
        {
            object parsed;
            try
            {
                parsed = new KeyValuePairsLoader.JsonTextReader(StripComments(content ?? "")).ReadDocument();
            }
            catch (Exception)
            {
                return PropertyFileParseResult.Failure("Invalid JSON - the file could not be parsed.",
                    new[] { new PropertyFileIssue { Code = PropertyFileIssueCodes.InvalidSyntax } });
            }

            return ParseJsonValue(parsed);
        }

        // -- YAML ----------------------------------------------------------------------------------------

        private static bool YamlIsMergeKey(YamlNode node) =>
            node is YamlScalarNode s && s.Value == "<<" && s.Style == YamlDotNet.Core.ScalarStyle.Plain;

        private sealed class YamlEntry
        {
            public YamlNode Value;
            public int Line;
        }

        private sealed class YamlLimitException : Exception { }

        // the mapping's entries, with "<<" merges applied: merged keys go where the merge appears unless already
        // present, and an explicit key always sets the value
        private static List<KeyValuePair<string, YamlEntry>> YamlEntries(YamlMappingNode node, int[] budget)
        {
            var entries = new List<KeyValuePair<string, YamlEntry>>();
            var index = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var child in node.Children)
            {
                if (++budget[0] > MaxFlattenedNodes) throw new YamlLimitException();
                var line = (int) child.Key.Start.Line;
                if (YamlIsMergeKey(child.Key))
                {
                    var sources = child.Value is YamlSequenceNode seq ? seq.Children.ToList() : new List<YamlNode> { child.Value };
                    foreach (var source in sources.OfType<YamlMappingNode>())
                    {
                        foreach (var merged in YamlEntries(source, budget))
                        {
                            if (!index.ContainsKey(merged.Key))
                            {
                                index[merged.Key] = entries.Count;
                                entries.Add(new KeyValuePair<string, YamlEntry>(merged.Key, new YamlEntry { Value = merged.Value.Value, Line = line }));
                            }
                        }
                    }

                    continue;
                }

                if (!(child.Key is YamlScalarNode keyNode)) continue;
                var name = keyNode.Value ?? "";
                var entry = new YamlEntry { Value = child.Value, Line = line };
                if (index.TryGetValue(name, out var at))
                {
                    entries[at] = new KeyValuePair<string, YamlEntry>(name, entry);
                }
                else
                {
                    index[name] = entries.Count;
                    entries.Add(new KeyValuePair<string, YamlEntry>(name, entry));
                }
            }

            return entries;
        }

        private static List<string> YamlNotesAbove(string[] lines, int line)
        {
            var notes = new List<string>();
            if (line <= 0 || line > lines.Length) return notes;
            var target = lines[line - 1];
            var indent = target.Length - TrimStart(target).Length;
            for (var i = line - 2; i >= 0; i--)
            {
                var text = Trim(lines[i]);
                if (!text.StartsWith("#", StringComparison.Ordinal) || lines[i].Length - TrimStart(lines[i]).Length != indent) break;
                notes.Insert(0, Trim(text.Substring(1)));
            }

            return notes;
        }

        /// <summary>
        /// The first document's mapping; nested mappings flatten as <c>a.b</c>; every scalar is kept as written;
        /// lists and empty values are skipped; <c>#</c> lines directly above a key, at its indentation, are notes.
        /// </summary>
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        public static PropertyFileParseResult ParseYaml(string content)
        {
            content ??= "";
            if (IsNestedTooDeeply(content))
            {
                return PropertyFileParseResult.Failure("Invalid YAML - the file is nested too deeply.",
                    new[] { new PropertyFileIssue { Code = PropertyFileIssueCodes.InvalidSyntax } });
            }

            YamlNode root = null;
            try
            {
                var stream = new YamlStream();
                stream.Load(new StringReader(content));
                if (stream.Documents.Count > 0) root = stream.Documents[0].RootNode;
            }
            catch (YamlDotNet.Core.YamlException e)
            {
                var issue = new PropertyFileIssue { Code = PropertyFileIssueCodes.InvalidSyntax };
                if (e.Start.Line > 0) issue.Line = (int) e.Start.Line;
                return PropertyFileParseResult.Failure("Invalid YAML - the file could not be parsed.", new[] { issue });
            }
            catch (Exception)
            {
                return PropertyFileParseResult.Failure("Invalid YAML - the file could not be parsed.",
                    new[] { new PropertyFileIssue { Code = PropertyFileIssueCodes.InvalidSyntax } });
            }

            var output = new PropertyFileParseResult { Ok = true };
            var lines = LineSplit.Split(content);
            var budget = new[] { 0 };

            void Walk(YamlMappingNode node, string prefix, List<YamlNode> ancestors)
            {
                foreach (var entry in YamlEntries(node, budget))
                {
                    var fullKey = prefix.Length > 0 ? $"{prefix}.{entry.Key}" : entry.Key;
                    var value = entry.Value.Value;
                    var line = entry.Value.Line;
                    switch (value)
                    {
                        case YamlScalarNode scalar:
                            if ((scalar.Value ?? "") == "" && scalar.Style == YamlDotNet.Core.ScalarStyle.Plain)
                            {
                                output.Skip(line, PropertyFileIssueCodes.UnsupportedValue, $"Key \"{fullKey}\" has no value - skipped.");
                                break;
                            }

                            output.Add(fullKey, scalar.Value ?? "", YamlNotesAbove(lines, line), new PropertyFileIssue { Line = line });
                            break;
                        case YamlSequenceNode _:
                            output.Skip(line, PropertyFileIssueCodes.UnsupportedValue, $"Key \"{fullKey}\" is a list - skipped (only single values are imported).");
                            break;
                        case YamlMappingNode mapping:
                            if (mapping.Children.Count == 0)
                            {
                                output.Skip(line, PropertyFileIssueCodes.UnsupportedValue, $"Key \"{fullKey}\" has no value - skipped.");
                            }
                            else if (ancestors.Any(a => ReferenceEquals(a, mapping)))
                            {
                                output.Skip(line, PropertyFileIssueCodes.UnsupportedValue, $"Key \"{fullKey}\" refers to itself - skipped.");
                            }
                            else
                            {
                                var next = new List<YamlNode>(ancestors) { mapping };
                                Walk(mapping, fullKey, next);
                            }

                            break;
                    }
                }
            }

            try
            {
                if (root is YamlMappingNode map)
                {
                    Walk(map, "", new List<YamlNode> { map });
                }
                else if (root is YamlSequenceNode || (root is YamlScalarNode rs && (rs.Value ?? "") != ""))
                {
                    output.Skip(1, PropertyFileIssueCodes.UnsupportedValue, "The YAML file is not a mapping of keys to values.");
                }
            }
            catch (YamlLimitException)
            {
                return PropertyFileParseResult.Failure("The YAML file expands to too many values.",
                    new[] { new PropertyFileIssue { Code = PropertyFileIssueCodes.InvalidValue } });
            }

            output.Issues.Sort((a, b) => (a.Line ?? 0).CompareTo(b.Line ?? 0));
            if (output.Pairs.Count == 0)
            {
                return PropertyFileParseResult.Failure(output.Warnings.Count > 0
                    ? "No key-value pairs found in YAML file."
                    : "The YAML file appears to be empty or contains only comments.", output.Issues);
            }

            return output;
        }

        // -- TOML ----------------------------------------------------------------------------------------

        private static readonly Regex TomlBareKey = new Regex("[A-Za-z0-9_-]+", RegexOptions.Compiled);

        // dotted key starting at pos; returns the parts and the position after the key, or null
        private static (List<string> Parts, int End)? TomlReadKey(string text, int pos)
        {
            var parts = new List<string>();
            var i = pos;
            var n = text.Length;
            while (true)
            {
                while (i < n && (text[i] == ' ' || text[i] == '\t')) i++;
                if (i >= n) return null;
                var ch = text[i];
                if (ch == '"')
                {
                    var j = i + 1;
                    var buf = new StringBuilder();
                    while (j < n && text[j] != '"')
                    {
                        if (text[j] == '\\' && j + 1 < n)
                        {
                            buf.Append(text, j, 2);
                            j += 2;
                            continue;
                        }

                        buf.Append(text[j]);
                        j++;
                    }

                    if (j >= n) return null;
                    try
                    {
                        parts.Add((string) new KeyValuePairsLoader.JsonTextReader("\"" + buf + "\"").ReadDocument());
                    }
                    catch (Exception)
                    {
                        parts.Add(buf.ToString());
                    }

                    i = j + 1;
                }
                else if (ch == '\'')
                {
                    var j = text.IndexOf('\'', i + 1);
                    if (j == -1) return null;
                    parts.Add(text.Substring(i + 1, j - i - 1));
                    i = j + 1;
                }
                else
                {
                    var m = TomlBareKey.Match(text, i);
                    if (!m.Success || m.Index != i) return null;
                    parts.Add(m.Value);
                    i = m.Index + m.Length;
                }

                while (i < n && (text[i] == ' ' || text[i] == '\t')) i++;
                if (i < n && text[i] == '.')
                {
                    i++;
                    continue;
                }

                return (parts, i);
            }
        }

        private static int TomlBracketDelta(string text)
        {
            var depth = 0;
            char? inString = null;
            var i = 0;
            while (i < text.Length)
            {
                var ch = text[i];
                if (inString.HasValue)
                {
                    if (ch == '\\' && inString == '"')
                    {
                        i += 2;
                        continue;
                    }

                    if (ch == inString) inString = null;
                }
                else if (ch == '"' || ch == '\'') inString = ch;
                else if (ch == '#') break;
                else if (ch == '[') depth++;
                else if (ch == ']') depth--;
                i++;
            }

            return depth;
        }

        private static void AddFact(Dictionary<string, (int Line, string Text)> facts, string path, int line)
        {
            if (!facts.ContainsKey(path)) facts[path] = (line, null);
        }

        private static string TomlPath(IEnumerable<string> parts) => string.Join("\u0001", parts);

        private static readonly Regex TomlInlineKey = new Regex("(?:\\{|,)[ \\t]*([A-Za-z0-9_\\-.\"' ]+?)[ \\t]*=", RegexOptions.Compiled);
        private static readonly Regex TomlNumberStart = new Regex("^[+-]?(\\d|inf|nan)", RegexOptions.Compiled);
        private static readonly Regex TomlDateStart = new Regex("^\\d{4}-\\d{2}-\\d{2}", RegexOptions.Compiled);
        private static readonly Regex TomlTimeStart = new Regex("^\\d{2}:\\d{2}", RegexOptions.Compiled);

        // source facts the TOML library does not keep: the line of each key, the source text of single-line
        // non-string scalars, and the text of comments that are alone on their line
        private static void TomlScan(string content, Dictionary<string, (int Line, string Text)> facts, Dictionary<int, string> comments)
        {
            var lines = LineSplit.Split(content);
            var prefix = new List<string>();
            string inMultiline = null;
            var depth = 0;
            for (var index = 0; index < lines.Length; index++)
            {
                var lineNo = index + 1;
                var raw = lines[index];
                if (inMultiline != null)
                {
                    if (raw.Contains(inMultiline)) inMultiline = null;
                    continue;
                }

                if (depth > 0)
                {
                    depth += TomlBracketDelta(raw);
                    continue;
                }

                var stripped = Trim(raw);
                if (stripped.Length == 0) continue;
                if (stripped[0] == '#')
                {
                    comments[lineNo] = Trim(stripped.Substring(1));
                    continue;
                }

                if (stripped[0] == '[')
                {
                    var read = TomlReadKey(stripped, stripped.StartsWith("[[", StringComparison.Ordinal) ? 2 : 1);
                    if (read != null)
                    {
                        prefix = read.Value.Parts;
                        AddFact(facts, TomlPath(prefix), lineNo);
                    }

                    continue;
                }

                var keyRead = TomlReadKey(raw, 0);
                if (keyRead == null || keyRead.Value.End >= raw.Length || raw[keyRead.Value.End] != '=') continue;
                var path = prefix.Concat(keyRead.Value.Parts).ToList();
                var rest = raw.Substring(keyRead.Value.End + 1).Trim(' ', '\t');
                string text = null;
                if (rest.StartsWith("\"\"\"", StringComparison.Ordinal) || rest.StartsWith("'''", StringComparison.Ordinal))
                {
                    var delimiter = rest.Substring(0, 3);
                    if (!rest.Substring(3).Contains(delimiter)) inMultiline = delimiter;
                }
                else if (rest.StartsWith("[", StringComparison.Ordinal))
                {
                    depth = TomlBracketDelta(rest);
                }
                else if (rest.StartsWith("{", StringComparison.Ordinal))
                {
                    foreach (Match match in TomlInlineKey.Matches(rest))
                    {
                        var inner = TomlReadKey(match.Groups[1].Value, 0);
                        if (inner != null) AddFact(facts, TomlPath(path.Concat(inner.Value.Parts)), lineNo);
                    }
                }
                else if (rest.Length > 0 && rest[0] != '"' && rest[0] != '\'')
                {
                    var hash = rest.IndexOf('#');
                    var scalar = (hash >= 0 ? rest.Substring(0, hash) : rest).Trim(' ', '\t');
                    if (scalar.Length > 0)
                    {
                        text = TomlNumberStart.IsMatch(scalar) && !TomlDateStart.IsMatch(scalar) && !TomlTimeStart.IsMatch(scalar)
                            ? scalar.Replace("_", "")
                            : scalar;
                    }
                }

                facts[TomlPath(path)] = (lineNo, text);
            }
        }

        private static string TomlScalarText(object value)
        {
            switch (value)
            {
                case bool b: return b ? "true" : "false";
                case DateTime dt: return dt.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", CultureInfo.InvariantCulture);
                case DateTimeOffset dto: return dto.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz", CultureInfo.InvariantCulture).Replace("+00:00", "Z");
                case double d: return d.ToString("R", CultureInfo.InvariantCulture);
                case IFormattable f: return f.ToString(null, CultureInfo.InvariantCulture);
                default: return value?.ToString() ?? "";
            }
        }

        private static List<string> TomlNotesAbove(Dictionary<int, string> comments, int line)
        {
            var notes = new List<string>();
            var above = line - 1;
            while (above > 0 && comments.TryGetValue(above, out var text))
            {
                notes.Insert(0, text);
                above--;
            }

            return notes;
        }

        /// <summary>
        /// Tables, dotted keys and inline tables flatten as <c>a.b</c>; scalars keep their source text; arrays and
        /// <c>[[array tables]]</c> are skipped; comment lines directly above a key are notes.
        /// </summary>
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        public static PropertyFileParseResult ParseToml(string content)
        {
            content ??= "";
            if (IsNestedTooDeeply(content))
            {
                return PropertyFileParseResult.Failure("Invalid TOML - the file is nested too deeply.",
                    new[] { new PropertyFileIssue { Code = PropertyFileIssueCodes.InvalidSyntax } });
            }

            IDictionary data;
            try
            {
                data = KeyValuePairsLoader.ParseTomlTable(content);
            }
            catch (Exception e)
            {
                var issue = new PropertyFileIssue { Code = PropertyFileIssueCodes.InvalidSyntax };
                var m = Regex.Match(e.Message ?? "", "line (\\d+)", RegexOptions.IgnoreCase);
                if (m.Success) issue.Line = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
                return PropertyFileParseResult.Failure("Invalid TOML - the file could not be parsed.", new[] { issue });
            }

            var facts = new Dictionary<string, (int Line, string Text)>(StringComparer.Ordinal);
            var comments = new Dictionary<int, string>();
            TomlScan(content, facts, comments);
            var output = new PropertyFileParseResult { Ok = true };

            void Walk(IDictionary table, List<string> prefix)
            {
                foreach (DictionaryEntry entry in table)
                {
                    var path = new List<string>(prefix) { entry.Key as string ?? "" };
                    var fullKey = string.Join(".", path);
                    var hasFact = facts.TryGetValue(TomlPath(path), out var fact);
                    int? line = hasFact ? fact.Line : (int?) null;
                    var value = entry.Value;
                    if (value is IDictionary child)
                    {
                        if (child.Count == 0) output.Skip(line, PropertyFileIssueCodes.UnsupportedValue, $"Table \"{fullKey}\" has no values - skipped.");
                        else Walk(child, path);
                    }
                    else if (value is IEnumerable && !(value is string))
                    {
                        output.Skip(line, PropertyFileIssueCodes.UnsupportedValue, $"Key \"{fullKey}\" is an array - skipped (only single values are imported).");
                    }
                    else
                    {
                        var text = value is string str ? str : (hasFact && !string.IsNullOrEmpty(fact.Text) ? fact.Text : TomlScalarText(value));
                        output.Add(fullKey, text, line.HasValue ? TomlNotesAbove(comments, line.Value) : null,
                            new PropertyFileIssue { Line = line });
                    }
                }
            }

            Walk(data, new List<string>());
            output.Issues.Sort((a, b) => (a.Line ?? 0).CompareTo(b.Line ?? 0));
            if (output.Pairs.Count == 0)
            {
                return PropertyFileParseResult.Failure(output.Warnings.Count > 0
                    ? "No key-value pairs found in TOML file."
                    : "The TOML file appears to be empty or contains only comments.", output.Issues);
            }

            return output;
        }
    }
}
