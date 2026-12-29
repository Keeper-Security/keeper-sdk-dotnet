using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Cli;
using CommandLine;
using KeeperSecurity.Utils;
using KeeperSecurity.Vault;

namespace Commander
{
    /// <summary>
    /// <c>property-file</c>: edit the variable groups and variables of propertyFile records (classic and Keeper Drive)
    /// the way the Keeper Vault does.
    /// </summary>
    internal static class PropertyFileCommands
    {
        public static void Register(CliCommands cli, VaultContext context)
        {
            var verbs = new ParsebleVerbCommand
            {
                Order = 23,
                Description = "Manage Property File variable groups and variables (property-file --help)"
            };
            verbs.AddVerb<PropertyFileListOptions>(context.PropertyFileList);
            verbs.AddVerb<PropertyFileGetOptions>(context.PropertyFileGet);
            verbs.AddVerb<PropertyFileCreateOptions>(context.PropertyFileCreate);
            verbs.AddVerb<PropertyFileSetOptions>(context.PropertyFileSet);
            verbs.AddVerb<PropertyFileUnsetOptions>(context.PropertyFileUnset);
            verbs.AddVerb<PropertyFileRenameKeyOptions>(context.PropertyFileRenameKey);
            verbs.AddVerb<PropertyFileGroupAddOptions>(context.PropertyFileGroupAdd);
            verbs.AddVerb<PropertyFileGroupRenameOptions>(context.PropertyFileGroupRename);
            verbs.AddVerb<PropertyFileGroupRemoveOptions>(context.PropertyFileGroupRemove);
            verbs.AddVerb<PropertyFileImportOptions>(context.PropertyFileImport);
            verbs.AddVerb<PropertyFileResolveDuplicatesOptions>(context.PropertyFileResolveDuplicates);
            cli.Commands.Add("property-file", verbs);
            cli.Aliases.Add("pf", "property-file");
        }

        // -- helpers -------------------------------------------------------------------------------------

        private static string DecodeValue(string value)
        {
            const string prefix = "$BASE64:";
            if (value == null || !value.StartsWith(prefix, StringComparison.Ordinal)) return value ?? "";
            try
            {
                return new UTF8Encoding(false, true).GetString(Convert.FromBase64String(value.Substring(prefix.Length)));
            }
            catch (Exception)
            {
                throw PropertyFileEditor.Error("A $BASE64: value is not valid base64 text.");
            }
        }

        private static (string Key, string Value) SplitAssignment(string text, string what)
        {
            var eq = text.IndexOf('=');
            if (eq < 0) throw PropertyFileEditor.Error($"Expected {what}, got \"{text}\".");
            return (text.Substring(0, eq), DecodeValue(text.Substring(eq + 1)));
        }

        private static List<(string Key, string Value, string Notes)> ParseAssignments(IEnumerable<string> variables,
            IEnumerable<string> notes, bool allowNoteOnly)
        {
            var noteFor = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var note in notes ?? Enumerable.Empty<string>())
            {
                var (key, text) = SplitAssignment(note, "--note KEY=NOTE");
                noteFor[KeyValuePairsUtils.JsTrim(key)] = text;
            }

            var result = new List<(string, string, string)>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var variable in variables ?? Enumerable.Empty<string>())
            {
                var (key, value) = SplitAssignment(variable, "KEY=VALUE");
                key = KeyValuePairsUtils.JsTrim(key);
                if (key.Length == 0) throw PropertyFileEditor.Error("A variable name cannot be empty.");
                if (!seen.Add(key)) throw PropertyFileEditor.Error($"Variable \"{key}\" is given more than once.");
                result.Add((key, value, noteFor.TryGetValue(key, out var n) ? n : null));
            }

            if (allowNoteOnly)
            {
                // --note KEY=NOTE for a variable that is not given only changes the note
                foreach (var pair in noteFor.Where(x => !seen.Contains(x.Key))) result.Add((pair.Key, null, pair.Value));
            }
            else
            {
                var unknown = noteFor.Keys.Where(k => !seen.Contains(k)).ToList();
                if (unknown.Count > 0) throw PropertyFileEditor.Error($"--note names variables that are not given: {string.Join(", ", unknown)}");
            }

            return result;
        }

        // pairs for a new group: KEY=VALUE arguments after the file's variables
        private static List<KeyValuePairEntry> NewVariables(IEnumerable<string> files, IEnumerable<string> variables, IEnumerable<string> notes)
        {
            var pairs = new List<KeyValuePairEntry>();
            foreach (var file in files ?? Enumerable.Empty<string>())
            {
                pairs.AddRange(PropertyFileEditor.ReadFileStrict(file));
            }

            foreach (var (key, value, note) in ParseAssignments(variables, notes, false))
            {
                pairs.Add(KeyValuePairsUtils.NewPair(key, value, note ?? ""));
            }

            return pairs;
        }

        private static async Task Edit(VaultContext context, string recordId, long? expectedRevision,
            Func<TypedRecord, string> mutate)
        {
            try
            {
                if (!context.TryResolveRecordForEdit(recordId, out var record, out var revision)) return;
                if (!(record is TypedRecord typed))
                {
                    Console.WriteLine($"Error: Record {recordId} is not a property file.");
                    return;
                }

                if (!KeyValuePairsUtils.IsPropertyFileType(typed.TypeName))
                {
                    Console.WriteLine($"Error: Record \"{typed.Title}\" is a \"{typed.TypeName}\" record, not a property file (\"{KeyValuePairsUtils.PropertyFileRecordType}\").");
                    return;
                }

                if (expectedRevision.HasValue && revision != expectedRevision.Value)
                {
                    Console.WriteLine($"Error: The record has changed: its revision is {revision}, not {expectedRevision}. Nothing was saved.");
                    return;
                }

                var message = mutate(typed);
                await context.Vault.UpdateRecord(typed);
                if (!string.IsNullOrEmpty(message)) Console.WriteLine(message);
            }
            catch (ArgumentException e)
            {
                Console.WriteLine($"Error: {e.Message}");
            }
        }

        private static bool TryLoad(VaultContext context, string recordId, out TypedRecord typed, out long revision)
        {
            typed = null;
            revision = 0;
            if (!context.TryResolveRecordForEdit(recordId, out var record, out revision)) return false;
            typed = record as TypedRecord;
            if (typed == null || !KeyValuePairsUtils.IsPropertyFileType(typed.TypeName))
            {
                Console.WriteLine($"Error: Record \"{record.Title}\" is not a property file (\"{KeyValuePairsUtils.PropertyFileRecordType}\").");
                return false;
            }

            return true;
        }

        private static void WriteOutput(string text, string output)
        {
            if (string.IsNullOrEmpty(output))
            {
                Console.Write(text);
                return;
            }

            var path = Path.GetFullPath(output.StartsWith("~", StringComparison.Ordinal)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), output.Substring(1).TrimStart('/', '\\'))
                : output);
            using (var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
            {
#if NET7_0_OR_GREATER
                if (!OperatingSystem.IsWindows())
                {
                    // readable only by the current user, also when the file already existed
                    File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
#endif
                var bytes = new UTF8Encoding(false).GetBytes(text);
                stream.Write(bytes, 0, bytes.Length);
            }

            Console.WriteLine($"Wrote {path}");
        }

        // -- commands ------------------------------------------------------------------------------------

        public static Task PropertyFileList(this VaultContext context, PropertyFileListOptions options)
        {
            if (!TryLoad(context, options.Record, out var record, out var revision)) return Task.CompletedTask;
            var groups = PropertyFileEditor.RequireGroups(record);
            if (string.Equals(options.Format, "json", StringComparison.OrdinalIgnoreCase))
            {
                var items = groups.Select(g => $"    {{\"id\": {JsonString(g.Id)}, \"name\": {JsonString(g.Name)}, \"variables\": {g.Pairs.Count}}}");
                Console.WriteLine("{\n" +
                                  $"  \"record_uid\": {JsonString(record.Uid)},\n  \"title\": {JsonString(record.Title)},\n  \"revision\": {revision},\n" +
                                  "  \"groups\": [\n" + string.Join(",\n", items) + "\n  ]\n}");
                return Task.CompletedTask;
            }

            var table = new Tabulate(4);
            table.AddHeader("#", "Group ID", "Name", "Variables");
            var number = 0;
            foreach (var group in groups)
            {
                table.AddRow(++number, group.Id, string.IsNullOrEmpty(group.Name) ? "(unnamed)" : group.Name, group.Pairs.Count);
            }

            table.Dump();
            return Task.CompletedTask;
        }

        private static string JsonString(string text) => PropertyFileEditor.JsonQuote(text ?? "");

        public static Task PropertyFileGet(this VaultContext context, PropertyFileGetOptions options)
        {
            if (!TryLoad(context, options.Record, out var record, out var revision)) return Task.CompletedTask;
            try
            {
                var groups = PropertyFileEditor.RequireGroups(record).ToList();
                if (!string.IsNullOrEmpty(options.Group)) groups = new List<FieldTypeKeyValuePairs> { PropertyFileEditor.FindGroup(groups, options.Group) };
                var format = (options.Format ?? "table").ToLowerInvariant();
                if (format == "table")
                {
                    if (!string.IsNullOrEmpty(options.Output))
                    {
                        Console.WriteLine("Error: --output needs --format json, env or properties.");
                        return Task.CompletedTask;
                    }

                    Console.WriteLine();
                    Console.WriteLine($"{"UID",24}: {record.Uid}");
                    Console.WriteLine($"{"Title",24}: {record.Title}");
                    Console.WriteLine($"{"Revision",24}: {revision}");
                    foreach (var group in groups)
                    {
                        Console.WriteLine($"{"Group",24}: {(string.IsNullOrEmpty(group.Name) ? "(unnamed)" : group.Name)}  [{group.Id}; {group.Pairs.Count} variable{(group.Pairs.Count == 1 ? "" : "s")}]");
                        foreach (var pair in group.Pairs)
                        {
                            Console.WriteLine($"{pair.Key,28}: {PropertyFileEditor.MaskValue(pair.Value, options.Unmask)}");
                            if (!string.IsNullOrEmpty(pair.Notes))
                            {
                                foreach (var line in pair.Notes.Replace("\r\n", "\n").Split('\n'))
                                {
                                    Console.WriteLine($"{"",28}  # {line}");
                                }
                            }
                        }
                    }

                    return Task.CompletedTask;
                }

                string text;
                if (format == "json")
                {
                    var items = groups.Select(g => "    {\"id\": " + JsonString(g.Id) + ", \"name\": " + JsonString(g.Name) + ", \"pairs\": " +
                                                   PropertyFileEditor.ToJsonPairs(g.Pairs).TrimEnd().Replace("\n", "\n    ") + "}");
                    text = "{\n" + $"  \"record_uid\": {JsonString(record.Uid)},\n  \"title\": {JsonString(record.Title)},\n  \"revision\": {revision},\n" +
                           "  \"groups\": [\n" + string.Join(",\n", items) + "\n  ]\n}\n";
                }
                else if (format == "env" || format == "properties")
                {
                    // the same projection as a Keeper Desktop mount: every group in order, names trimmed, blank names skipped
                    var pairs = groups.SelectMany(g => g.Pairs)
                        .Select(p => KeyValuePairsUtils.NewPair(p.Key, p.Value, p.Notes))
                        .Where(p => p.Key.Length > 0).ToList();
                    text = format == "env" ? PropertyFileEditor.ToEnv(pairs) : PropertyFileEditor.ToProperties(pairs);
                }
                else
                {
                    Console.WriteLine("Error: --format must be table, json, env or properties.");
                    return Task.CompletedTask;
                }

                WriteOutput(string.IsNullOrEmpty(options.Output) ? text.TrimEnd('\n') + "\n" : text, options.Output);
            }
            catch (ArgumentException e)
            {
                Console.WriteLine($"Error: {e.Message}");
            }
            catch (IOException e)
            {
                Console.WriteLine($"Error: Cannot write \"{options.Output}\": {e.Message}");
            }
            catch (UnauthorizedAccessException e)
            {
                Console.WriteLine($"Error: Cannot write \"{options.Output}\": {e.Message}");
            }

            return Task.CompletedTask;
        }

        public static async Task PropertyFileCreate(this VaultContext context, PropertyFileCreateOptions options)
        {
            try
            {
                var title = KeyValuePairsUtils.JsTrim(options.Title);
                if (title.Length == 0)
                {
                    Console.WriteLine("Error: A title is required.");
                    return;
                }

                var pairs = KeyValuePairsUtils.PersistPairs(NewVariables(options.Files, options.Variables, options.Notes), "the group");
                var spec = "keyValuePairs=$JSON:" + PropertyFileEditor.ToJsonGroup(KeyValuePairsUtils.JsTrim(options.GroupName), pairs);
                var folder = options.Folder;
                if (!string.IsNullOrEmpty(folder) && !context.ResolvePath(folder, out _)
                                                  && context.Vault.TryResolveKeeperNSFFolderReference(folder, out var nsfFolder))
                {
                    await context.NsfRecordAddCommand(new NsfRecordAddOptions
                    {
                        FolderUid = nsfFolder.FolderUid,
                        RecordType = KeyValuePairsUtils.PropertyFileRecordType,
                        Title = title,
                        Notes = options.RecordNotes,
                        Fields = new[] { spec },
                    });
                    return;
                }

                await context.AddRecordCommand(new AddRecordOptions
                {
                    Folder = folder,
                    RecordType = KeyValuePairsUtils.PropertyFileRecordType,
                    Title = title,
                    Fields = new[] { spec },
                });
            }
            catch (ArgumentException e)
            {
                Console.WriteLine($"Error: {e.Message}");
            }
        }

        public static Task PropertyFileSet(this VaultContext context, PropertyFileSetOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var updates = ParseAssignments(options.Variables, options.Notes, true);
                if (updates.Count == 0) throw PropertyFileEditor.Error("Give at least one KEY=VALUE.");
                var group = PropertyFileEditor.FindGroup(PropertyFileEditor.RequireGroups(record), options.Group);
                var (updated, added) = PropertyFileEditor.SetVariables(group, updates);
                return $"Variable group {PropertyFileEditor.GroupLabel(group)}: {updated} updated, {added} added.";
            });

        public static Task PropertyFileUnset(this VaultContext context, PropertyFileUnsetOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var keys = (options.Keys ?? Enumerable.Empty<string>()).ToList();
                if (keys.Count == 0) throw PropertyFileEditor.Error("Give at least one variable name.");
                var group = PropertyFileEditor.FindGroup(PropertyFileEditor.RequireGroups(record), options.Group);
                var missing = PropertyFileEditor.RemoveVariables(group, keys);
                if (missing.Count == keys.Count) throw PropertyFileEditor.Error($"None of the variables exist in the group: {string.Join(", ", missing)}");
                return $"Variable group {PropertyFileEditor.GroupLabel(group)}: {keys.Count - missing.Count} removed"
                       + (missing.Count > 0 ? $"; not found: {string.Join(", ", missing)}." : ".");
            });

        public static Task PropertyFileRenameKey(this VaultContext context, PropertyFileRenameKeyOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var group = PropertyFileEditor.FindGroup(PropertyFileEditor.RequireGroups(record), options.Group);
                PropertyFileEditor.RenameVariable(group, options.OldKey, options.NewKey);
                return $"Renamed \"{KeyValuePairsUtils.JsTrim(options.OldKey)}\" to \"{KeyValuePairsUtils.JsTrim(options.NewKey)}\" in {PropertyFileEditor.GroupLabel(group)}.";
            });

        public static Task PropertyFileGroupAdd(this VaultContext context, PropertyFileGroupAddOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var pairs = NewVariables(options.Files, options.Variables, options.Notes);
                var group = PropertyFileEditor.AddGroup(record, options.Name, pairs);
                return $"Added variable group {PropertyFileEditor.GroupLabel(group)} with {group.Pairs.Count} variable(s).";
            });

        public static Task PropertyFileGroupRename(this VaultContext context, PropertyFileGroupRenameOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var group = PropertyFileEditor.FindGroup(PropertyFileEditor.RequireGroups(record), options.Group);
                PropertyFileEditor.RenameGroup(group, options.Name);
                return $"Renamed variable group {PropertyFileEditor.GroupLabel(group)}.";
            });

        public static Task PropertyFileGroupRemove(this VaultContext context, PropertyFileGroupRemoveOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                if (options.All == !string.IsNullOrEmpty(options.Group))
                {
                    throw PropertyFileEditor.Error("Give either --group or --all.");
                }

                var removed = PropertyFileEditor.RemoveGroups(record, options.Group, options.All);
                return $"Removed {removed} variable group(s); a property file always keeps at least one group.";
            });

        public static Task PropertyFileImport(this VaultContext context, PropertyFileImportOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var mode = ParseEnum<PropertyFileImportMode>(options.Mode ?? "replace", "--mode");
                var policy = ParseConflictPolicy(options.OnConflict);
                var files = (options.Files ?? Enumerable.Empty<string>()).Where(f => !string.IsNullOrEmpty(f)).ToList();
                if (files.Count == 0) throw PropertyFileEditor.Error("--file is required.");
                if (files.Count > 1 && mode != PropertyFileImportMode.Append) throw PropertyFileEditor.Error("Several files can only be used with --mode append.");
                var removeKeys = (options.RemoveKeys ?? Enumerable.Empty<string>()).Select(KeyValuePairsUtils.JsTrim).ToList();
                if (removeKeys.Any(k => k.Length == 0)) throw PropertyFileEditor.Error("--remove-key needs a non-empty name.");
                if (removeKeys.Count > 0 && mode != PropertyFileImportMode.Merge) throw PropertyFileEditor.Error("--remove-key can only be used with --mode merge.");
                if (policy != PropertyFileConflictPolicy.Fail && mode != PropertyFileImportMode.Append) throw PropertyFileEditor.Error("--on-conflict can only be used with --mode append.");
                if (options.NewGroup != null && !string.IsNullOrEmpty(options.Group)) throw PropertyFileEditor.Error("Give either --group or --new-group.");
                if (options.NewGroup != null && mode == PropertyFileImportMode.Merge) throw PropertyFileEditor.Error("--new-group cannot be combined with --mode merge.");

                var incoming = new List<KeyValuePairEntry>();
                if (mode == PropertyFileImportMode.Append)
                {
                    foreach (var file in files)
                    {
                        incoming.AddRange(PropertyFileEditor.ReadFileLenient(file, out var warnings, options.Format));
                        foreach (var warning in warnings) Console.WriteLine($"Skipped: {warning}");
                    }
                }
                else
                {
                    incoming.AddRange(PropertyFileEditor.ReadFileStrict(files[0], options.Format));
                }

                if (removeKeys.Intersect(incoming.Select(p => p.Key)).Any()) throw PropertyFileEditor.Error("A name cannot be both imported and removed.");

                var groups = PropertyFileEditor.RequireGroups(record);
                FieldTypeKeyValuePairs group;
                if (options.NewGroup != null)
                {
                    group = KeyValuePairsUtils.NewGroup(new List<KeyValuePairEntry>(), options.NewGroup);
                    groups.Add(group);
                }
                else
                {
                    group = PropertyFileEditor.FindGroup(groups, options.Group);
                }

                PropertyFileEditor.ImportVariables(group, incoming, mode, removeKeys, policy);
                return $"Imported {incoming.Count} variable(s) ({(options.NewGroup != null ? "new group" : mode.ToString().ToLowerInvariant())}) into variable group {PropertyFileEditor.GroupLabel(group)}; it now holds {group.Pairs.Count} variable(s).";
            });

        public static Task PropertyFileResolveDuplicates(this VaultContext context, PropertyFileResolveDuplicatesOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var keepFirst = string.Equals(options.Keep, "first", StringComparison.OrdinalIgnoreCase);
                if (!keepFirst && !string.Equals(options.Keep, "last", StringComparison.OrdinalIgnoreCase)) throw PropertyFileEditor.Error("--keep must be first or last.");
                var groups = PropertyFileEditor.RequireGroups(record);
                var selected = string.IsNullOrEmpty(options.Group) ? groups.ToList() : new List<FieldTypeKeyValuePairs> { PropertyFileEditor.FindGroup(groups, options.Group) };
                var resolved = selected.SelectMany(g => PropertyFileEditor.ResolveDuplicates(g, keepFirst)).ToList();
                return resolved.Count == 0 ? "No variable name repeats with different values." : $"Resolved: {string.Join(", ", resolved)}.";
            });

        private static T ParseEnum<T>(string text, string option) where T : struct
        {
            if (Enum.TryParse<T>(text.Replace("-", ""), true, out var value)) return value;
            throw PropertyFileEditor.Error($"{option} must be one of: {string.Join(", ", Enum.GetNames(typeof(T)).Select(n => n.ToLowerInvariant()))}.");
        }

        private static PropertyFileConflictPolicy ParseConflictPolicy(string text) =>
            string.IsNullOrEmpty(text) ? PropertyFileConflictPolicy.Fail : ParseEnum<PropertyFileConflictPolicy>(text, "--on-conflict");
    }

    internal abstract class PropertyFileRevisionOptions
    {
        [Option("expected-revision", Required = false, HelpText = "fail without changes when the record revision differs")]
        public long? ExpectedRevision { get; set; }
    }

    internal abstract class PropertyFileEditOptions : PropertyFileRevisionOptions
    {
        [Option('g', "group", Required = false, HelpText = "variable group id or unique name (default: the first group)")]
        public string Group { get; set; }
    }

    [Verb("list", HelpText = "List the variable groups of a property file")]
    internal class PropertyFileListOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Option("format", Required = false, Default = "table", HelpText = "table or json")]
        public string Format { get; set; }
    }

    [Verb("get", HelpText = "Show or export property file variables (values are masked in the table unless --unmask; json, env and properties output holds real values)")]
    internal class PropertyFileGetOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Option('g', "group", Required = false, HelpText = "variable group id or unique name (default: every group)")]
        public string Group { get; set; }

        [Option("format", Required = false, Default = "table", HelpText = "table, json, env or properties")]
        public string Format { get; set; }

        [Option("unmask", Required = false, HelpText = "show values in the table")]
        public bool Unmask { get; set; }

        [Option("output", Required = false, HelpText = "write json/env/properties output to a file readable only by the current user")]
        public string Output { get; set; }
    }

    [Verb("create", HelpText = "Create a property file record with one variable group")]
    internal class PropertyFileCreateOptions
    {
        [Value(0, Required = true, MetaName = "title", HelpText = "record title")]
        public string Title { get; set; }

        [Value(1, Required = false, MetaName = "KEY=VALUE", HelpText = "variables; $BASE64:<text> for awkward characters. Put them before options such as --file, which take every following value")]
        public IEnumerable<string> Variables { get; set; }

        [Option("folder", Required = false, HelpText = "classic or Keeper Drive folder")]
        public string Folder { get; set; }

        [Option("group-name", Required = false, HelpText = "name of the variable group")]
        public string GroupName { get; set; }

        [Option("file", Required = false, HelpText = ".env, .properties, .json, .yaml or .toml file to load. One or more values.")]
        public IEnumerable<string> Files { get; set; }

        [Option("note", Required = false, HelpText = "KEY=NOTE. One or more values.")]
        public IEnumerable<string> Notes { get; set; }

        [Option("record-notes", Required = false, HelpText = "notes of the record (Keeper Drive folders)")]
        public string RecordNotes { get; set; }
    }

    [Verb("set", HelpText = "Add variables or change values and notes; other variables are untouched, new ones go last")]
    internal class PropertyFileSetOptions : PropertyFileEditOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Value(1, Required = false, MetaName = "KEY=VALUE", HelpText = "variables; $BASE64:<text> for awkward characters. Put them before options such as --file, which take every following value")]
        public IEnumerable<string> Variables { get; set; }

        [Option("note", Required = false, HelpText = "KEY=NOTE. One or more values.")]
        public IEnumerable<string> Notes { get; set; }
    }

    [Verb("unset", HelpText = "Delete variables")]
    internal class PropertyFileUnsetOptions : PropertyFileEditOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Value(1, Required = false, MetaName = "KEY", HelpText = "variable names")]
        public IEnumerable<string> Keys { get; set; }
    }

    [Verb("rename-key", HelpText = "Rename a variable, keeping its value, note and position")]
    internal class PropertyFileRenameKeyOptions : PropertyFileEditOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Value(1, Required = true, MetaName = "OLD", HelpText = "current name")]
        public string OldKey { get; set; }

        [Value(2, Required = true, MetaName = "NEW", HelpText = "new name")]
        public string NewKey { get; set; }
    }

    [Verb("group-add", HelpText = "Add a variable group (prints its id)")]
    internal class PropertyFileGroupAddOptions : PropertyFileRevisionOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Value(1, Required = false, MetaName = "KEY=VALUE", HelpText = "variables")]
        public IEnumerable<string> Variables { get; set; }

        [Option("name", Required = false, HelpText = "group name")]
        public string Name { get; set; }

        [Option("file", Required = false, HelpText = "file to load. One or more values.")]
        public IEnumerable<string> Files { get; set; }

        [Option("note", Required = false, HelpText = "KEY=NOTE. One or more values.")]
        public IEnumerable<string> Notes { get; set; }
    }

    [Verb("group-rename", HelpText = "Rename a variable group (its id does not change)")]
    internal class PropertyFileGroupRenameOptions : PropertyFileRevisionOptions
    {
        [Option('g', "group", Required = true, HelpText = "variable group id or unique name")]
        public string Group { get; set; }

        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Option("name", Required = true, HelpText = "new group name")]
        public string Name { get; set; }
    }

    [Verb("group-remove", HelpText = "Delete a variable group (a property file always keeps one)")]
    internal class PropertyFileGroupRemoveOptions : PropertyFileEditOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Option("all", Required = false, HelpText = "delete every group")]
        public bool All { get; set; }
    }

    [Verb("import", HelpText = "Import local files into a variable group")]
    internal class PropertyFileImportOptions : PropertyFileEditOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Option("file", Required = true, HelpText = ".env, .properties, .json, .yaml or .toml file; several files only with --mode append")]
        public IEnumerable<string> Files { get; set; }

        [Option("format", Required = false, HelpText = "env, properties, json, yaml or toml (default: from the file name)")]
        public string Format { get; set; }

        [Option("mode", Required = false, Default = "replace", HelpText = "replace, merge (all or nothing) or append (the Vault's import dialog)")]
        public string Mode { get; set; }

        [Option("new-group", Required = false, HelpText = "import into a new group with this name")]
        public string NewGroup { get; set; }

        [Option("remove-key", Required = false, HelpText = "delete this name (merge only). One or more values.")]
        public IEnumerable<string> RemoveKeys { get; set; }

        [Option("on-conflict", Required = false, HelpText = "append only: fail (default), keep-existing or keep-imported")]
        public string OnConflict { get; set; }
    }

    [Verb("resolve-duplicates", HelpText = "Keep one value per name that repeats with different values")]
    internal class PropertyFileResolveDuplicatesOptions : PropertyFileEditOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "record UID, path or title")]
        public string Record { get; set; }

        [Option("keep", Required = true, HelpText = "first or last")]
        public string Keep { get; set; }
    }
}
