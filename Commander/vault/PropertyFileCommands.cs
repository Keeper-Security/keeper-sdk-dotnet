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

                PropertyFileEditor.CheckRevision(revision, expectedRevision);

                // The record is cached in the vault. If an edit fails, undo the changes so they aren't accidentally saved during the next edit.
                var restore = PropertyFileEditor.Snapshot(typed);
                try
                {
                    var message = mutate(typed);
                    try
                    {
                        // Never overwrite a pinned revision. If the record has changed, don't save the changes.
                        await context.Vault.UpdateRecord(typed, true, !expectedRevision.HasValue);
                    }
                    catch (Exception e) when (expectedRevision.HasValue && VaultOnline.IsOutOfSyncError(e))
                    {
                        throw PropertyFileEditor.Error("The record was changed by someone else. Nothing was saved; run the command again.");
                    }

                    if (!string.IsNullOrEmpty(message)) Console.WriteLine(message);
                }
                catch
                {
                    restore();
                    throw;
                }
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

            var path = Path.GetFullPath(PropertyFileEditor.ExpandPath(output));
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


        // Reading a property file counts as opening a record, so log an open_record audit event, just like the get command does.
        private static void AuditOpen(VaultContext context, TypedRecord record) => context.Vault.AuditLogRecordOpen(record.Uid);

        public static Task PropertyFileList(this VaultContext context, PropertyFileListOptions options)
        {
            if (!TryLoad(context, options.Record, out var record, out var revision)) return Task.CompletedTask;
            AuditOpen(context, record);
            var groups = PropertyFileEditor.RequireGroups(record);
            if (string.Equals(options.Format, "json", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine(PropertyFileEditor.ToJsonGroupList(record.Uid, record.Title, revision, groups));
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

                    AuditOpen(context, record);
                    return Task.CompletedTask;
                }

                string text;
                if (format == "json")
                {
                    text = PropertyFileEditor.ToJsonGroups(record.Uid, record.Title, revision, groups);
                }
                else if (format == "env" || format == "properties")
                {
                    text = PropertyFileEditor.ToMountedText(groups, format);
                }
                else
                {
                    Console.WriteLine("Error: --format must be table, json, env or properties.");
                    return Task.CompletedTask;
                }

                WriteOutput(string.IsNullOrEmpty(options.Output) ? text.TrimEnd('\n') + "\n" : text, options.Output);
                AuditOpen(context, record);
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

                var pairs = KeyValuePairsUtils.PersistPairs(PropertyFileEditor.NewVariables(options.Files, options.Variables, options.Notes, options.Format), "the group");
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
                        Fields = new[] { "keyValuePairs=$JSON:" + PropertyFileEditor.ToJsonGroup(KeyValuePairsUtils.JsTrim(options.GroupName), pairs) },
                    });
                    return;
                }

                if (!context.ResolvePath(folder, out var node))
                {
                    Console.WriteLine($"Cannot resolve folder {folder}");
                    return;
                }
                if (context.IsRecordTypeRestricted(KeyValuePairsUtils.PropertyFileRecordType))
                {
                    Console.WriteLine($"Error: Record type '{KeyValuePairsUtils.PropertyFileRecordType}' is restricted by your enterprise role policy and cannot be created.");
                    return;
                }

                var record = PropertyFileEditor.NewRecord(context.Vault, title, options.GroupName, pairs);
                var created = await context.Vault.CreateRecord(record, node.FolderUid);
                Console.WriteLine($"Record created: {created.Uid}");
            }
            catch (ArgumentException e)
            {
                Console.WriteLine($"Error: {e.Message}");
            }
        }

        public static Task PropertyFileSet(this VaultContext context, PropertyFileSetOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var updates = PropertyFileEditor.ParseAssignments(options.Variables, options.Notes, true);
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
                var pairs = PropertyFileEditor.NewVariables(options.Files, options.Variables, options.Notes, options.Format);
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
                var removed = PropertyFileEditor.RemoveGroups(record, options.Group, options.All);
                return $"Removed {removed} variable group(s); a property file always keeps at least one group.";
            });

        public static Task PropertyFileImport(this VaultContext context, PropertyFileImportOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var mode = ParseEnum<PropertyFileImportMode>(options.Mode ?? "replace", "--mode");
                var policy = ParseConflictPolicy(options.OnConflict);
                if (options.UnnamedGroup && options.NewGroup != null) throw PropertyFileEditor.Error("Give either --new-group or --unnamed-group.");
                var newGroup = options.UnnamedGroup ? "" : options.NewGroup;
                var (group, imported) = PropertyFileEditor.ImportFiles(record, options.Files, options.Format, mode, options.Group,
                    newGroup, options.RemoveKeys, policy, warning => Console.WriteLine($"Skipped: {warning}"));
                return $"Imported {imported} variable(s) ({(newGroup != null ? "new group" : mode.ToString().ToLowerInvariant())}) into variable group {PropertyFileEditor.GroupLabel(group)}; it now holds {group.Pairs.Count} variable(s).";
            });

        public static Task PropertyFileResolveDuplicates(this VaultContext context, PropertyFileResolveDuplicatesOptions options) =>
            Edit(context, options.Record, options.ExpectedRevision, record =>
            {
                var keepFirst = string.Equals(options.Keep, "first", StringComparison.OrdinalIgnoreCase);
                if (!keepFirst && !string.Equals(options.Keep, "last", StringComparison.OrdinalIgnoreCase)) throw PropertyFileEditor.Error("--keep must be first or last.");
                // If no name has conflicting values, return an error and don't save anything.
                var resolved = PropertyFileEditor.ResolveDuplicates(record, options.Group, keepFirst);
                return $"Resolved: {string.Join(", ", resolved)}.";
            });

        private static T ParseEnum<T>(string text, string option) where T : struct
        {
            // Only accept valid mode names. Do not allow numeric values like 7, as they could trigger an undefined mode.
            var name = Enum.GetNames(typeof(T)).FirstOrDefault(n => string.Equals(n, text.Replace("-", ""), StringComparison.OrdinalIgnoreCase));
            if (name != null) return (T) Enum.Parse(typeof(T), name);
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

        [Option("format", Required = false, HelpText = "file format: env, properties, json, yaml or toml (default: from the file name)")]
        public string Format { get; set; }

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

        [Option("format", Required = false, HelpText = "file format: env, properties, json, yaml or toml (default: from the file name)")]
        public string Format { get; set; }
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

        [Option("unnamed-group", Required = false, HelpText = "import into a new group without a name (--new-group needs a value)")]
        public bool UnnamedGroup { get; set; }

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
