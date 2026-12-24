using Cli;
using KeeperSecurity.Enterprise;
using KeeperSecurity.Vault;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using KeeperSecurity.Utils;
using CommandLine;
using KeeperSecurity.BreachWatch;
using System.Diagnostics;
using System.IO;
using ZeroDep;


namespace Commander
{
    internal partial class VaultContext
    {
        internal readonly VaultOnline Vault;
        internal string CurrentFolder;
        internal string CurrentNsfFolder;
        internal EnterpriseData EnterpriseData { get; set; }
        internal IEnterpriseContext EnterpriseContext { get; set; }

        public VaultContext(VaultOnline vault)
        {
            Vault = vault;
        }

        /// <summary>
        /// Resolves <paramref name="path"/> to a single classic folder.
        /// </summary>
        /// <remarks>
        /// Throws <see cref="AmbiguousFolderException"/> if a path segment names more than
        /// one subfolder; returns <c>false</c> (not an exception) if a segment matches zero subfolders.
        /// </remarks>
        public bool ResolvePath(string path, out FolderNode node)
        {
            var res = ResolvePath(path, out node, out var text);
            if (res)
            {
                res = string.IsNullOrEmpty(text);
            }

            return res;
        }

        /// <summary>
        /// Resolves <paramref name="path"/> to a folder, treating a trailing unresolved segment as a record
        /// title/pattern returned via <paramref name="text"/> instead of failing.
        /// </summary>
        /// <remarks>
        /// Throws <see cref="AmbiguousFolderException"/> if a path segment names more than
        /// one subfolder; returns <c>false</c> (not an exception) if a non-trailing segment matches zero subfolders.
        /// </remarks>
        public bool ResolvePath(string path, out FolderNode node, out string text)
        {
            node = null;
            text = null;
            if (string.IsNullOrEmpty(CurrentFolder) || CurrentFolder == Vault.RootFolder.FolderUid)
            {
                node = Vault.RootFolder;
            }
            else
            {
                Vault.TryGetFolder(CurrentFolder, out node);
            }

            if (string.IsNullOrEmpty(path)) return true;
            path = path.Trim();
            if (string.IsNullOrEmpty(path))
            {
                return node != null;
            }

            if (path[0] == '/')
            {
                path = path.Substring(1);
                node = Vault.RootFolder;
            }

            foreach (var folder in path.TokenizeArguments(CommandExtensions.IsPathDelimiter))
            {
                if (folder == "..")
                {
                    if (!string.IsNullOrEmpty(node.ParentUid))
                    {
                        if (!Vault.TryGetFolder(node.ParentUid, out node))
                        {
                            return false;
                        }
                    }
                    else if (!string.IsNullOrEmpty(node.FolderUid))
                    {
                        node = Vault.RootFolder;
                    }
                    else
                    {
                        return false;
                    }
                }
                else
                {
                    FolderNode uidMatch = null;
                    var nameMatches = new List<FolderNode>();
                    foreach (var subFolder in node.Subfolders)
                    {
                        if (!Vault.TryGetFolder(subFolder, out var subNode)) return false;

                        if (string.Equals(folder, subNode.FolderUid, StringComparison.OrdinalIgnoreCase))
                        {
                            uidMatch = subNode;
                            break;
                        }

                        if (!string.IsNullOrEmpty(subNode.Name) && string.Equals(folder, subNode.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            nameMatches.Add(subNode);
                        }
                    }

                    if (uidMatch != null)
                    {
                        node = uidMatch;
                        continue;
                    }

                    if (nameMatches.Count > 1)
                    {
                        throw new AmbiguousFolderException(folder, nameMatches);
                    }

                    if (nameMatches.Count == 1)
                    {
                        node = nameMatches[0];
                        continue;
                    }

                    if (string.IsNullOrEmpty(text))
                    {
                        text = folder;
                    }
                    else
                    {
                        return false;
                    }
                }
            }

            return true;
        }

    }

    internal static class VaultCommandExtensions
    {
        internal static void AppendVaultCommands(this VaultContext context, CliCommands cli)
        {
            cli.Commands.Add("get",
                new ParseableCommand<GetObjectOptions>
                {
                    Order = 9,
                    Description = "Get information about any Keeper object (record, folder, team, etc.)",
                    Action = async options => await context.GetCommand(options),
                });

            cli.Commands.Add("search",
                new ParseableCommand<SearchCommandOptions>
                {
                    Order = 10,
                    Description = "Search the vault. Can use a regular expression",
                    Action = context.SearchCommand
                });

            cli.Commands.Add("clipboard-copy",
                new ParseableCommand<ClipboardCopyCommandOptions>
                {
                    Order = 10,
                    Description = "Copy record data to clipboard or output",
                    Action = context.ClipboardCopyCommand
                });
            cli.Aliases.Add("cc", "clipboard-copy");

            cli.Commands.Add("find-password",
                new ParseableCommand<ClipboardCopyCommandOptions>
                {
                    Order = 10,
                    Description = "Retrieve password for a specific record",
                    Action = context.ClipboardCopyCommand
                });

            cli.Commands.Add("ls",
                new ValidatingParseableCommand<ListCommandOptions>
                {
                    Order = 11,
                    Description = "List folder content",
                    Validate = ValidateListCommandArgs,
                    Action = context.ListCommand
                });

            cli.Commands.Add("cd",
                new SimpleCommand
                {
                    Order = 12,
                    Description = "Change current folder",
                    Action = context.ChangeDirectoryCommand
                });

            cli.Commands.Add("tree",
                new ParseableCommand<TreeCommandOptions>
                {
                    Order = 13,
                    Description = "Display folder structure with optional records and verbose output",
                    Action = context.TreeCommand
                });


            cli.Commands.Add("record-history",
                new ParseableCommand<RecordHistoryCommandOptions>
                {
                    Order = 15,
                    Description = "Display record history",
                    Action = context.RecordHistoryCommand
                });
            cli.Aliases.Add("nsf-record-history", "record-history");

            cli.Commands.Add("shared-records-report",
                new ParseableCommand<SharedRecordsReportCommandOptions>
                {
                    Order = 16,
                    Description = "Report shared records in the vault",
                    Action = options => SharedRecordsReportCommand.ExecuteAsync(context, options)
                });
            cli.Aliases["srr"] = "shared-records-report";

            cli.Commands.Add("record-type-info",
                new ParseableCommand<RecordTypeInfoOptions>
                {
                    Order = 20,
                    Description = "Get record type info",
                    Action = context.RecordTypeInfoCommand
                }
            );
            cli.Aliases.Add("rti", "record-type-info");

            cli.Commands.Add("add-record",
                new ParseableCommand<AddRecordOptions>
                {
                    Order = 21,
                    Description = "Add record",
                    Action = context.AddRecordCommand
                });

            cli.Commands.Add("update-record",
                new ParseableCommand<UpdateRecordOptions>
                {
                    Order = 22,
                    Description = "Update record",
                    Action = context.UpdateRecordCommand
                });

            cli.Commands.Add("download-attachment",
                new ParseableCommand<DownloadAttachmentOptions>
                {
                    Order = 23,
                    Description = "Download Attachment(s)",
                    Action = context.DownloadAttachmentCommand
                });

            cli.Commands.Add("upload-attachment",
                new ParseableCommand<UploadAttachmentOptions>
                {
                    Order = 24,
                    Description = "Upload file attachment",
                    Action = context.UploadAttachmentCommand
                });

            cli.Commands.Add("delete-attachment",
                new ParseableCommand<DeleteAttachmentOptions>
                {
                    Order = 25,
                    Description = "Delete attachment",
                    Action = context.DeleteAttachmentCommand
                });

            cli.Commands.Add("mkdir",
                new ParseableCommand<MakeFolderOptions>
                {
                    Order = 25,
                    Description = "Make folder",
                    Action = context.MakeFolderCommand
                });

            cli.Commands.Add("rmdir",
                new ParseableCommand<FolderOptions>
                {
                    Order = 26,
                    Description = "Remove folder",
                    Action = context.RemoveFolderCommand
                });

            cli.Commands.Add("update-dir",
                new ParseableCommand<UpdateFolderOptions>
                {
                    Order = 27,
                    Description = "Update folder",
                    Action = context.UpdateFolderCommand
                });

            cli.Commands.Add("mv",
                new ParseableCommand<MoveOptions>
                {
                    Order = 28,
                    Description = "Move record or folder",
                    Action = context.MoveCommand
                });

            cli.Commands.Add("rm",
                new ParseableCommand<RemoveRecordOptions>
                {
                    Order = 29,
                    Description = "Remove record(s)",
                    Action = context.RemoveRecordCommand
                });

            cli.Commands.Add("sf-list",
                new SimpleCommand
                {
                    Order = 30,
                    Description = "List shared folders",
                    Action = context.ListSharedFoldersCommand
                });

            cli.Commands.Add("sf-user",
                new ParseableCommand<ShareFolderUserPermissionOptions>
                {
                    Order = 31,
                    Description = "Change shared folder user permissions",
                    Action = context.ShareFolderUserPermissionCommand
                });

            cli.Commands.Add("sf-record",
                new ParseableCommand<ShareFolderRecordPermissionOptions>
                {
                    Order = 32,
                    Description = "Change shared folder record permissions",
                    Action = context.ShareFolderRecordPermissionCommand
                });

            var cmd = new ParsebleVerbCommand
            {
                Order = 33,
                Description = "Change the sharing permissions of an individual record",
            };
            cmd.AddVerb<ShareRecordShareOptions>(context.ShareRecordShareCommand);
            cmd.AddVerb<ShareRecordCancelOptions>(context.ShareRecordCancelCommand);
            cmd.AddVerb<ShareRecordRevokeOptions>(context.ShareRecordRevokeCommand);
            cmd.AddVerb<ShareRecordTransferOptions>(context.ShareRecordTransferCommand);

            cli.Commands.Add("share-record", cmd);

            cli.Commands.Add("import",
                new ParseableCommand<ImportCommandOptions>
                {
                    Order = 33,
                    Description = "Imports records from JSON file",
                    Action = context.ImportCommand
                });

            cli.Commands.Add("export",
                new ParseableCommand<ExportCommandOptions>
                {
                    Order = 34,
                    Description = "Export vault data from Keeper to a local file",
                    Action = context.ExportCommand
                });

            cli.Commands.Add("download-membership",
                new ParseableCommand<DownloadMembershipCommandOptions>
                {
                    Order = 35,
                    Description = "Download shared folder membership to a JSON file",
                    Action = context.DownloadMembershipCommand
                });

            cli.Commands.Add("find-duplicates",
                new ParseableCommand<FindDuplicatesCommandOptions>
                {
                    Order = 34,
                    Description = "Find duplicate records in vault",
                    Action = context.FindDuplicatesCommand
                });
                
            cli.Commands.Add("password-report", new ParseableCommand<PasswordReportOptions>
            {
                Order = 39,
                Description = "Generate comprehensive password security report",
                Action = context.GetPasswordReport
            });

            cli.Commands.Add("file-report",
                new ParseableCommand<FileReportCommandOptions>
                {
                    Order = 38,
                    Description = "List records with file attachments",
                    Action = context.FileReportCommand
                });

            cli.Commands.Add("list-team",
                new ParseableCommand<TeamListCommandOptions>
                {
                    Order = 37,
                    Description = "Display teams",
                    Action = context.TeamListCommand
                });
            
            cli.Commands.Add("apply-membership",
                new ParseableCommand<ApplyMembershipCommandOptions>
                {
                    Order = 44,
                    Description = "Load shared folder membership from JSON file into Keeper",
                    Action = context.ApplyMembershipCommand
                });
            
            if (context.Vault.Auth.AuthContext.Enforcements.TryGetValue("allow_secrets_manager", out var value))
            {
                if (value is bool b && b)
                {
                    cli.Commands.Add("ksm",
                        new ParseableCommand<SecretManagerOptions>
                        {
                            Order = 40,
                            Description = "Keeper Secret Manager commands",
                            Action = context.SecretManagerCommand
                        });
                }
            }

            cli.Commands.Add("one-time-share",
                new ParseableCommand<OneTimeShareOptions>
                {
                    Order = 41,
                    Description = "Manage One Time Shares",
                    Action = context.OneTimeShareCommand
                });

            var trashCmd = new ParsebleVerbCommand
            {
                Order = 42,
                Description = "Manage deleted records in trash",
            };
            trashCmd.AddVerb<TrashListOptions>(context.TrashListCommand);
            trashCmd.AddVerb<TrashRestoreOptions>(context.TrashRestoreCommand);
            trashCmd.AddVerb<TrashUnshareOptions>(context.TrashUnshareCommand);
            trashCmd.AddVerb<TrashGetOptions>(context.TrashGetCommand);
            trashCmd.AddVerb<TrashPurgeOptions>(context.TrashPurgeCommand);

            cli.Commands.Add("trash", trashCmd);

            context.AppendNsfCommands(cli);

            cli.Commands.Add("sync-down",
                new ParseableCommand<SyncDownOptions>
                {
                    Order = 100,
                    Description = "Download & decrypt data",
                    Action = async (options) =>
                    {
                        var s = context.Vault.Storage.VaultSettings.Load();
                        var fullSync = options.Reset || s == null;
                        Console.WriteLine("Syncing...");
                        await context.Vault.SyncDown(fullSync: fullSync);
                        try
                        {
                            context.EnterpriseContext?.RefreshRecordRotations();
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine($"Warning: could not refresh PAM record rotations cache: {ex.Message}");
                        }
                        if (fullSync)
                        {
                            Console.WriteLine($"Decrypted {context.Vault.RecordCount} record(s)");
                        }
                    }
                });
            cli.Commands.Add("record-type-add",
                new ParseableCommand<RecordTypeAddOptions>
                {
                    Order = 81,
                    Description = "Add a new Record Type",
                    Action = context.RecordTypeAddCommand
                });
            cli.Commands.Add("record-type-update",
                new ParseableCommand<RecordTypeUpdateOptions>
                {
                    Order = 82,
                    Description = "updates a Record Type of given ID",
                    Action = context.RecordTypeUpdateCommand
                });
            cli.Commands.Add("record-type-delete",
                new ParseableCommand<RecordTypeDeleteOptions>
                {
                    Order = 83,
                    Description = "deletes a Record Type of given ID",
                    Action = context.RecordTypeDeleteCommand
                });
            cli.Commands.Add("load-record-types",
                new ParseableCommand<RecordTypeLoadOptions>
                {
                    Order = 84,
                    Description = "loads Record Types to keeper from given file",
                    Action = context.RecordTypeLoadCommand
                });
            cli.Commands.Add("download-record-types",
                new ParseableCommand<DownloadRecordTypeOptions>
                {
                    Order = 84,
                    Description = "downloads Record Types from keeper to given file",
                    Action = context.DownloadRecordTypes
                });
            cli.Commands.Add("breachwatch",
                new ParseableCommand<BreachWatchOptions>
                {
                    Order = 85,
                    Description = "BreachWatch commands",
                    Action = context.BreachWatchCommand
                });
            cli.Aliases.Add("list", "search");
            cli.Aliases.Add("d", "sync-down");
            cli.Aliases.Add("add", "add-record");
            cli.Aliases.Add("edit", "update-record");

        }

        private static Task SearchCommand(this VaultContext context, SearchCommandOptions options)
        {
            var format = (options.Format ?? "table").Trim();
            if (!string.Equals(format, "table", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"Invalid format: {options.Format}. Expected table or json.");
                return Task.FromResult(false);
            }

            if (options.Limit <= 0)
            {
                options.Limit = 100;
            }
            else if (options.Limit > 1000)
            {
                options.Limit = 1000;
            }

            Regex pattern = string.IsNullOrEmpty(options.Pattern)
                ? null
                : new Regex(options.Pattern, RegexOptions.Compiled | RegexOptions.IgnoreCase);

            var matchedRecords = context.Vault.KeeperRecords
                .Where(x => options.Verbose || x.Version == 2 || x.Version == 3)
                .Where(record =>
                {
                    if (pattern == null)
                    {
                        return true;
                    }

                    if (record.Uid == options.Pattern)
                    {
                        return true;
                    }

                    if (pattern.IsMatch(record.Title))
                    {
                        return true;
                    }

                    if (record is PasswordRecord legacy)
                    {
                        return new[] { legacy.Notes, legacy.Login, legacy.Password, legacy.Notes }
                            .Where(x => !string.IsNullOrEmpty(x))
                            .Any(x => pattern.IsMatch(x));
                    }

                    if (record is TypedRecord typed)
                    {

                        var matched = new[] { typed.Notes, typed.TypeName }
                            .Where(x => !string.IsNullOrEmpty(x))
                            .Any(x => pattern.IsMatch(x));

                        if (matched)
                        {
                            return true;
                        }

                        matched = typed.Fields
                            .Any(x => x.GetTypedFieldValues().Any(y => pattern.IsMatch(y)));
                        if (matched)
                        {
                            return true;
                        }

                        return typed.Custom
                            .Any(x => x.GetTypedFieldValues().Any(y => pattern.IsMatch(y)));
                    }

                    return false;
                })
                .Take(options.Limit)
                .ToArray();

            if (string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
            {
                var rows = matchedRecords
                    .OrderBy(r => r.Title, StringComparer.InvariantCultureIgnoreCase)
                    .Select(r => new Dictionary<string, object>
                    {
                        ["record_uid"] = r.Uid,
                        ["title"] = r.Title,
                        ["type"] = r.KeeperRecordType(),
                        ["info"] = r.KeeperRecordPublicInformation()
                    })
                    .ToArray();
                Console.WriteLine(Json.WriteFormatted(rows));
                return Task.FromResult(true);
            }

            if (matchedRecords.Length > 0)
            {
                var tab = new Tabulate(4)
                {
                    DumpRowNo = true
                };
                tab.AddHeader("Record UID", "Title", "Type", "Info");
                foreach (var r in matchedRecords)
                {
                    tab.AddRow(r.Uid, r.Title, r.KeeperRecordType(), r.KeeperRecordPublicInformation());
                }

                tab.Sort(1);
                tab.Dump();

                if (matchedRecords.Length == options.Limit)
                {
                    Console.WriteLine($"First {options.Limit} found records are shown.");
                }
            }
            else
            {
                Console.WriteLine("No records found");
            }

            return Task.FromResult(true);
        }

        private static string ValidateListCommandArgs(IReadOnlyList<string> tokens)
        {
            if (ListOptionMissingValue(tokens, "--filter", "-f", "pattern", out var error)
                || ListOptionMissingValue(tokens, "--sort", "-s", "name|date", out error))
            {
                return error;
            }

            return null;
        }

        private static bool ListOptionMissingValue(
            IReadOnlyList<string> tokens,
            string longOption,
            string shortOption,
            string exampleValue,
            out string error)
        {
            error = null;
            foreach (var option in new[] { longOption, shortOption })
            {
                var index = -1;
                for (var i = 0; i < tokens.Count; i++)
                {
                    if (tokens[i] == option)
                    {
                        index = i;
                        break;
                    }
                }

                if (index < 0)
                {
                    continue;
                }

                if (index == tokens.Count - 1 || tokens[index + 1].StartsWith("-", StringComparison.Ordinal))
                {
                    error = $"Missing value for {longOption}. Example: ls {longOption} {exampleValue}";
                    return true;
                }
            }

            return false;
        }

        private static Task ListCommand(this VaultContext context, ListCommandOptions options)
        {
            if (!string.IsNullOrEmpty(context.CurrentNsfFolder))
            {
                return ListNsfFolder(context, options);
            }

            FolderNode node = null;
            if (!string.IsNullOrEmpty(context.CurrentFolder))
            {
                context.Vault.TryGetFolder(context.CurrentFolder, out node);
            }

            if (node == null)
            {
                node = context.Vault.RootFolder;
            }

            var validSortFields = new[] { "name", "date" };
            if (!string.IsNullOrEmpty(options.Sort)
                && !validSortFields.Contains(options.Sort, StringComparer.OrdinalIgnoreCase))
            {
                Console.WriteLine($"Unknown sort field '{options.Sort}'. Supported values: name, date.");
                return Task.CompletedTask;
            }

            var sortByDate = string.Equals(options.Sort, "date", StringComparison.OrdinalIgnoreCase);

            var filterPattern = options.Filter ?? options.Pattern;
            Regex nameFilter = null;
            if (!string.IsNullOrEmpty(filterPattern))
            {
                nameFilter = CreateListNameFilter(filterPattern);
                if (nameFilter == null)
                {
                    return Task.CompletedTask;
                }
            }
            var folders = new List<FolderNode>();
            foreach (var uid in node.Subfolders)
            {
                if (!context.Vault.TryGetFolder(uid, out var folder))
                {
                    continue;
                }

                if (nameFilter == null || ListFolderMatchesFilter(folder, nameFilter))
                {
                    folders.Add(folder);
                }
            }

            folders = SortListFolders(folders, options.Reverse).ToList();

            var records = new List<KeeperRecord>();
            foreach (var uid in node.Records)
            {
                if (!context.Vault.TryGetKeeperRecord(uid, out var record))
                {
                    continue;
                }

                if (!options.All)
                {
                    if (record.Version != 2 && record.Version != 3)
                    {
                        continue;
                    }

                    if (IsListRecordHidden(context.Vault, uid))
                    {
                        continue;
                    }
                }

                if (ListRecordMatchesFilter(record, nameFilter))
                {
                    records.Add(record);
                }
            }

            records = SortListRecords(records, sortByDate, options.Reverse).ToList();

            if (folders.Count == 0 && records.Count == 0)
            {
                if (!string.IsNullOrEmpty(filterPattern))
                {
                    Console.WriteLine($"No folders or records match filter '{filterPattern}'.");
                }

                return Task.CompletedTask;
            }

            if (options.Details)
            {
                if (folders.Count > 0)
                {
                    var tab = new Tabulate(2) { DumpRowNo = true };
                    tab.AddHeader("Folder UID", "Name");
                    foreach (var folder in folders)
                    {
                        tab.AddRow(folder.FolderUid, folder.Name);
                    }

                    if (string.IsNullOrEmpty(options.Sort) && !options.Reverse)
                    {
                        tab.Sort(1);
                    }

                    tab.Dump();
                }

                if (records.Count > 0)
                {
                    var tab = new Tabulate(4) { DumpRowNo = true };
                    tab.AddHeader("Record UID", "Title", "Type", "Info");
                    foreach (var record in records)
                    {
                        tab.AddRow(
                            record.Uid,
                            record.Title,
                            record.KeeperRecordType(),
                            record.KeeperRecordPublicInformation());
                    }

                    if (string.IsNullOrEmpty(options.Sort) && !options.Reverse)
                    {
                        tab.Sort(1);
                    }

                    tab.Dump();
                }

                return Task.CompletedTask;
            }

            foreach (var name in folders.Select(f => (f.Name ?? f.FolderUid) + "/")
                         .Concat(records.Select(r => string.IsNullOrEmpty(r.Title) ? r.Uid : r.Title)))
            {
                Console.WriteLine(name);
            }

            return Task.CompletedTask;
        }

        private static Task ListNsfFolder(VaultContext context, ListCommandOptions options)
        {
            if (!context.Vault.TryGetKeeperNSFFolder(context.CurrentNsfFolder, out var node))
            {
                Console.WriteLine("Current Keeper NSF folder is no longer available. Run sync-down or cd /.");
                return Task.CompletedTask;
            }

            var filterPattern = options.Filter ?? options.Pattern;
            var nameFilter = string.IsNullOrEmpty(filterPattern) ? null : CreateListNameFilter(filterPattern);
            if (!string.IsNullOrEmpty(filterPattern) && nameFilter == null) return Task.CompletedTask;
            if (!string.IsNullOrEmpty(options.Sort) && !string.Equals(options.Sort, "name", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"Unknown sort field '{options.Sort}' for Keeper NSF folders. Supported value: name.");
                return Task.CompletedTask;
            }

            var folders = SortListFolders(node.Subfolders
                    .Select(uid => context.Vault.TryGetKeeperNSFFolder(uid, out var child) ? child : null)
                    .Where(child => child != null && ListFolderMatchesFilter(child, nameFilter)), options.Reverse)
                .ToList();
            IEnumerable<KeeperNSFRecord> records = node.Records
                .Select(uid => context.Vault.TryGetKeeperNSFRecord(uid, out var record) ? record : null)
                .Where(record => record != null && (nameFilter == null
                    || TextMatchesFilter(record.Title, nameFilter)
                    || TextMatchesFilter(record.RecordUid, nameFilter)))
                .OrderBy(record => record.Title, StringComparer.InvariantCultureIgnoreCase);
            if (options.Reverse) records = records.Reverse();

            var recordList = records.ToList();
            if (folders.Count == 0 && recordList.Count == 0 && !string.IsNullOrEmpty(filterPattern))
                Console.WriteLine($"No folders or records match filter '{filterPattern}'.");

            if (options.Details)
            {
                if (folders.Count > 0)
                {
                    var table = new Tabulate(2) { DumpRowNo = true };
                    table.AddHeader("Folder UID", "Name");
                    foreach (var folder in folders) table.AddRow(folder.FolderUid, folder.Name);
                    table.Dump();
                }
                if (recordList.Count > 0)
                {
                    var table = new Tabulate(3) { DumpRowNo = true };
                    table.AddHeader("Record UID", "Title", "Type");
                    foreach (var record in recordList)
                    {
                        var metadata = NsfHelpers.GetRecordTypeAndTitle(record);
                        table.AddRow(record.RecordUid, record.Title ?? metadata.Title, metadata.Type);
                    }
                    table.Dump();
                }
            }
            else
            {
                foreach (var folder in folders) Console.WriteLine((folder.Name ?? folder.FolderUid) + "/");
                foreach (var record in recordList) Console.WriteLine(record.Title ?? record.RecordUid);
            }

            return Task.CompletedTask;
        }

        private static IEnumerable<FolderNode> SortListFolders(
            IEnumerable<FolderNode> folders,
            bool reverse)
        {
            var ordered = folders.OrderBy(f => f.Name, StringComparer.InvariantCultureIgnoreCase);
            return reverse ? ordered.Reverse() : ordered;
        }

        private static IEnumerable<KeeperRecord> SortListRecords(
            IEnumerable<KeeperRecord> records,
            bool sortByDate,
            bool reverse)
        {
            IEnumerable<KeeperRecord> ordered = sortByDate
                ? records
                    .OrderBy(r => r.ClientModified)
                    .ThenBy(r => r.Title, StringComparer.InvariantCultureIgnoreCase)
                : records.OrderBy(r => r.Title, StringComparer.InvariantCultureIgnoreCase);
            return reverse ? ordered.Reverse() : ordered;
        }

        private static bool ListFolderMatchesFilter(FolderNode folder, Regex pattern)
        {
            return pattern == null
                || TextMatchesFilter(folder.Name, pattern)
                || TextMatchesFilter(folder.FolderUid, pattern);
        }

        private static bool IsListRecordHidden(VaultOnline vault, string recordUid)
        {
            return vault.Storage.KdRecordAccesses
                .GetLinksForSubject(recordUid)
                .Any(access => access.Hidden);
        }

        private static bool ListRecordMatchesFilter(KeeperRecord record, Regex pattern)
        {
            return pattern == null
                || TextMatchesFilter(record.Title, pattern)
                || TextMatchesFilter(record.Uid, pattern);
        }

        private static bool TextMatchesFilter(string text, Regex pattern)
        {
            return !string.IsNullOrEmpty(text) && pattern.IsMatch(text);
        }

        private static Regex CreateListNameFilter(string pattern)
        {
            if (string.IsNullOrEmpty(pattern))
            {
                return null;
            }

            try
            {
                var regexPattern = Regex.Escape(pattern)
                    .Replace(@"\*", ".*")
                    .Replace(@"\?", ".");
                return new Regex(regexPattern, RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
            }
            catch (ArgumentException ex)
            {
                Console.WriteLine($"Warning: Invalid filter pattern: {ex.Message}");
                return null;
            }
        }

        private static Task ChangeDirectoryCommand(this VaultContext context, string name)
        {
            var reference = name?.Trim();
            if (string.Equals(reference, "/", StringComparison.Ordinal))
            {
                context.CurrentFolder = null;
                context.CurrentNsfFolder = null;
                return Task.CompletedTask;
            }

            if (!string.IsNullOrEmpty(context.CurrentNsfFolder))
            {
                if (string.Equals(reference, "..", StringComparison.Ordinal))
                {
                    if (context.Vault.TryGetKeeperNSFFolder(context.CurrentNsfFolder, out var current)
                        && !string.IsNullOrEmpty(current.ParentUid)
                        && context.Vault.TryGetKeeperNSFFolder(current.ParentUid, out _))
                        context.CurrentNsfFolder = current.ParentUid;
                    else
                        context.CurrentNsfFolder = null;
                    return Task.CompletedTask;
                }

                if (context.Vault.TryGetKeeperNSFFolder(context.CurrentNsfFolder, out var parent))
                {
                    var children = parent.Subfolders
                        .Select(uid => context.Vault.TryGetKeeperNSFFolder(uid, out var child) ? child : null)
                        .Where(child => child != null && (string.Equals(child.Name, reference, StringComparison.OrdinalIgnoreCase)
                            || string.Equals(child.FolderUid, reference, StringComparison.OrdinalIgnoreCase)))
                        .Take(2).ToList();
                    if (children.Count == 1)
                    {
                        context.CurrentNsfFolder = children[0].FolderUid;
                        return Task.CompletedTask;
                    }
                    if (children.Count > 1)
                    {
                        Console.WriteLine($"Ambiguous folder name: {name}. Use its UID.");
                        return Task.CompletedTask;
                    }
                }
            }

            if (string.Equals(reference, "..", StringComparison.Ordinal)
                && string.IsNullOrEmpty(context.CurrentFolder))
            {
                return Task.CompletedTask;
            }

            if ((!string.IsNullOrEmpty(reference) && context.Vault.TryGetFolder(reference, out var node))
                || context.ResolvePath(reference, out node))
            {
                context.CurrentFolder = node.FolderUid;
                context.CurrentNsfFolder = null;
            }
            else if (!string.IsNullOrEmpty(reference)
                && context.Vault.TryResolveKeeperNSFFolderReference(reference, out var nsfFolder))
            {
                context.CurrentFolder = null;
                context.CurrentNsfFolder = nsfFolder.FolderUid;
            }
            else
            {
                Console.WriteLine($"Invalid folder name: {name}");
            }

            return Task.FromResult(true);
        }

        private static Task TreeCommand(this VaultContext context, TreeCommandOptions options)
        {
            return context.EnhancedTreeCommand(options);
        }


        private static IEnumerable<string> ToRecordChangeNames(this RecordChange changes)
        {
            if ((changes & RecordChange.RecordType) != 0)
            {
                yield return "Record Type";
            }

            if ((changes & RecordChange.Title) != 0)
            {
                yield return "Title";
            }

            if ((changes & RecordChange.Login) != 0)
            {
                yield return "Login";
            }

            if ((changes & RecordChange.Password) != 0)
            {
                yield return "Password";
            }

            if ((changes & RecordChange.Url) != 0)
            {
                yield return "URL";
            }

            if ((changes & RecordChange.Notes) != 0)
            {
                yield return "Notes";
            }

            if ((changes & RecordChange.Totp) != 0)
            {
                yield return "Totp";
            }

            if ((changes & RecordChange.Hostname) != 0)
            {
                yield return "Hostname";
            }

            if ((changes & RecordChange.Address) != 0)
            {
                yield return "Address";
            }

            if ((changes & RecordChange.PaymentCard) != 0)
            {
                yield return "Payment Card";
            }

            if ((changes & RecordChange.CustomField) != 0)
            {
                yield return "Custom Field";
            }

            if ((changes & RecordChange.File) != 0)
            {
                yield return "File";
            }
        }

        private static async Task RecordHistoryCommand(this VaultContext context, string recordUid)
        {
            if (string.IsNullOrEmpty(recordUid))
            {
                throw new Exception("\"record-history\" command requires <RECORD UID> parameter");
            }

            var tab = new Tabulate(4);
            tab.AddHeader("Version", "Modification Date", "Username", "Changed");
            var history = await context.Vault.GetRecordHistory(recordUid);
            for (var i = 0; i < history.Length; i++)
            {
                var h = history[i];

                var changes = string.Join(", ", h.RecordChange.ToRecordChangeNames());
                tab.AddRow($"V.{history.Length - i}", h.KeeperRecord.ClientModified.ToString("G"), h.Username, changes);
            }

            tab.Dump();
        }

        private static Task GetPasswordReport(this VaultContext context, PasswordReportOptions options)
        {
            var policyString = "12,2,2,2,0";
            var filterToFailingOnly = false;

            if (!string.IsNullOrEmpty(options.PolicyFlag))
            {
                policyString = options.PolicyFlag;
                filterToFailingOnly = true;
            }
            else if (options.Length > 0 || options.Lower > 0 || options.Upper > 0 || options.Digits > 0 || options.Special > 0)
            {
                var length = options.Length > 0 ? options.Length : 12;
                policyString = $"{length},{options.Lower},{options.Upper},{options.Digits},{options.Special}";
                filterToFailingOnly = true;
            }
            else if (!string.IsNullOrEmpty(options.Policy))
            {
                policyString = options.Policy;
                filterToFailingOnly = false;
            }

            var strength = passwordStrength(policyString);

            Console.WriteLine($"     Password Length: {strength.Length}");
            Console.WriteLine($"Lowercase characters: {strength.Lower}");
            Console.WriteLine($"Uppercase characters: {strength.Upper}");
            Console.WriteLine($"              Digits: {strength.Digits}");
            if (strength.Symbols > 0)
            {
                Console.WriteLine($"    Special characters: {strength.Symbols}");
            }
            Console.WriteLine();

            var records = new List<KeeperRecord>();

            if (!string.IsNullOrEmpty(options.Folder))
            {
                if (context.ResolvePath(options.Folder, out var folder))
                {
                    foreach (var recordId in folder.Records)
                    {
                        if (context.Vault.TryGetKeeperRecord(recordId, out var rec))
                        {
                            records.Add(rec);
                        }
                    }
                }
                else
                {
                    Console.WriteLine($"Invalid folder: {options.Folder}");
                    return Task.CompletedTask;
                }
            }
            else
            {
                records.AddRange(context.Vault.KeeperRecords.Where(r => r.Version == 2 || r.Version == 3));
            }

            var recordsWithPasswords = new List<(KeeperRecord record, string password)>();
            foreach (var rec in records)
            {
                try
                {
                    var password = ExtractPassword(rec);
                    if (!string.IsNullOrWhiteSpace(password) && password.Trim().Length > 0)
                    {
                        recordsWithPasswords.Add((rec, password.Trim()));
                    }
                }
                catch (Exception)
                {
                    continue;
                }
            }

            if (recordsWithPasswords.Count == 0)
            {
                Console.WriteLine("No records with passwords found.");
                return Task.CompletedTask;
            }

            var tab = new Tabulate(8)
            {
                DumpRowNo = true
            };
            tab.AddHeader("Record UID", "Title", "Description", "Length", "Lower", "Upper", "Digits", "Special");

            foreach (var (rec, password) in recordsWithPasswords)
            {
                try
                {
                    //skip empties
                    if (string.IsNullOrWhiteSpace(password))
                    {
                        continue;
                    }

                    var description = rec.KeeperRecordPublicInformation();
                    var length = password.Length;
                    var lower = password.Count(char.IsLower);
                    var upper = password.Count(char.IsUpper);
                    var digits = password.Count(char.IsDigit);
                    var special = password.Count(c => "!@#$%()+;<>=?[]{}^.,".Contains(c));

                    if (filterToFailingOnly)
                    {
                        var meetsPolicy = length >= strength.Length &&
                                         lower >= strength.Lower &&
                                         upper >= strength.Upper &&
                                         digits >= strength.Digits &&
                                         special >= strength.Symbols;

                        if (meetsPolicy)
                        {
                            continue;
                        }
                    }

                    tab.AddRow(rec.Uid, rec.Title, description, length.ToString(), lower.ToString(),
                              upper.ToString(), digits.ToString(), special.ToString());
                }
                catch (Exception ex)
                {
                    if (options.Verbose)
                    {
                        Console.WriteLine($"Skipping record {rec.Uid} due to error: {ex.Message}");
                    }
                }
            }

            tab.Dump();

            return Task.CompletedTask;
        }

        private static string ExtractPassword(KeeperRecord record)
        {
            switch (record)
            {
                case PasswordRecord passwordRecord:
                    return passwordRecord.Password;
                case TypedRecord typed:
                    var passwordField = typed.Fields.FirstOrDefault(x => x.FieldName == "password");
                    if (passwordField is TypedField<string> stringField && stringField.Count > 0)
                    {
                        return stringField.Values.FirstOrDefault();
                    }
                    break;
                case FileRecord:
                    // File records don't have passwords
                    return null;
            }
            return null;
        }

        public class PasswordStrength
        {
            public int Length { get; set; }
            public int Lower { get; set; }
            public int Upper { get; set; }
            public int Digits { get; set; }
            public int Symbols { get; set; }

            private const int DEFAULT_PASSWORD_LENGTH = 20;
            private static readonly List<char> PW_SPECIAL_CHARACTERS = "!@#$%()+;<>=?[]{}^.,".ToCharArray().ToList();

            public override string ToString()
            {
                return $"Length: {Length}, Lower: {Lower}, Upper: {Upper}, Digits: {Digits}, Symbols: {Symbols}";
            }

            public PasswordStrength(string policy)
            {
                if (string.IsNullOrWhiteSpace(policy))
                {
                    throw new ArgumentException("Policy string cannot be null or empty.");
                }

                var parts = policy.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 5)
                {
                    throw new ArgumentException("Policy must contain at least 5 comma-separated integers.");
                }

                if (!int.TryParse(parts[0].Trim(), out int length) ||
                    !int.TryParse(parts[1].Trim(), out int lower) ||
                    !int.TryParse(parts[2].Trim(), out int upper) ||
                    !int.TryParse(parts[3].Trim(), out int digits) ||
                    !int.TryParse(parts[4].Trim(), out int symbols))
                {
                    throw new ArgumentException("Policy string contains non-integer values.");
                }

                Length = length;
                Lower = lower;
                Upper = upper;
                Digits = digits;
                Symbols = symbols;
            }

            public bool MeetsPolicy(PasswordStrength desiredPolicy)
            {
                var properties = typeof(PasswordStrength)
                        .GetProperties()
                        .Where(p => p.PropertyType == typeof(int));

                foreach (var prop in properties)
                {
                    int currentValue = (int) (prop.GetValue(this) ?? 0);
                    int requiredValue = (int) (prop.GetValue(desiredPolicy) ?? 0);

                    if (currentValue < requiredValue)
                    {
                        return false;
                    }
                }

                return true;
            }

            public bool ValidateCurrentPassword(string password)
            {
                if (string.IsNullOrEmpty(password))
                {
                    return false;
                }

                if (password.Length < Length)
                {
                    return false;
                }

                int lowerCount = password.Count(char.IsLower);
                int upperCount = password.Count(char.IsUpper);
                int digitCount = password.Count(char.IsDigit);
                int symbolCount = password.Count(c => PW_SPECIAL_CHARACTERS.Contains(c));
                int length = password.Length;

                var currentPolicy = new PasswordStrength($"{length},{lowerCount},{upperCount},{digitCount},{symbolCount}");
                return currentPolicy.MeetsPolicy(this);
            }

        }

        public static PasswordStrength passwordStrength(string policy)
        {
            var policyList = new List<int>();

            foreach (var item in policy.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (int.TryParse(item.Trim(), out int value))
                {
                    policyList.Add(value);
                }
                else
                {
                    throw new ArgumentException($"Invalid policy value: {item}, only comma seperated numbers as a string is supported for policy");
                }
            }

            if (policyList.Count < 5)
            {
                throw new ArgumentException("Policy must contain at least 5 comma-separated integers.");
            }

            return new PasswordStrength($"{policyList[0]},{policyList[1]},{policyList[2]},{policyList[3]},{policyList[4]}");
        }
    }

    internal static class ExportCommandExtensions
    {
        public static async Task ExportCommand(this VaultContext context, ExportCommandOptions options)
        {
            var filename = options.FileName;

            if (!filename.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                filename += ".json";
            }

            if (File.Exists(filename) && !options.Force)
            {
                Console.Write($"File \"{filename}\" already exists. Overwrite? (y/n): ");
                var response = Console.ReadLine()?.Trim().ToLower();
                if (response != "y" && response != "yes")
                {
                    Console.WriteLine("Export cancelled.");
                    return;
                }
            }

            Console.WriteLine("Exporting vault data...");

            var excludeSharedFolders = options.ExcludeSharedFolders;

            await context.Vault.ExportVaultToFile(
                filename,
                recordUids: null,
                includeSharedFolders: !excludeSharedFolders
                );

            var fileInfo = new FileInfo(filename);
            var table = new Tabulate(2)
            {
                LeftPadding = 4
            };
            table.SetColumnRightAlign(0, true);

            var recordCount = context.Vault.KeeperRecords.Count(r => r.Version == 2 || r.Version == 3);
            var sharedFolderCount = excludeSharedFolders ? 0 : context.Vault.SharedFolders.Count();

            table.AddRow("Records Exported:", recordCount);
            if (!excludeSharedFolders)
            {
                table.AddRow("Shared Folders:", sharedFolderCount);
            }
            table.AddRow("File Size:", $"{fileInfo.Length:N0} bytes");
            table.AddRow("Output File:", filename);

            table.Dump();

            Console.WriteLine();
            Console.WriteLine("Export completed successfully.");
        }
    }
    
    internal static class DownloadMembershipCommandExtensions
    {
        public static async Task DownloadMembershipCommand(this VaultContext context, DownloadMembershipCommandOptions options)
        {
            if (string.IsNullOrEmpty(options.Source))
            {
                options.Source = "keeper";
            }
            
            var source = options.Source.ToLower();
            if (source != "keeper" && source != "lastpass" && source != "thycotic")
            {
                throw new Exception($"Invalid source '{options.Source}'. Valid values: keeper, lastpass, thycotic");
            }
            
            if (source != "keeper")
            {
                throw new NotImplementedException($"Membership download source '{source}' is not supported");
            }

            var filename = string.IsNullOrEmpty(options.FileName) 
                ? "shared_folder_membership.json" 
                : options.FileName;
            
            if (!filename.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                filename += ".json";
            }

            if (File.Exists(filename) && options.Force)
            {
                Console.WriteLine($"File \"{filename}\" will be overwritten (--force flag is set).");
            }

            Console.WriteLine($"Downloading shared folder membership from {source}...");
            
            var downloadOptions = new DownloadMembershipOptions
            {
                FoldersOnly = options.FoldersOnly,
                SubFolderHandling = options.SubFolder
            };

            if (!string.IsNullOrEmpty(options.Permissions))
            {
                var perms = options.Permissions.ToLower();
                if (perms.Contains("u"))
                {
                    downloadOptions.ForceManageUsers = true;
                }
                if (perms.Contains("r"))
                {
                    downloadOptions.ForceManageRecords = true;
                }
            }
            
            if (!string.IsNullOrEmpty(options.Restrictions))
            {
                var restrictions = options.Restrictions.ToLower();
                if (restrictions.Contains("u"))
                {
                    downloadOptions.ForceManageUsers = false;
                }
                if (restrictions.Contains("r"))
                {
                    downloadOptions.ForceManageRecords = false;
                }
            }

            KeeperSecurity.Commands.ExportFile exportFile;
            if (File.Exists(filename) && !options.Force)
            {
                await context.Vault.MergeMembershipToFile(filename, downloadOptions);
                exportFile = await context.Vault.DownloadMembership(downloadOptions);
            }
            else
            {
                await context.Vault.DownloadMembershipToFile(filename, downloadOptions);
                exportFile = await context.Vault.DownloadMembership(downloadOptions);
            }

            var table = new Tabulate(2)
            {
                LeftPadding = 4
            };
            table.SetColumnRightAlign(0, true);
            
            var sharedFolderCount = exportFile.SharedFolders?.Length ?? 0;
            var teamCount = exportFile.Teams?.Length ?? 0;
            
            table.AddRow("Shared Folders:", sharedFolderCount);
            if (!options.FoldersOnly)
            {
                table.AddRow("Teams:", teamCount);
            }
            table.AddRow("Output File:", filename);
            
            table.Dump();
            
            Console.WriteLine();
            Console.WriteLine("Download membership completed successfully.");
        }
    }
    
    class VaultForceOptions
    {
        [Option('f', "force", Required = false, HelpText = "Skip confirmation")]
        public bool Force { get; set; }
    }

    class DownloadMembershipCommandOptions
    {
        [Option("source", Required = false, Default = "keeper",
            HelpText = "Shared folder membership source: keeper, lastpass, thycotic. Currently only keeper is supported.")]
        public string Source { get; set; }

        [Value(0, Required = false, HelpText = "Output JSON filename (default: shared_folder_membership.json)")]
        public string FileName { get; set; }

        [Option('f', "force", Required = false, Default = false,
            HelpText = "If file exists, force will overwrite it otherwise it will be merged")]
        public bool Force { get; set; }

        [Option("folders-only", Required = false, Default = false,
            HelpText = "Download shared folders only, skip teams")]
        public bool FoldersOnly { get; set; }

        [Option('p', "permissions", Required = false,
            HelpText = "Force shared folder permissions: manage (U)sers, manage (R)ecords")]
        public string Permissions { get; set; }

        [Option('r', "restrictions", Required = false,
            HelpText = "Force shared folder restrictions: manage (U)sers, manage (R)ecords")]
        public string Restrictions { get; set; }

        [Option("sub-folder", Required = false,
            HelpText = "Shared sub-folder handling: 'ignore' or 'flatten'")]
        public string SubFolder { get; set; }
    }
    
    class ExportCommandOptions
    {
        [Value(0, Required = true, HelpText = "JSON export filename")]
        public string FileName { get; set; }

        [Option('f', "force", Required = false, Default = false, 
            HelpText = "Overwrite existing file without prompting")]
        public bool Force { get; set; }

        [Option('x', "exclude-shared-folders", Required = false, Default = false,
            HelpText = "Exclude shared folders from export")]
        public bool ExcludeSharedFolders { get; set; }
    }

    class SearchCommandOptions
    {
        [Option('v', "verbose", Required = false, Default = false, HelpText = "show all records")]
        public bool Verbose { get; set; }

        [Option("limit", Required = false, Default = 0, HelpText = "limit output")]
        public int Limit { get; set; }

        [Option("format", Required = false, Default = "table", HelpText = "output format: table or json")]
        public string Format { get; set; }

        [Value(0, Required = false, MetaName = "pattern", HelpText = "search pattern")]
        public string Pattern { get; set; }
    }

    class ListCommandOptions
    {
        [Option('l', "list", Required = false, Default = false, HelpText = "show detailed table output")]
        public bool Details { get; set; }

        [Option('a', "all", Required = false, Default = false,
            HelpText = "show all records, including hidden ones and non-standard record versions")]
        public bool All { get; set; }

        [Option('f', "filter", Required = false,
            HelpText = "filter records by name (wildcards * ?). Example: ls --filter \"Test*\"")]
        public string Filter { get; set; }

        [Option('s', "sort", Required = false,
            HelpText = "sort records by field: name (default) or date. Example: ls --sort date")]
        public string Sort { get; set; }

        [Option('r', "reverse", Required = false, Default = false, HelpText = "reverse the sort order")]
        public bool Reverse { get; set; }

        [Value(0, Required = false, MetaName = "pattern",
            HelpText = "optional filter pattern (wildcards * ?). Example: ls \"Test*\"")]
        public string Pattern { get; set; }
    }

    internal class TreeCommandOptions
    {
        [Value(0, Required = false, MetaName = "folder", HelpText = "folder path or UID")]
        public string Folder { get; set; }

        [Option('v', "verbose", Required = false, HelpText = "verbose output with IDs")]
        public bool Verbose { get; set; }

        [Option('r', "record", Required = false, HelpText = "show records along with folders")]
        public bool Record { get; set; }

        [Option('s', "shares", Required = false, HelpText = "show shares along with folders")]
        public bool Shares { get; set; }

        [Option("ns", Required = false, HelpText = "show NSF folder and record permissions")]
        public bool NsfShares { get; set; }

        [Option('f', "format", Required = false, Default = "table", HelpText = "output format: table or json")]
        public string Format { get; set; }

        [Option("output", Required = false, HelpText = "write JSON output to a file")]
        public string Output { get; set; }

        [Option("hk", Required = false, HelpText = "hide share permissions key (valid with --shares / --ns)")]
        public bool HideSharedKeys { get; set; }

        [Option('h', "hide-shared-keys", Required = false, HelpText = "hide share permissions key (legacy alias)")]
        public bool LegacyHideSharedKeys { get; set; }

        public bool ShouldHideSharedKeys => HideSharedKeys || LegacyHideSharedKeys;

        [Option('t', "title", Required = false, HelpText = "optional title for the folder structure")]
        public string Title { get; set; }
    }

    class SyncDownOptions
    {
        [Option("reset", Required = false, Default = false, HelpText = "resets on-disk storage")]
        public bool Reset { get; set; }
    }

    class PasswordReportOptions
    {
        [Value(0, Required = false, MetaName = "policy", HelpText = "Password complexity policy. Length,Lower,Upper,Digits,Special. Default is 12,2,2,2,0")]
        public string Policy { get; set; }

        [Option("policy", Required = false, HelpText = "Password complexity policy (filter to failing records only). Length,Lower,Upper,Digits,Special.")]
        public string PolicyFlag { get; set; }

        [Option("length", Required = false, Default = 0, HelpText = "Minimum password length.")]
        public int Length { get; set; }

        [Option("upper", Required = false, Default = 0, HelpText = "Minimum uppercase characters.")]
        public int Upper { get; set; }

        [Option("lower", Required = false, Default = 0, HelpText = "Minimum lowercase characters.")]
        public int Lower { get; set; }

        [Option("digits", Required = false, Default = 0, HelpText = "Minimum digits count.")]
        public int Digits { get; set; }

        [Option("special", Required = false, Default = 0, HelpText = "Minimum special characters.")]
        public int Special { get; set; }

        [Option("verbose", Required = false, Default = false, HelpText = "Display verbose information.")]
        public bool Verbose { get; set; }

        [Option("folder", Required = false, HelpText = "folder path or UID.")]
        public string Folder { get; set; }
    }

}
