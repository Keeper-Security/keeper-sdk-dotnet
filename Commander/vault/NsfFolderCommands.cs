using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using CommandLine;
using KeeperSecurity.Vault;

namespace Commander
{
    internal static class NsfFolderCommandExtensions
    {
        // A folder name cannot use a single "/". It looks like a path.
        // Use "//" to represent a normal "/".
        internal static bool TryParseNsfFolderName(string input, out string name)
        {
            name = null;
            if (string.IsNullOrWhiteSpace(input)) return false;

            var sb = new System.Text.StringBuilder();
            for (var i = 0; i < input.Length; i++)
            {
                if (input[i] != '/')
                {
                    sb.Append(input[i]);
                }
                else if (i + 1 < input.Length && input[i + 1] == '/')
                {
                    sb.Append('/');
                    i++;
                }
                else
                {
                    return false;
                }
            }

            name = sb.ToString().Trim();
            return name.Length > 0;
        }

        public static async Task NsfMkdirCommand(this VaultContext context, NsfMkdirOptions options)
        {
            if (!TryParseNsfFolderName(options.Name, out var folderName))
            {
                Console.WriteLine("Error: Character \"/\" is reserved in a folder name. Use \"//\" for a literal slash, " +
                                  "or pass the parent with --parent.");
                return;
            }

            try
            {
                string parentUid = null;
                if (!string.IsNullOrWhiteSpace(options.ParentFolderUid))
                {
                    // The parent can be a UID, name, or path. It must already exist.
                    var parent = NsfHelpers.ResolveNsfFolderByUidOrName(context.Vault, options.ParentFolderUid);
                    if (parent == null)
                    {
                        Console.WriteLine($"Error: Parent Nested Share Folder \"{options.ParentFolderUid}\" was not found. Run sync-down or nsf-list first.");
                        return;
                    }
                    // "/" or "root" means the vault's root level, not an actual folder.
                    parentUid = context.Vault.TryGetKeeperNSFFolder(parent.FolderUid, out _) ? parent.FolderUid : null;
                }

                var folderUid = await context.Vault.CreateKeeperNSFFolder(
                    folderName,
                    parentUid,
                    options.Color,
                    !options.NoInheritPermissions);
                Console.WriteLine($"Folder '{folderName}' created successfully (UID: {folderUid}).");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error creating folder: {ex.Message}");
            }
        }

        public static async Task NsfRndirCommand(this VaultContext context, NsfRndirOptions options)
        {
            if (options.Name == null && options.Color == null && !options.NoInheritPermissions)
            {
                Console.WriteLine("Specify --name, --color, and/or --no-inherit to update the folder.");
                return;
            }

            if (string.IsNullOrWhiteSpace(options.Folder))
            {
                Console.WriteLine("Folder UID or name is required.");
                return;
            }

            bool? inheritPermissions = options.NoInheritPermissions ? (bool?)false : null;

            try
            {
                var folderNode = NsfHelpers.ResolveNsfFolderByUidOrName(context.Vault, options.Folder);
                if (folderNode == null)
                {
                    Console.WriteLine($"Keeper NSF folder \"{options.Folder}\" was not found. Run sync-down or nsf-list first.");
                    return;
                }

                var result = await context.Vault.UpdateKeeperNSFFolder(
                    folderNode.FolderUid, options.Name, options.Color, inheritPermissions).ConfigureAwait(false);
                VaultOnline.ValidateFolderModifyResult(result);
                Console.WriteLine($"Folder '{folderNode.FolderUid}' updated.");
                await context.Vault.SyncDown(false).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error updating folder: {ex.Message}");
            }
        }

        private const int MaxUidOrNameLength = 256;

        // nsf-move: moves a Keeper NSF record or folder, depending on which one the item resolves to.
        public static async Task NsfMoveCommand(this VaultContext context, NsfMoveOptions options)
        {
            var vault = context.Vault;

            if (string.IsNullOrWhiteSpace(options.Src))
            {
                Console.WriteLine("The record or folder to move (UID or name) is required as the first argument.");
                return;
            }

            if (options.Src.Length > MaxUidOrNameLength)
            {
                Console.WriteLine($"Record or folder UID or name must be {MaxUidOrNameLength} characters or fewer.");
                return;
            }

            if (string.IsNullOrWhiteSpace(options.Dst))
            {
                Console.WriteLine("The destination folder (UID or name) is required as the second argument.");
                return;
            }

            if (options.Dst.Length > MaxUidOrNameLength)
            {
                Console.WriteLine($"Target folder UID or name must be {MaxUidOrNameLength} characters or fewer.");
                return;
            }

            try
            {
                var folderNode = NsfHelpers.ResolveNsfFolderByUidOrName(vault, options.Src);
                if (folderNode != null)
                {
                    if (!TryResolveTargetFolder(vault, options.Dst, out var targetNode))
                    {
                        return;
                    }

                    var result = await vault.MoveKeeperNSFFolder(folderNode.FolderUid, targetNode.FolderUid)
                        .ConfigureAwait(false);

                    await ReportMoveResultAsync(
                        vault, result.Success, result.Status, result.Message,
                        $"Folder '{folderNode.FolderUid}' moved to '{targetNode.FolderUid}' successfully.",
                        "Failed to move folder").ConfigureAwait(false);

                    return;
                }

                var kdRecord = NsfHelpers.ResolveNsfRecordByUidOrTitle(vault, options.Src);
                if (kdRecord != null)
                {
                    var folderUids = vault.GetKeeperNSFFoldersForRecord(kdRecord.RecordUid).ToList();
                    if (folderUids.Count == 0)
                    {
                        Console.WriteLine($"Record \"{options.Src}\" is not linked to any Keeper NSF folder.");
                        return;
                    }

                    if (folderUids.Count > 1)
                    {
                        Console.WriteLine($"Record \"{options.Src}\" is linked to multiple Keeper NSF folders. Unable to determine which one to move from.");
                        return;
                    }

                    // A folder UID from a record's folder link that isn't a known local NSF folder
                    // represents the Keeper NSF root (the server's per-account root sentinel).
                    var sourceFolderUidOrRoot = vault.TryGetKeeperNSFFolder(folderUids[0], out _) ? folderUids[0] : "root";

                    if (!vault.TryResolveKeeperNSFFolderOrRoot(sourceFolderUidOrRoot, out var sourceFolder))
                    {
                        Console.WriteLine($"Record's current folder \"{folderUids[0]}\" was not found. Run sync-down or nsf-list first.");
                        return;
                    }

                    if (!TryResolveTargetFolder(vault, options.Dst, out var targetFolder))
                    {
                        return;
                    }

                    var result = await vault.MoveKeeperNSFRecord(kdRecord.RecordUid, sourceFolder.FolderUid, targetFolder.FolderUid)
                        .ConfigureAwait(false);

                    await ReportMoveResultAsync(
                        vault, result.Success, result.Status, result.Message,
                        $"Record '{kdRecord.RecordUid}' moved from '{sourceFolder.FolderUid}' to '{targetFolder.FolderUid}' successfully.",
                        "Failed to move record").ConfigureAwait(false);

                    return;
                }

                Console.WriteLine($"Keeper NSF record or folder \"{options.Src}\" was not found. Run sync-down or nsf-list first.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error moving: {ex.Message}");
            }
        }

        // Resolves the destination folder for nsf-move, printing a standard not-found message on failure.
        private static bool TryResolveTargetFolder(VaultOnline vault, string dst, out FolderNode targetNode)
        {
            targetNode = NsfHelpers.ResolveNsfFolderOrRootByUidOrName(vault, dst);
            if (targetNode == null)
            {
                Console.WriteLine($"Target folder \"{dst}\" was not found. Run sync-down or nsf-list first.");
                return false;
            }

            return true;
        }

        // Shared success/failure reporting for the folder-move and record-move branches of nsf-move.
        private static async Task ReportMoveResultAsync(VaultOnline vault, bool success, string status, string message, string successMessage, string failureLabel)
        {
            if (success)
            {
                Console.WriteLine(successMessage);

                try
                {
                    await vault.SyncDown(false).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Move succeeded, but sync-down failed: {ex.Message}. Run sync-down manually to refresh local state.");
                }
            }
            else
            {
                Console.WriteLine($"{failureLabel}: {DescribeMoveFailure(status, message)}");
            }
        }

        private static string DescribeMoveFailure(string status, string message)
        {
            switch (status)
            {
                case "access_denied":
                    return "you do not have permission to perform this move." +
                        (string.IsNullOrWhiteSpace(message) ? "" : $" ({message})");
                case "not_found":
                    return "the record or folder was not found on the server. Run sync-down or nsf-list first." +
                        (string.IsNullOrWhiteSpace(message) ? "" : $" ({message})");
                default:
                    return string.IsNullOrWhiteSpace(message) ? status : $"{status} - {message}";
            }
        }

        public static async Task NsfRmdirCommand(this VaultContext context, NsfRmdirOptions options)
        {
            var vault = context.Vault;
            var folders = options.Folder?.ToList() ?? new List<string>();
            if (folders.Count == 0)
            {
                Console.WriteLine("At least one folder UID or name is required.");
                return;
            }

            var op = string.Equals(options.Operation, "delete-permanent", StringComparison.OrdinalIgnoreCase)
                ? KeeperNSFFolderRemoveOperation.DeletePermanent
                : KeeperNSFFolderRemoveOperation.FolderTrash;

            // Resolve every folder before removing anything: a destructive batch either runs in full or not at all,
            // so one ambiguous/missing name can't result in a half-done delete of the others.
            var removals = new List<KeeperNSFFolderRemoval>();
            var resolveErrors = new List<string>();
            foreach (var name in folders)
            {
                FolderNode folderNode;
                try
                {
                    folderNode = NsfHelpers.ResolveNsfFolderByUidOrName(vault, name);
                }
                catch (AmbiguousFolderException ex)
                {
                    resolveErrors.Add(ex.Message);
                    continue;
                }

                if (folderNode == null)
                {
                    resolveErrors.Add($"Keeper NSF folder \"{name}\" was not found. Run sync-down or nsf-list first.");
                    continue;
                }

                removals.Add(new KeeperNSFFolderRemoval
                {
                    FolderUid = folderNode.FolderUid,
                    Operation = op
                });
            }

            if (resolveErrors.Count > 0)
            {
                foreach (var error in resolveErrors)
                {
                    Console.WriteLine($"Error: {error}");
                }
                Console.WriteLine($"Aborted: {resolveErrors.Count} of {folders.Count} folder(s) could not be resolved. No folders were removed.");
                return;
            }

            if (removals.Count == 0)
            {
                return;
            }

            if (op == KeeperNSFFolderRemoveOperation.DeletePermanent && !options.Force && !options.DryRun)
            {
                Console.WriteLine();
                Console.WriteLine("*** WARNING ***");
                Console.WriteLine("  delete-permanent is IRREVERSIBLE.");
                Console.WriteLine("  All sub-folders and records inside will be permanently destroyed.");
            }

            Console.WriteLine();
            Console.WriteLine("=== Keeper NSF Folder Remove Preview ===");
            KeeperNSFRemoveResult previewResult;
            try
            {
                previewResult = await vault.RemoveKeeperNSFFolders(removals, true);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
                return;
            }

            NsfHelpers.WriteRemoveImpact(previewResult.PreviewResponse, "Folder");

            if (previewResult.FailedChunkCount > 0)
            {
                Console.WriteLine($"Error: Folder remove preview failed for {previewResult.FailedChunkCount} chunk(s).");
                if (previewResult.ChunkErrors != null)
                {
                    foreach (var err in previewResult.ChunkErrors)
                    {
                        Console.WriteLine($"  {err}");
                    }
                }
                return;
            }

            try
            {
                VaultOnline.ValidateRemoveResponse(previewResult.PreviewResponse, false);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
                return;
            }

            if (options.DryRun)
            {
                Console.WriteLine();
                Console.WriteLine("Dry run: no folders were removed.");
                return;
            }

            if (!options.Force)
            {
                var prompt = op == KeeperNSFFolderRemoveOperation.DeletePermanent
                    ? "Are you sure you want to permanently delete the folder(s) above? This action cannot be undone. (yes/No)"
                    : "Are you sure you want to remove the folder(s) above? (yes/No)";
                if (!await NsfHelpers.ConfirmAsync(prompt + " "))
                {
                    Console.WriteLine("Remove operation cancelled");
                    return;
                }
            }

            if (previewResult.ChunkConfirmationTokens == null || previewResult.ChunkConfirmationTokens.Count == 0)
            {
                Console.WriteLine("Preview did not return confirmation token(s).");
                return;
            }

            Console.WriteLine();
            Console.WriteLine("Removing folders...");
            KeeperNSFRemoveResult confirmResult;
            try
            {
                confirmResult = await vault.ConfirmKeeperNSFFolders(removals, previewResult);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
                return;
            }

            if (confirmResult.PartialSuccess)
            {
                Console.WriteLine(
                    $"Partial folder removal: {confirmResult.ConfirmedChunkCount} chunk(s) succeeded, " +
                    $"{confirmResult.FailedChunkCount} failed.");
                if (confirmResult.ChunkErrors != null)
                {
                    foreach (var err in confirmResult.ChunkErrors)
                    {
                        Console.WriteLine($"  {err}");
                    }
                }

                await vault.SyncDown(false);
                return;
            }

            if (!confirmResult.Confirmed)
            {
                if (confirmResult.ChunkErrors != null && confirmResult.ChunkErrors.Count > 0)
                {
                    Console.WriteLine(string.Join("; ", confirmResult.ChunkErrors));
                }
                else
                {
                    Console.WriteLine("Folder removal was not confirmed by the server.");
                }
                return;
            }

            await vault.SyncDown(false);
            Console.WriteLine();
            Console.WriteLine("Keeper NSF folder removal completed.");
        }

        public static async Task NsfShareFolderCommand(this VaultContext context, NsfShareFolderOptions options)
        {
            var vault = context.Vault;
            if (!vault.TryGetKeeperNSFFolder(options.FolderUid, out _))
            {
                Console.WriteLine($"Error: NSF folder '{options.FolderUid}' not found.");
                return;
            }

            var action = options.Action ?? "grant";
            foreach (var recipient in options.Email ?? Array.Empty<string>())
            {
                try
                {
                    var label = recipient;
                    try
                    {
                        label = await vault.ResolveKeeperNSFShareRecipientLabel(recipient).ConfigureAwait(false);
                    }
                    catch
                    {
                       Trace.TraceInformation($"Could not resolve the label for recipient '{recipient}'. Using the original identifier.");
                    }

                    if (string.Equals(action, "grant", StringComparison.OrdinalIgnoreCase))
                    {
                        await vault.GrantKeeperNSFFolderAccess(options.FolderUid, recipient, options.Role ?? "viewer");
                        Console.WriteLine($"Granted '{options.Role ?? "viewer"}' access to '{label}' on folder '{options.FolderUid}'.");
                    }
                    else
                    {
                        await vault.RevokeKeeperNSFFolderAccess(options.FolderUid, recipient);
                        Console.WriteLine($"Revoked access for '{label}' from folder '{options.FolderUid}'.");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Error {action}ing access for '{recipient}': {ex.Message}");
                }
            }
        }
    }

    class NsfMkdirOptions
    {
        [Value(0, Required = true, HelpText = "Folder name (use \"//\" for a literal \"/\"; set the parent with --parent)")]
        public string Name { get; set; }

        [Option("parent", Required = false, HelpText = "Existing parent folder UID, name, or path")]
        public string ParentFolderUid { get; set; }

        [Option("color", Required = false, HelpText = "Folder color")]
        public string Color { get; set; }

        [Option("no-inherit", Required = false, HelpText = "Do not inherit parent permissions")]
        public bool NoInheritPermissions { get; set; }
    }

    class NsfRndirOptions
    {
        [Value(0, Required = true, HelpText = "Folder UID or name")]
        public string Folder { get; set; }

        [Option('n', "name", Required = false, HelpText = "New folder name")]
        public string Name { get; set; }

        [Option("color", Required = false, HelpText = "Folder color (none, red, orange, yellow, green, blue, gray)")]
        public string Color { get; set; }

        [Option("no-inherit", Required = false, HelpText = "Do not inherit parent folder permissions")]
        public bool NoInheritPermissions { get; set; }
    }

    // CLI options for nsf-rmdir (supports multiple folders; uses batch preview/confirm APIs).
    class NsfRmdirOptions : VaultForceOptions
    {
        [Value(0, Min = 1, Required = true, HelpText = "Folder UID(s) or name(s)")]
        public IEnumerable<string> Folder { get; set; }

        [Option('o', "operation", Required = false, Default = "folder-trash", HelpText = "folder-trash or delete-permanent")]
        public string Operation { get; set; }

        [Option("dry-run", Required = false, HelpText = "Preview only")]
        public bool DryRun { get; set; }
    }

    class NsfShareFolderOptions
    {
        [Value(0, Required = true, HelpText = "Folder UID")]
        public string FolderUid { get; set; }

        [Option("action", Required = false, Default = "grant", HelpText = "grant or remove")]
        public string Action { get; set; }

        [Option("email", Required = true, HelpText = "User email(s), team name(s), or team UID(s)")]
        public IEnumerable<string> Email { get; set; }

        [Option("role", Required = false, Default = "viewer", HelpText = "viewer, share-manager, content-manager, content-share-manager, full-manager")]
        public string Role { get; set; }
    }

    class NsfMoveOptions
    {
        [Value(0, Required = true, HelpText = "Source record or folder UID or name")]
        public string Src { get; set; }

        [Value(1, Required = true, HelpText = "Destination folder UID or name, or 'root'")]
        public string Dst { get; set; }
    }
}
