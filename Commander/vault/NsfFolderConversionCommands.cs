using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using CommandLine;
using KeeperSecurity.Vault;

namespace Commander
{
    internal static class NsfFolderConversionCommands
    {
        internal static async Task NsfConvertFolderCommand(this VaultContext context, NsfConvertFolderOptions options)
        {
            KeeperNSFFolderConversionPlan plan = null;
            Task<KeeperNSFFolderConversionPlan> conversion = null;
            var deletionStarted = false;
            try
            {
                if (string.IsNullOrWhiteSpace(options.Source))
                    throw new ArgumentException("A Classic source folder is required.");
                if (options.Folder != null && string.IsNullOrWhiteSpace(options.Folder))
                    throw new ArgumentException("An NSF destination must be a folder UID, name, or path.");
                if (options.Retry && options.Force)
                    throw new ArgumentException("--retry cannot be combined with --force.");

                var vault = context.Vault;
                await vault.SyncDown().ConfigureAwait(false);
                var source = KeeperNSFFolderConversionHelpers.ResolveClassicFolderReference(
                    vault, options.Source, context.CurrentFolder);
                var destination = await ResolveDestinationAsync(vault, options.Folder, options.Force).ConfigureAwait(false);
                if (destination.Cancelled) return;

                plan = await vault.PlanClassicFolderToKeeperNSF(source.FolderUid, destination.Uid, options.Retry)
                    .ConfigureAwait(false);
                PrintPreview(vault, source, plan);
                if (options.DryRun) return;

                if (options.Retry && !await SelectRetryFoldersAsync(vault, plan).ConfigureAwait(false))
                    return;
                if (!options.Force && !await NsfHelpers.ConfirmAsync(
                        "Proceed with Classic folder conversion? (yes/No) ").ConfigureAwait(false))
                {
                    Console.WriteLine("Conversion cancelled.");
                    return;
                }

                conversion = vault.ConvertClassicFolderToKeeperNSF(plan);
                var lastStage = 1;
                while (!conversion.IsCompleted)
                {
                    PrintStages(plan.Stage, plan.RecordUids.Count, ref lastStage);
                    await Task.Delay(200).ConfigureAwait(false);
                }
                PrintStages(plan.Stage, plan.RecordUids.Count, ref lastStage);
                await conversion.ConfigureAwait(false);

                if (!plan.Complete)
                {
                    PrintIncomplete(plan);
                    return;
                }

                PrintWarnings(plan);
                Console.WriteLine($"Conversion complete: {plan.ConvertedRecords} record(s) converted, " +
                    $"{plan.Folders.Count - plan.ReusedFolders} folder(s) created, " +
                    $"{plan.ReusedFolders} folder(s) reused, {plan.SkippedPamRecordUids.Count} PAM record(s) skipped.");
                foreach (var entry in plan.Folders)
                    Console.WriteLine($"  {Escape(entry.Name)} ({entry.SourceUid}) -> {entry.TargetUid}");

                if (plan.SkippedPamRecordUids.Count != 0)
                {
                    Console.WriteLine("[6/6] Classic source retained because PAM records were skipped.");
                    return;
                }
                if (!await NsfHelpers.ConfirmAsync(
                        "Conversion succeeded. Delete the Classic source tree? (yes/No) ").ConfigureAwait(false))
                {
                    Console.WriteLine("[6/6] Classic source retained.");
                    return;
                }

                Console.WriteLine("[6/6] Verifying and deleting the Classic source tree...");
                deletionStarted = true;
                await vault.DeleteClassicFolderAfterKeeperNSFConversion(plan).ConfigureAwait(false);
                Console.WriteLine(plan.SourceDeleted
                    ? "Classic source tree deleted."
                    : "WARNING: Classic source tree could not be confirmed deleted.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error converting folder: {Escape(ex.Message)}");
                if (deletionStarted)
                    Console.WriteLine("Source deletion could not be confirmed. Run sync-down and inspect both trees before retrying.");
                else if (plan?.Stage >= 2)
                    PrintIncomplete(plan);
                else
                    Console.WriteLine("Conversion was not started; no NSF changes were made.");
            }
            finally
            {
                if (conversion?.IsCompleted != false) plan?.Dispose();
            }
        }

        internal static async Task<(string Uid, bool Cancelled)> ResolveDestinationAsync(
            VaultOnline vault, string reference, bool force)
        {
            if (string.IsNullOrWhiteSpace(reference) || reference == "/" ||
                string.Equals(reference, "root", StringComparison.OrdinalIgnoreCase))
                return (null, false);
            if (vault.TryResolveKeeperNSFFolderReference(reference, out var folder))
                return (folder.FolderUid, false);
            if (reference.IndexOfAny(new[] { '/', '\\' }) >= 0)
                throw new ArgumentException($"NSF destination '{Escape(reference)}' was not found. Specify its UID or full path.");
            var matches = vault.KeeperNSFFolderNodes
                .Where(x => string.Equals(x.Name, reference, StringComparison.OrdinalIgnoreCase))
                .OrderBy(x => x.FolderUid, StringComparer.Ordinal).ToArray();
            if (matches.Length == 0)
                throw new ArgumentException($"NSF destination '{Escape(reference)}' was not found.");
            if (matches.Length == 1) return (matches[0].FolderUid, false);
            if (force)
                throw new ArgumentException($"NSF destination '{Escape(reference)}' is ambiguous. Specify its UID or full path.");
            Console.WriteLine($"Select NSF destination '{Escape(reference)}':");
            for (var i = 0; i < matches.Length; i++)
                Console.WriteLine($"  {i + 1}. {Escape(NsfHelpers.GetFolderPath(vault, matches[i].FolderUid))} ({matches[i].FolderUid})");
            Console.Write("Enter number or q to cancel: ");
            var answer = (await Program.GetInputManager().ReadLine())?.Trim();
            if (string.Equals(answer, "q", StringComparison.OrdinalIgnoreCase)) return (null, true);
            if (!int.TryParse(answer, out var selected) || selected < 1 || selected > matches.Length)
                throw new ArgumentException("Invalid destination selection; conversion cancelled.");
            return (matches[selected - 1].FolderUid, false);
        }

        private static void PrintPreview(VaultOnline vault, FolderNode source, KeeperNSFFolderConversionPlan plan)
        {
            Console.WriteLine("Classic-to-NSF folder conversion preview");
            Console.WriteLine("WARNING: Record conversion is permanent. After verification, deleting the Classic source permanently removes its remaining folder tree.");
            Console.WriteLine($"Source: {Escape(source.Name)} ({source.FolderUid})");
            var destination = string.IsNullOrEmpty(plan.DestinationUid)
                ? "NSF root" : $"{Escape(NsfHelpers.GetFolderPath(vault, plan.DestinationUid))} ({plan.DestinationUid})";
            Console.WriteLine($"Destination: {destination}");
            if (plan.DestinationAccess.Count != 0)
            {
                Console.WriteLine("Destination access that converted items may inherit:");
                foreach (var accessor in plan.DestinationAccess)
                    Console.WriteLine($"  {Escape(accessor.Type)}: {Escape(accessor.Accessor)} — {Escape(accessor.Role)}" +
                        (accessor.Inherited ? " (inherited)" : " (direct)"));
            }
            Console.WriteLine($"Folders: {plan.Folders.Count}; records: {plan.RecordUids.Count}; " +
                $"PAM skipped: {plan.SkippedPamRecordUids.Count}.");
            var destinationDepth = plan.Folders[0].TargetDepth - 1;
            var flattenedCount = plan.Folders.Count(x => x.SourceDepth > x.TargetDepth - destinationDepth);
            if (flattenedCount != 0)
                Console.WriteLine($"WARNING: {flattenedCount} folder(s) exceed the available NSF depth and will be moved up to a shallower level. The folder structure will change.");
            foreach (var entry in plan.Folders)
            {
                var parent = entry.TargetParentSourceUid ?? plan.DestinationUid ?? "NSF root";
                var flattened = entry.SourceDepth > entry.TargetDepth - destinationDepth ? " [flattened]" : "";
                Console.WriteLine($"  {Escape(entry.Name)} ({entry.SourceUid}) -> parent {parent}, " +
                    $"depth {entry.TargetDepth}, records {entry.RecordUids.Count}{flattened}");
            }
            if (plan.SkippedPamRecordUids.Count != 0)
                Console.WriteLine("WARNING: PAM records will remain in the Classic source: " +
                    string.Join(", ", plan.SkippedPamRecordUids));
            PrintWarnings(plan);
        }

        private static async Task<bool> SelectRetryFoldersAsync(VaultOnline vault, KeeperNSFFolderConversionPlan plan)
        {
            Console.WriteLine("Reviewing same-name NSF folders for retry...");
            var used = new HashSet<string>(StringComparer.Ordinal);
            foreach (var entry in plan.Folders)
            {
                var candidates = vault.GetClassicFolderRetryCandidates(plan, entry.SourceUid)
                    .Where(x => !used.Contains(x)).ToArray();
                if (candidates.Length == 0) continue;
                Console.WriteLine($"Matching NSF folder(s) for {Escape(entry.Name)} ({entry.SourceUid}):");
                for (var i = 0; i < candidates.Length; i++)
                {
                    vault.TryGetKeeperNSFFolder(candidates[i], out var folder);
                    var matches = entry.RecordUids.Count(x => folder?.Records.Contains(x) == true);
                    Console.WriteLine($"  {i + 1}. {Escape(NsfHelpers.GetFolderPath(vault, candidates[i]))} " +
                        $"({candidates[i]}), {matches} matching record(s)");
                }
                Console.Write("Enter number, 0 to create new, or q to cancel: ");
                var answer = (await Program.GetInputManager().ReadLine())?.Trim();
                if (string.Equals(answer, "q", StringComparison.OrdinalIgnoreCase)) return false;
                if (answer == "0") continue;
                if (!int.TryParse(answer, out var selected) || selected < 1 || selected > candidates.Length)
                    throw new ArgumentException("Invalid retry selection; conversion cancelled.");
                entry.ReuseFolderUid = candidates[selected - 1];
                used.Add(entry.ReuseFolderUid);
            }
            if (used.Count == 0)
            {
                Console.WriteLine("No NSF folders selected for reuse; a new target tree will be created.");
                return true;
            }
            if (await NsfHelpers.ConfirmAsync($"Reuse {used.Count} selected NSF folder(s)? (yes/No) ").ConfigureAwait(false))
                return true;
            foreach (var entry in plan.Folders) entry.ReuseFolderUid = null;
            Console.WriteLine("Existing candidates will be left untouched; a new target tree will be created.");
            return true;
        }

        private static void PrintStages(int current, int recordCount, ref int last)
        {
            var messages = new Dictionary<int, string>
            {
                [2] = "Creating NSF folder structure...",
                [3] = "Migrating folder permissions and application shares...",
                [4] = $"Converting {recordCount} supported Classic record(s)...",
                [5] = "Applying record permissions and preserving placements and app shares...",
                [6] = "Verifying conversion results..."
            };
            for (var stage = last + 1; stage <= Math.Min(current, 6); stage++)
                Console.WriteLine($"[{stage - 1}/6] {messages[stage]}");
            last = Math.Max(last, Math.Min(current, 6));
        }

        private static void PrintIncomplete(KeeperNSFFolderConversionPlan plan)
        {
            Console.WriteLine("WARNING: Conversion is incomplete. The Classic source was retained; no rollback was attempted.");
            PrintWarnings(plan);
            PrintRecordList("Records confirmed in NSF", plan.ConfirmedRecordUids);
            PrintRecordList("Records still placed in Classic", plan.ClassicRecordUids);
            PrintRecordList("Records with unconfirmed conversion result", plan.UnconfirmedRecordUids);
            if (!plan.StatusVerified)
                Console.WriteLine("Record status was read from the current cache; final sync verification did not complete.");
            Console.WriteLine($"Folders created: {plan.Folders.Count(x => x.TargetUid != null && x.ReuseFolderUid == null)}; " +
                $"folders reused: {plan.ReusedFolders}.");
            foreach (var issue in plan.Issues) Console.WriteLine($"  - {Escape(issue)}");
            Console.WriteLine($"Retry: nsf-convert-folder \"{plan.SourceUid}\" --retry" +
                (string.IsNullOrEmpty(plan.DestinationUid) ? "" : $" --folder \"{plan.DestinationUid}\""));
            Console.WriteLine("Verify the Classic and NSF trees before deleting the source.");
        }

        private static void PrintRecordList(string title, IReadOnlyList<string> uids)
        {
            Console.WriteLine($"{title}: {uids.Count}");
            foreach (var uid in uids) Console.WriteLine($"  {uid}");
        }

        private static string Escape(string text) => KeeperNSFFolderConversionHelpers.SanitizeForDisplay(text);

        private static void PrintWarnings(KeeperNSFFolderConversionPlan plan)
        {
            foreach (var warning in plan.Warnings)
                Console.WriteLine($"WARNING: {Escape(warning)}");
        }
    }

    internal class NsfConvertFolderOptions
    {
        [Value(0, Required = true, HelpText = "Classic folder UID, unique name, or full path")]
        public string Source { get; set; }

        [Option("folder", Required = false, HelpText = "Existing NSF destination UID, unique name, or full path")]
        public string Folder { get; set; }

        [Option("dry-run", Required = false, HelpText = "Preview without changing the vault")]
        public bool DryRun { get; set; }

        [Option("retry", Required = false, HelpText = "Offer matching NSF folders from an earlier partial conversion")]
        public bool Retry { get; set; }

        [Option('f', "force", Required = false, HelpText = "Skip conversion confirmation")]
        public bool Force { get; set; }
    }
}
