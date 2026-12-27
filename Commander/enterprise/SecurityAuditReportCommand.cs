using Cli;
using CommandLine;
using KeeperSecurity.Enterprise;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace Commander.Enterprise
{
    [Verb("security-audit-report", HelpText = "Generate a password security strength report")]
    internal class SecurityAuditReportOptions
    {
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option('o', "output", HelpText = "Write report to a file")]
        public string Output { get; set; }
        [Option("syntax-help", HelpText = "Describe report columns")]
        public bool SyntaxHelp { get; set; }
        [Option('n', "node", HelpText = "Node name or ID; repeat for multiple nodes")]
        public IEnumerable<string> Node { get; set; }
        [Option('b', "breachwatch", HelpText = "Show BreachWatch columns")]
        public bool BreachWatch { get; set; }
        [Option("show-updated", HelpText = "Calculate updated scores locally")]
        public bool ShowUpdated { get; set; }
        [Option('s', "save", HelpText = "Save updated scores")]
        public bool Save { get; set; }
        [Option("score-type", Default = "default", HelpText = "default or strong_passwords")]
        public string ScoreType { get; set; }
        [Option("record-details", HelpText = "Show per-record password strength")]
        public bool RecordDetails { get; set; }
        [Option("attempt-fix", HelpText = "Reset invalid security data")]
        public bool AttemptFix { get; set; }
        [Option("debug", Hidden = true)]
        public bool Debug { get; set; }
        [Option('f', "force", HelpText = "Skip confirmation prompts")]
        public bool Force { get; set; }
    }

    [Verb("breachwatch-report", HelpText = "Run the enterprise BreachWatch report")]
    internal class BreachWatchReportOptions
    {
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option('o', "output", HelpText = "Write report to a file")]
        public string Output { get; set; }
    }

    internal sealed class SecurityAuditSyncOptions
    {
        [Value(0, MetaName = "email", Required = true, HelpText = "Vault owner emails or @all")]
        public IEnumerable<string> Emails { get; set; }
        [Option("soft", HelpText = "Recalculate summary reports")]
        public bool Soft { get; set; }
        [Option("medium", HelpText = "Check for missing client data")]
        public bool Medium { get; set; }
        [Option("hard", HelpText = "Require client data resend")]
        public bool Hard { get; set; }
        [Option('v', "verbose", HelpText = "Show the latest report after sync")]
        public bool Verbose { get; set; }
        [Option('f', "force", HelpText = "Skip confirmation")]
        public bool Force { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option("output", HelpText = "Write report to a file")]
        public string Output { get; set; }
    }

    internal static class SecurityAuditReportCommandExtensions
    {
        public static async Task SecurityAuditSyncCommand(this IEnterpriseContext context,
            SecurityAuditSyncOptions options, InputManager inputManager)
        {
            if (!context.HasEnterprisePrivilege("RUN_REPORTS"))
                throw new InvalidOperationException("RUN_REPORTS privilege is required.");
            var selected = (options.Soft ? 1 : 0) + (options.Medium ? 1 : 0) + (options.Hard ? 1 : 0);
            if (selected > 1) throw new ArgumentException("--soft, --medium, and --hard are mutually exclusive.");
            var type = options.Hard ? global::Enterprise.ClearSecurityDataType.ForceClientResendSecurityData
                : options.Medium ? global::Enterprise.ClearSecurityDataType.ForceClientCheckForMissingData
                : global::Enterprise.ClearSecurityDataType.RecalculateSummaryReport;
            if (!await ConfirmAsync(inputManager, options.Force, "Sync security audit data?")) return;
            var count = await context.Enterprise.RunSecurityAuditSyncAsync(context.EnterpriseData,
                options.Emails?.ToArray(), type);
            Console.WriteLine($"Requested security audit sync for {count} user(s).");
            if (options.Verbose)
                await context.SecurityAuditReportCommand(new SecurityAuditReportOptions
                {
                    Format = options.Format, Output = options.Output
                }, inputManager);
        }

        public static async Task SecurityAuditReportCommand(this IEnterpriseContext context,
            SecurityAuditReportOptions options, InputManager inputManager)
        {
            if (options.SyntaxHelp)
            {
                Console.WriteLine("Security report columns: email, name, sync_pending, weak, fair, medium, strong, reused, unique, securityScore, twoFactorChannel, node. BreachWatch: at_risk, passed, ignored.");
                return;
            }
            if (!context.HasEnterprisePrivilege("RUN_REPORTS"))
                throw new InvalidOperationException("RUN_REPORTS privilege is required.");
            var request = new SecurityAuditReportRequest
            {
                Nodes = options.Node?.ToArray(), ShowUpdated = options.ShowUpdated || options.Save,
                Save = options.Save, AttemptFix = options.AttemptFix, ScoreType = options.ScoreType,
                RecordDetails = options.RecordDetails, Debug = options.Debug
            };
            var report = await context.Enterprise.GetSecurityAuditReportAsync(context.EnterpriseData, request);
            if (report.DecryptionErrors.Count > 0)
            {
                foreach (var issue in report.DecryptionErrors)
                    Console.Error.WriteLine($"Security data unavailable for {issue.Email}: {issue.Reason}");
                if (options.AttemptFix && report.InvalidUserIds.Count > 0 &&
                    await ConfirmAsync(inputManager, options.Force, "Reset invalid security data?"))
                    await context.Enterprise.ClearSecurityDataAsync(report.InvalidUserIds,
                        global::Enterprise.ClearSecurityDataType.ForceClientResendSecurityData);
                return;
            }
            if (options.Save && await ConfirmAsync(inputManager, options.Force, "Save updated security scores?"))
                await context.Enterprise.SyncSecurityDataAsync(report);
            if (options.Debug)
            {
                WriteOutput(options.Format, options.Output,
                    new[] { "vault_owner", "old_incremental_data", "current_incremental_data" },
                    report.DebugRows.Select(x => new object[] { x.VaultOwner,
                        System.Text.Json.JsonSerializer.Serialize(x.OldIncrementalData),
                        System.Text.Json.JsonSerializer.Serialize(x.CurrentIncrementalData) }).ToList());
                return;
            }
            if (options.RecordDetails)
            {
                WriteOutput(options.Format, options.Output,
                    new[] { "email", "name", "record_uid", "strength", "strength_category", "node" },
                    report.RecordDetails.Select(x => new object[] { x.Email, x.Name, x.RecordUid,
                        x.Strength, x.StrengthCategory, x.Node }).ToList());
                return;
            }
            if (options.BreachWatch)
                WriteBreachWatch(options.Format, options.Output, report.Rows);
            else
                WriteOutput(options.Format, options.Output,
                    new[] { "email", "name", "sync_pending", "weak", "fair", "medium", "strong",
                        "reused", "unique", "securityScore", "twoFactorChannel", "node" },
                    report.Rows.OrderBy(x => x.Email).Select(x => new object[] { x.Email, x.Name,
                        x.SyncPending, x.Weak, x.Fair, x.Medium, x.Strong, x.Reused, x.Unique,
                        x.SecurityScore, x.TwoFactorChannel, x.Node }).ToList());
        }

        public static async Task BreachWatchReportCommand(this IEnterpriseContext context,
            BreachWatchReportOptions options, InputManager inputManager)
        {
            if (!context.HasEnterprisePrivilege("RUN_REPORTS"))
                throw new InvalidOperationException("RUN_REPORTS privilege is required.");
            if (!context.EnterpriseData.EnterpriseLicense.AddOns.Any(x =>
                    string.Equals(x.Name, "enterprise_breach_watch", StringComparison.OrdinalIgnoreCase) &&
                    (x.Enabled || x.IncludedInProduct)))
                throw new InvalidOperationException("BreachWatch is not enabled for this enterprise.");
            var report = await context.Enterprise.GenerateBreachWatchReportAsync(context.EnterpriseData,
                new KeeperSecurity.Enterprise.BreachWatchReportOptions { Save = true });
            WriteBreachWatch(options.Format, options.Output, report.SecurityData.Rows);
        }

        private static void WriteBreachWatch(string format, string output,
            IReadOnlyList<SecurityAuditReportRow> report)
        {
            WriteOutput(format, output,
                new[] { "email", "name", "sync_pending", "at_risk", "passed", "ignored" },
                report.OrderBy(x => x.Email).Select(x => new object[] { x.Email, x.Name,
                    x.SyncPending, x.AtRisk, x.Passed, x.Ignored }).ToList());
        }

        private static async Task<bool> ConfirmAsync(InputManager inputManager, bool force, string prompt)
        {
            if (force) return true;
            Console.Write(prompt + " (y/N) ");
            var answer = (await inputManager.ReadLine())?.Trim();
            return string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase);
        }

        private static void WriteOutput(string format, string output, string[] fields, List<object[]> rows)
        {
            format = (format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Format must be table, csv, or json.", nameof(format));
            var json = rows.Select(row => fields.Select((field, index) => (field, index))
                .ToDictionary(x => x.field, x => row[x.index])).ToList();
            var headers = format == "table"
                ? fields.Select(global::Commander.EnterpriseExtensions.FieldToTitle).ToArray() : fields;
            var path = global::Commander.EnterpriseExtensions.ReportOutputPath(output, format);
            if (path == null)
                global::Commander.EnterpriseExtensions.WriteFormattedOutput(Console.Out, format, headers,
                    rows, json, rowNumber: true);
            else
            {
                using var writer = new StreamWriter(path);
                global::Commander.EnterpriseExtensions.WriteFormattedOutput(writer, format, headers,
                    rows, json, rowNumber: true);
            }
        }
    }
}
