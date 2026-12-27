using Cli;
using CommandLine;
using KeeperSecurity.Enterprise;
using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Threading.Tasks;

namespace Commander.Enterprise
{
    [Verb("action-report", HelpText = "Run an action based on user activity report")]
    internal class ActionReportCommandOptions
    {
        [Option('t', "target", Required = false, Default = "all",
            HelpText = "Target user status: all, no-logon, no-update, locked, invited, no-recovery")]
        public string TargetStatus { get; set; }

        [Option('d', "days-since", Required = false,
            HelpText = "Number of days since event of interest (default: 0 for all, 30 for most, 90 for locked)")]
        public int? DaysSince { get; set; }

        [Option("node", Required = false,
            HelpText = "Filter users by node (node name or ID)")]
        public string Node { get; set; }

        [Option("recursive", HelpText = "Include child nodes when --node is specified")]
        public bool Recursive { get; set; }

        [Option('a', "apply-action", Required = false, Default = "none",
            HelpText = "Admin action to apply: none, lock, delete, transfer, move")]
        public string ApplyAction { get; set; }

        [Option("target-user", Required = false,
            HelpText = "Username/email of account to transfer users to when --apply-action=transfer")]
        public string TargetUser { get; set; }

        [Option("target-node", HelpText = "Target node for --apply-action=move")]
        public string TargetNode { get; set; }

        [Option('n', "dry-run", Required = false, Default = false,
            HelpText = "Enable dry-run mode (don't actually apply actions)")]
        public bool DryRun { get; set; }

        [Option('f', "force", Required = false, Default = false,
            HelpText = "Skip confirmation prompt for irreversible actions")]
        public bool Force { get; set; }

        [Option("columns", Required = false,
            HelpText = "Comma-separated list of columns to show: name, status, node, 2fa_enabled")]
        public string Columns { get; set; }

        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }

        [Option("output", HelpText = "Write report to a file")]
        public string Output { get; set; }

        [Option("syntax-help", Required = false, Default = false,
            HelpText = "Display detailed syntax help")]
        public bool SyntaxHelp { get; set; }
    }

    internal static class ActionReportCommandExtensions
    {
        public static async Task ActionReportCommand(this IEnterpriseContext context, ActionReportCommandOptions options, InputManager inputManager)
        {
            if (options.SyntaxHelp)
            {
                DisplaySyntaxHelp();
                return;
            }

            if (!TryParseTargetStatus(options.TargetStatus, out var targetStatus))
            {
                Console.WriteLine($"Invalid target status: {options.TargetStatus}");
                Console.WriteLine("Valid values: all, no-logon, no-update, locked, invited, no-recovery");
                return;
            }

            if (!TryParseAdminAction(options.ApplyAction, out var adminAction))
            {
                Console.WriteLine($"Invalid action: {options.ApplyAction}");
                Console.WriteLine("Valid values: none, lock, delete, transfer, move");
                return;
            }

            if (adminAction == ActionReportAdminAction.Transfer && string.IsNullOrEmpty(options.TargetUser))
            {
                Console.WriteLine("Error: --target-user is required when using --apply-action=transfer");
                return;
            }
            if (adminAction == ActionReportAdminAction.Move && string.IsNullOrWhiteSpace(options.TargetNode))
                throw new ArgumentException("--target-node is required when --apply-action=move");

            var reportOptions = new ActionReportOptions
            {
                TargetStatus = targetStatus,
                DaysSince = options.DaysSince,
                Node = options.Node,
                Recursive = options.Recursive,
                ApplyAction = adminAction,
                TargetUser = options.TargetUser,
                TargetNode = options.TargetNode,
                IncludeLockTime = (options.Columns ?? "").Split(',').Any(x =>
                    string.Equals(x.Trim(), "lock_time", StringComparison.OrdinalIgnoreCase)),
                DryRun = options.DryRun,
                Force = options.Force
            };
            reportOptions.ConfirmAction = async _ =>
            {
                Console.WriteLine();
                Console.Write($"Do you want to proceed with {adminAction.ToString().ToLower()} these users? (y/n): ");
                var response = await inputManager.ReadLine();
                response = response?.Trim().ToLower();
                return response == "y" || response == "yes";
            };

            var result = await context.EnterpriseData.RunActionReport(
                context.Enterprise.Auth,
                reportOptions,
                context.RoleManagement, context.UserAliasData);

            if (!string.IsNullOrEmpty(result.ErrorMessage))
            {
                Console.WriteLine($"Error: {result.ErrorMessage}");
                return;
            }

            var daysSince = options.DaysSince ?? (targetStatus switch
            {
                ActionReportTargetStatus.Locked => 90,
                ActionReportTargetStatus.All => 0,
                _ => 30
            });

            var format = (options.Format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Format must be table, csv, or json.");
            if (format == "table")
            {
            Console.WriteLine();
            Console.WriteLine("Admin Action Taken:");
            if (adminAction == ActionReportAdminAction.None)
            {
                Console.WriteLine("\tCOMMAND: NONE (No action specified)");
                Console.WriteLine("\tSTATUS: n/a");
                Console.WriteLine("\tSERVER MESSAGE: n/a");
                Console.WriteLine("\tAFFECTED: 0");
            }
            else
            {
                Console.WriteLine($"\tCOMMAND: {result.ActionApplied ?? "none"}");
                Console.WriteLine($"\tSTATUS: {result.ActionStatus ?? "n/a"}");
                Console.WriteLine($"\tSERVER MESSAGE: {result.ServerMessage}");
                Console.WriteLine($"\tAFFECTED: {result.AffectedCount}");
            }

            Console.WriteLine();
            Console.WriteLine("Note: the following reflects data prior to any administrative action being applied");

            var statusDescription = GetStatusDescription(targetStatus);
            var nodeInfo = !string.IsNullOrEmpty(options.Node) ? $" in Node \"{options.Node}\"" : "";
            Console.WriteLine($"{result.Users.Count} User(s) With \"{statusDescription}\" Status Older Than {daysSince} Day(s){nodeInfo}: ");

            }

            var columns = GetDisplayColumns(options.Columns);
            if (format != "table" || !string.IsNullOrWhiteSpace(options.Output))
            {
                var keys = columns.Select(x => x.Header.ToLowerInvariant().Replace(' ', '_')).ToArray();
                var values = result.Users.OrderBy(x => x.Username)
                    .Select(user => columns.Select(column => column.GetValue(user)).ToArray()).ToList();
                var json = values.Select(row => keys.Select((key, index) => (key, index))
                    .ToDictionary(x => x.key, x => row[x.index])).ToList();
                var path = global::Commander.EnterpriseExtensions.ReportOutputPath(options.Output, format);
                if (path == null)
                    global::Commander.EnterpriseExtensions.WriteFormattedOutput(Console.Out, format,
                        columns.Select(x => x.Header).ToArray(), values, json, rowNumber: false);
                else
                {
                    using var writer = new StreamWriter(path);
                    global::Commander.EnterpriseExtensions.WriteFormattedOutput(writer, format,
                        columns.Select(x => x.Header).ToArray(), values, json, rowNumber: false);
                }
                return;
            }

            var table = new Tabulate(columns.Count)
            {
                DumpRowNo = false,
                MaxColumnWidth = int.MaxValue
            };

            table.AddHeader(columns.Select(c => c.Header).ToArray());

            foreach (var user in result.Users.OrderBy(u => u.Username))
            {
                var row = new List<object>();
                foreach (var col in columns)
                {
                    row.Add(col.GetValue(user));
                }
                table.AddRow(row.ToArray());
            }

            table.Dump();
        }

        private static bool TryParseTargetStatus(string value, out ActionReportTargetStatus status)
        {
            status = ActionReportTargetStatus.All;
            if (string.IsNullOrEmpty(value)) return true;

            switch (value.ToLowerInvariant().Replace("_", "-"))
            {
                case "all":
                    status = ActionReportTargetStatus.All;
                    return true;
                case "no-logon":
                case "nologon":
                    status = ActionReportTargetStatus.NoLogon;
                    return true;
                case "no-update":
                case "noupdate":
                    status = ActionReportTargetStatus.NoUpdate;
                    return true;
                case "locked":
                    status = ActionReportTargetStatus.Locked;
                    return true;
                case "invited":
                    status = ActionReportTargetStatus.Invited;
                    return true;
                case "no-recovery":
                case "norecovery":
                    status = ActionReportTargetStatus.NoRecovery;
                    return true;
                default:
                    return false;
            }
        }

        private static bool TryParseAdminAction(string value, out ActionReportAdminAction action)
        {
            action = ActionReportAdminAction.None;
            if (string.IsNullOrEmpty(value)) return true;

            switch (value.ToLowerInvariant())
            {
                case "none":
                    action = ActionReportAdminAction.None;
                    return true;
                case "lock":
                    action = ActionReportAdminAction.Lock;
                    return true;
                case "delete":
                    action = ActionReportAdminAction.Delete;
                    return true;
                case "transfer":
                    action = ActionReportAdminAction.Transfer;
                    return true;
                case "move":
                    action = ActionReportAdminAction.Move;
                    return true;
                default:
                    return false;
            }
        }

        private static string GetStatusDescription(ActionReportTargetStatus status)
        {
            switch (status)
            {
                case ActionReportTargetStatus.NoLogon: return "No-logon";
                case ActionReportTargetStatus.NoUpdate: return "No-update";
                case ActionReportTargetStatus.Locked: return "Locked";
                case ActionReportTargetStatus.Invited: return "Invited";
                case ActionReportTargetStatus.NoRecovery: return "No-recovery";
                default: return status.ToString();
            }
        }

        private static List<ColumnDefinition> GetDisplayColumns(string columnsOption)
        {
            var allColumns = new Dictionary<string, ColumnDefinition>(StringComparer.OrdinalIgnoreCase)
            {
                { "user_id", new ColumnDefinition("User ID", u => u.UserId) },
                { "email", new ColumnDefinition("Email", u => u.Username) },
                { "name", new ColumnDefinition("Name", u => u.DisplayName ?? "") },
                { "status", new ColumnDefinition("Status", u => u.Status.ToString()) },
                { "transfer_status", new ColumnDefinition("Transfer Status", u => u.TransferStatus ?? "") },
                { "node", new ColumnDefinition("Node", u => u.NodePath ?? "") },
                { "2fa_enabled", new ColumnDefinition("2FA Enabled", u => u.TwoFactorEnabled.ToString()) },
                { "team_count", new ColumnDefinition("Team Count", u => u.TeamCount.ToString()) },
                { "teams", new ColumnDefinition("Teams", u => string.Join(", ", u.Teams ?? new List<string>())) },
                { "role_count", new ColumnDefinition("Role Count", u => u.RoleCount.ToString()) },
                { "roles", new ColumnDefinition("Roles", u => string.Join(", ", u.Roles ?? new List<string>())) },
                { "alias", new ColumnDefinition("Alias", u => u.Alias ?? "") },
                { "lock_time", new ColumnDefinition("Lock Time", u => u.LockTime ?? "") },
            };

            var defaultColumns = new[] { "user_id", "email", "name", "status", "transfer_status", "node" };

            List<string> selectedColumns;
            if (string.IsNullOrEmpty(columnsOption))
            {
                selectedColumns = defaultColumns.ToList();
            }
            else
            {
                selectedColumns = columnsOption.Split(',')
                    .Select(c => c.Trim().ToLowerInvariant().Replace(" ", "_"))
                    .Where(c => allColumns.ContainsKey(c))
                    .ToList();

                if (!selectedColumns.Contains("email"))
                {
                    selectedColumns.Insert(0, "email");
                }
            }

            return selectedColumns.Select(c => allColumns[c]).ToList();
        }

        private class ColumnDefinition
        {
            public string Header { get; }
            public Func<ActionReportUser, object> GetValue { get; }

            public ColumnDefinition(string header, Func<ActionReportUser, object> getValue)
            {
                Header = header;
                GetValue = getValue;
            }
        }

        private static void DisplaySyntaxHelp()
        {
            Console.WriteLine(@"
Action Report Command Syntax Description:

This command generates a report of users based on their activity (or lack thereof)
and can optionally apply administrative actions to those users.

Target Statuses (--target, -t):
  all           All active, locked, and invited users
                Allowed actions: none

  no-logon      Users who haven't logged in within the specified period
                Allowed actions: none, lock

  no-update     Users who haven't added or updated records
                Allowed actions: none

  locked        Users who have been locked for the specified period
                Allowed actions: none, delete, transfer

  invited       Users who have been invited but haven't accepted
                Allowed actions: none, delete

  no-recovery   Users who haven't set up account recovery
                Allowed actions: none

Options:
  --target, -t <status>     Target user status (default: all)
  --days-since, -d <days>   Number of days since event (default: 0 for all, 30 otherwise, 90 for locked)
  --node <name|id>          Filter users by node (includes child nodes)
  --apply-action, -a <act>  Admin action: none, lock, delete, transfer
  --target-user <email>     Target user for transfer action
  --dry-run, -n             Preview action without executing
  --force, -f               Skip confirmation for destructive actions
  --columns <cols>          Columns to display: email, name, status, node

Examples:
  action-report                               All active, locked, and invited users
  action-report --target=no-logon --days-since=60
                                              Users inactive for 60 days
  action-report --target=locked --apply-action=delete --dry-run
                                              Preview deleting locked users
  action-report --target=no-logon --apply-action=lock --node=""Sales""
                                              Lock inactive users in Sales node
  action-report --target=locked --apply-action=transfer --target-user=admin@company.com
                                              Transfer locked user accounts
");
        }
    }
}

