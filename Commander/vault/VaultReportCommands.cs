using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using CommandLine;
using KeeperSecurity.Vault;

namespace Commander
{
    internal sealed class SharedRecordsReportCommandOptions
    {
        [Option("show-team-users", HelpText = "Expand shared-folder teams into their members")]
        public bool ShowTeamUsers { get; set; }
        [Option("all-records", HelpText = "Include all accessible shared records")]
        public bool AllRecords { get; set; }
        [Value(0, MetaName = "folder", HelpText = "Folder paths or UIDs")]
        public IEnumerable<string> Folders { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option("output", HelpText = "Write the report to a file")]
        public string Output { get; set; }
    }

    internal static class SharedRecordsReportCommand
    {
        internal static async Task ExecuteAsync(VaultContext context, SharedRecordsReportCommandOptions options)
        {
            var format = (options.Format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Format must be table, csv, or json.");
            var report = await context.Vault.GenerateSharedRecordsReportAsync(
                new SharedRecordsReportOptions
                {
                    AllRecords = options.AllRecords, ShowTeamUsers = options.ShowTeamUsers,
                    Folders = options.Folders?.ToArray()
                }, context.EnterpriseData);
            foreach (var folder in report.MissingFolders) Console.Error.WriteLine($"Folder {folder} not found.");
            var fields = report.Columns.ToArray();
            var rows = new List<object[]>();
            var json = new List<Dictionary<string, object>>();
            foreach (var item in report.Rows.OrderBy(x => x.RecordUid, StringComparer.OrdinalIgnoreCase)
                         .ThenBy(x => x.ShareType, StringComparer.OrdinalIgnoreCase))
            {
                var values = new Dictionary<string, object>
                {
                    ["owner"] = item.Owner, ["record_uid"] = item.RecordUid, ["title"] = item.Title,
                    ["share_type"] = item.ShareType, ["shared_to"] = item.SharedTo,
                    ["permissions"] = item.Permissions, ["folder_path"] = item.FolderPath
                };
                rows.Add(fields.Select(field => values[field]).ToArray());
                json.Add(fields.ToDictionary(field => field, field => values[field]));
            }
            var path = EnterpriseExtensions.ReportOutputPath(options.Output, format);
            if (path != null)
            {
                using var writer = new StreamWriter(path);
                Write(writer);
            }
            else Write(Console.Out);

            void Write(TextWriter writer) => EnterpriseExtensions.WriteFormattedOutput(writer, format,
                format == "table" ? fields.Select(EnterpriseExtensions.FieldToTitle).ToArray() : fields,
                rows, json, rowNumber: true);
        }
    }
}

namespace Commander
{
    internal sealed class ExternalSharesReportCommandOptions
    {
        [Option('a', "action", Default = "none", HelpText = "none or remove")]
        public string Action { get; set; }
        [Option('t', "share-type", Default = "all", HelpText = "direct, shared-folder, or all")]
        public string ShareType { get; set; }
        [Option('f', "force", HelpText = "Apply removal without confirmation")]
        public bool Force { get; set; }
        [Option('r', "refresh-data", HelpText = "Retrieve fresh compliance data")]
        public bool RefreshData { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option("output", HelpText = "Write report to a file")]
        public string Output { get; set; }
    }

    internal static class ExternalSharesReportCommand
    {
        internal static async Task ExecuteAsync(VaultContext context, ExternalSharesReportCommandOptions arguments)
        {
            var enterprise = context.EnterpriseContext ?? throw new InvalidOperationException(
                "An enterprise context is required for external shares reporting.");
            var rows = await enterprise.Enterprise.GenerateExternalSharesReportAsync(enterprise.EnterpriseData,
                new ExternalSharesReportOptions
                {
                    RoleData = enterprise.RoleManagement,
                    ShareType = arguments.ShareType, RefreshData = arguments.RefreshData
                });
            if (arguments.Action == "remove")
            {
                if (rows.Count == 0)
                {
                    Console.WriteLine("No external shares found.");
                    return;
                }
                ReportCommandRegistration.WriteReport("table", null,
                    new[] { "uid", "name", "type", "shared_to", "permissions" },
                    rows.Select(x => new object[] { x.Uid, x.Name, x.Type, x.SharedTo, x.Permissions }));
                if (!arguments.Force)
                {
                    Console.Write("Remove these external shares? (y/N) ");
                    var answer = (await Program.GetInputManager().ReadLine())?.Trim();
                    if (answer != "y" && answer != "Y" &&
                        !string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase)) return;
                }
                var result = await context.Vault.RemoveExternalSharesAsync(rows);
                Console.WriteLine($"Removed {result.Removed} external share(s).");
                if (result.Failed > 0)
                    throw new InvalidOperationException($"Failed to remove {result.Failed} external share(s): " +
                        string.Join("; ", result.Errors));
                return;
            }
            if (arguments.Action != "none") throw new ArgumentException("Action must be none or remove.");
            ReportCommandRegistration.WriteReport(arguments.Format, arguments.Output,
                new[] { "uid", "name", "type", "shared_to", "permissions" },
                rows.Select(x => new object[] { x.Uid, x.Name, x.Type, x.SharedTo, x.Permissions }));
        }
    }

    internal sealed class AgingReportCommandOptions
    {
        [Option('r', "rebuild", HelpText = "Rebuild report data")]
        public bool Rebuild { get; set; }
        [Option("delete", HelpText = "Delete local compliance cache")]
        public bool Delete { get; set; }
        [Option("no-cache", HelpText = "Use memory only for report data")]
        public bool NoCache { get; set; }
        [Option('s', "sort", Default = "last_changed", HelpText = "owner, title, last_changed, shared")]
        public string Sort { get; set; }
        [Option("period", HelpText = "Password age, such as 10d, 3m, or 1y")]
        public string Period { get; set; }
        [Option("cutoff-date", HelpText = "Password age cutoff date")]
        public string CutoffDate { get; set; }
        [Option("username", HelpText = "Enterprise owner email")]
        public string Username { get; set; }
        [Option("exclude-deleted", HelpText = "Exclude deleted records")]
        public bool ExcludeDeleted { get; set; }
        [Option("in-shared-folder", HelpText = "Only records in shared folders")]
        public bool InSharedFolder { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option("output", HelpText = "Write report to a file")]
        public string Output { get; set; }
    }

    internal static class AgingReportCommand
    {
        internal static async Task ExecuteAsync(VaultContext context, AgingReportCommandOptions arguments)
        {
            var enterprise = context.EnterpriseContext ?? throw new InvalidOperationException(
                "An enterprise context is required for aging-report.");
            var result = await enterprise.Enterprise.GenerateAgingReportAsync(enterprise.EnterpriseData,
                new AgingReportRequest
                {
                    RoleData = enterprise.RoleManagement,
                    Rebuild = arguments.Rebuild, Delete = arguments.Delete,
                    NoCache = arguments.NoCache, Sort = arguments.Sort,
                    Period = arguments.Period, CutoffDate = arguments.CutoffDate,
                    Username = arguments.Username, ExcludeDeleted = arguments.ExcludeDeleted,
                    InSharedFolder = arguments.InSharedFolder
                }, arguments.NoCache ? null : enterprise.CreateReportingStorage());
            if (result.CacheDeleted)
            {
                Console.WriteLine("Local compliance cache has been deleted.");
                return;
            }
            var fields = arguments.InSharedFolder
                ? new[] { "owner", "title", "password_changed", "shared", "shared_folder_uid", "record_url" }
                : new[] { "owner", "title", "password_changed", "shared", "record_url" };
            var rows = result.Rows.Select(x => arguments.InSharedFolder
                ? new object[] { x.Owner, x.Title, x.PasswordChanged, x.Shared, x.SharedFolderUid, x.RecordUrl }
                : new object[] { x.Owner, x.Title, x.PasswordChanged, x.Shared, x.RecordUrl });
            ReportCommandRegistration.WriteReport(arguments.Format, arguments.Output, fields, rows);
        }
    }

    internal sealed class ShareReportCommandOptions
    {
        [Option('r', "record", HelpText = "Record name or UID; repeat for multiple records")]
        public IEnumerable<string> Records { get; set; }
        [Option('e', "email", HelpText = "User email or team name; repeat for multiple recipients")]
        public IEnumerable<string> Emails { get; set; }
        [Option('o', "owner", HelpText = "Show record ownership information")]
        public bool Owner { get; set; }
        [Option("share-date", HelpText = "Include share date in detailed owner report")]
        public bool ShareDate { get; set; }
        [Option("shared-folders", HelpText = "Show shared folder information")]
        public bool SharedFolders { get; set; }
        [Option('v', "verbose", HelpText = "Show detailed records")]
        public bool Verbose { get; set; }
        [Option('f', "folders", HelpText = "Limit report to shared folders")]
        public bool Folders { get; set; }
        [Option("show-team-users", HelpText = "Expand shared folder teams into their members")]
        public bool ShowTeamUsers { get; set; }
        [Value(0, MetaName = "container", HelpText = "Container paths or UIDs")]
        public IEnumerable<string> Containers { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option("output", HelpText = "Write report to a file")]
        public string Output { get; set; }
    }

    internal static class ShareReportCommand
    {
        internal static async Task ExecuteAsync(VaultContext context, ShareReportCommandOptions arguments)
        {
            var records = arguments.Records?.ToArray();
            var emails = arguments.Emails?.ToArray();
            var view = arguments.Folders ? ShareReportView.Folders
                : arguments.SharedFolders && emails?.Length > 0 ? ShareReportView.UserFolders
                : records?.Length > 0 ? ShareReportView.RecordDetail
                : arguments.Owner ? ShareReportView.Owner
                : emails?.Length > 0 ? ShareReportView.UserRecords : ShareReportView.Summary;
            var result = await context.Vault.GenerateShareReportAsync(new ShareReportOptions
            {
                View = view, Records = records, Emails = emails, Detailed = arguments.Verbose,
                IncludeShareDate = arguments.ShareDate, ShowTeamUsers = arguments.ShowTeamUsers,
                Containers = arguments.Containers?.ToArray()
            }, context.EnterpriseData);
            foreach (var missing in result.MissingRecords) Console.Error.WriteLine($"Record {missing} not found.");
            foreach (var missing in result.MissingContainers) Console.Error.WriteLine($"Container {missing} not found.");
            var fields = result.Columns.ToArray();
            var rows = result.Rows.Select(row => fields.Select(field => field switch
            {
                "shared_to" => (object)row.SharedTo,
                "records" => row.Records,
                "shared_folders" => row.SharedFolders,
                "username" => row.Username,
                "record_owner" => row.RecordOwner,
                "record_uid" => row.RecordUid,
                "record_title" => row.RecordTitle,
                "folder_uid" => row.FolderUid,
                "folder_name" => row.FolderName,
                "folder_path" => row.FolderPath,
                "share_type" => row.ShareType,
                "permissions" => row.Permissions,
                "share_date" => row.ShareDateText,
                "shared_with" => row.SharedWith,
                _ => null
            }).ToArray());
            ReportCommandRegistration.WriteReport(arguments.Format, arguments.Output, fields, rows);
        }
    }
}
