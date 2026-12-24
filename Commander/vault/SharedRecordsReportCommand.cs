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
