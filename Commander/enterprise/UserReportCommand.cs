using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using CommandLine;
using KeeperSecurity.Enterprise;

namespace Commander
{
    internal sealed class UserReportOptions
    {
        [Option("days", Default = 365, HelpText = "Days of audit history to search; zero or less searches all history")]
        public int Days { get; set; }

        [Option('l', "last-login", Default = false, HelpText = "Show only last-login columns")]
        public bool LastLogin { get; set; }

        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }

        [Option('o', "output", HelpText = "Write report to a file")]
        public string Output { get; set; }
    }

    internal static class UserReportCommand
    {
        internal static async Task ExecuteAsync(IEnterpriseContext context, UserReportOptions options)
        {
            var format = (options.Format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Format must be table, csv, or json.");
            var report = await context.Enterprise.Auth.GenerateUserReportAsync(context.EnterpriseData,
                context.RoleManagement, new UserReportRequest { Days = options.Days, LastLoginOnly = options.LastLogin });
            var fields = new List<string> { "email", "name", "status", "transfer_status", "last_login" };
            if (!options.LastLogin) fields.AddRange(new[] { "node", "roles", "teams" });
            var headers = fields.Select(EnterpriseExtensions.FieldToTitle).ToArray();
            var rows = new List<object[]>();
            var json = new List<Dictionary<string, object>>();
            foreach (var row in report)
            {
                var values = new object[] { row.Email, row.Name, row.Status, row.TransferStatus, row.LastLogin };
                if (!options.LastLogin) values = values.Concat(new object[] { row.Node, row.Roles, row.Teams }).ToArray();
                rows.Add(values);
                json.Add(fields.Select((field, index) => (field, index)).ToDictionary(x => x.field, x => values[x.index]));
            }
            var outputPath = EnterpriseExtensions.ReportOutputPath(options.Output, format);
            if (outputPath != null)
            {
                using var writer = new StreamWriter(outputPath);
                EnterpriseExtensions.WriteFormattedOutput(writer, format, headers, rows, json, rowNumber: false);
            }
            else EnterpriseExtensions.WriteFormattedOutput(Console.Out, format, headers, rows, json, rowNumber: false);
        }
    }
}
