using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using CommandLine;
using KeeperSecurity.Enterprise;

namespace Commander
{
    internal sealed class MspBillingReportOptions
    {
        [Option("month", HelpText = "Billing month in YYYY-MM format")]
        public string Month { get; set; }
        [Option('d', "show-date", HelpText = "Break down the report by date")]
        public bool ShowDate { get; set; }
        [Option('c', "show-company", HelpText = "Break down the report by managed company")]
        public bool ShowCompany { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option("output", HelpText = "Write the report to a file")]
        public string Output { get; set; }
    }

    internal static class MspBillingReportCommand
    {
        internal static async Task ExecuteAsync(IEnterpriseContext context, MspBillingReportOptions options)
        {
            var format = (options.Format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Format must be table, csv, or json.");
            var report = await context.Enterprise.Auth.GenerateMspBillingReportAsync(
                new MspReportExtensions.BillingRequest
                {
                    Month = options.Month, ShowDate = options.ShowDate, ShowCompany = options.ShowCompany
                });
            var fields = new List<string>();
            if (options.ShowDate) fields.Add("date");
            if (options.ShowCompany) fields.AddRange(new[] { "company", "company_id" });
            fields.AddRange(new[] { "product", "licenses", "rate" });
            if (!options.ShowDate) fields.AddRange(new[]
                { "avg_per_day", "initial_licenses", "final_licenses", "max_licenses" });
            var rows = new List<object[]>();
            var json = new List<Dictionary<string, object>>();
            foreach (var item in report)
            {
                var values = new Dictionary<string, object>
                {
                    ["date"] = item.Date, ["company"] = item.Company, ["company_id"] = item.CompanyId,
                    ["product"] = item.Product, ["licenses"] = item.Licenses, ["rate"] = item.Rate,
                    ["avg_per_day"] = item.AveragePerDay, ["initial_licenses"] = item.InitialLicenses,
                    ["final_licenses"] = item.FinalLicenses, ["max_licenses"] = item.MaximumLicenses
                };
                rows.Add(fields.Select(field => values[field]).ToArray());
                json.Add(fields.ToDictionary(field => field, field => values[field]));
            }
            var month = string.IsNullOrWhiteSpace(options.Month)
                ? DateTime.Today.AddMonths(-1).ToString("yyyy-MM", CultureInfo.InvariantCulture)
                : options.Month;
            var title = "Consumption Billing Statement: " +
                DateTime.ParseExact(month, "yyyy-MM", CultureInfo.InvariantCulture)
                    .ToString("MMMM yyyy", CultureInfo.InvariantCulture);
            var outputPath = EnterpriseExtensions.ReportOutputPath(options.Output, format);
            if (outputPath != null)
            {
                using var writer = new StreamWriter(outputPath);
                Write(writer);
            }
            else Write(Console.Out);

            void Write(TextWriter writer)
            {
                if (format == "table") writer.WriteLine($"\n{title}\n");
                else if (format == "csv") writer.WriteLine($"\n{title}\n");
                EnterpriseExtensions.WriteFormattedOutput(writer, format,
                    format == "table" ? fields.Select(EnterpriseExtensions.FieldToTitle).ToArray() : fields.ToArray(),
                    rows, json, rowNumber: false);
            }
        }
    }
}
