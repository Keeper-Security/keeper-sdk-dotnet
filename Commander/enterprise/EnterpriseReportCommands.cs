using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Cli;
using CommandLine;
using KeeperSecurity.Enterprise;
using System.Globalization;
using KeeperSecurity.Authentication;

namespace Commander
{
    internal sealed class AuditAlertOptions
    {
        [Value(0, Required = false, HelpText = "list, view, add, edit, delete, enable, disable, history, reset-counts, recipient")]
        public string Action { get; set; }
        [Value(1, Required = false, HelpText = "Alert ID or name")]
        public string Target { get; set; }
        [Value(2, Required = false, HelpText = "Recipient action when using recipient")]
        public string RecipientAction { get; set; }
        [Value(3, Required = false, HelpText = "Recipient ID or name")]
        public string Recipient { get; set; }
        [Option("all", HelpText = "Apply to all alerts")]
        public bool All { get; set; }
        [Option("reload", HelpText = "Reload alert settings")]
        public bool Reload { get; set; }
        [Option("from", HelpText = "First alert ID in a deletion range")]
        public int? From { get; set; }
        [Option("to", HelpText = "Last alert ID in a deletion range")]
        public int? To { get; set; }
        [Option('f', "force", HelpText = "Skip delete confirmation")]
        public bool Force { get; set; }
        [Option("name", HelpText = "Alert or recipient name")]
        public string Name { get; set; }
        [Option("frequency", HelpText = "[N:]event|minute|hour|day")]
        public string Frequency { get; set; }
        [Option("audit-event", HelpText = "Audit event name or ID; repeat for multiple events")]
        public IEnumerable<string> AuditEvents { get; set; }
        [Option("user", HelpText = "Filter by enterprise username; repeat for multiple users")]
        public IEnumerable<string> Users { get; set; }
        [Option("record-uid", HelpText = "Filter by record UID; repeat for multiple records")]
        public IEnumerable<string> RecordUids { get; set; }
        [Option("shared-folder-uid", HelpText = "Filter by shared folder UID; repeat for multiple folders")]
        public IEnumerable<string> SharedFolderUids { get; set; }
        [Option("email", HelpText = "Recipient email address")]
        public string Email { get; set; }
        [Option("phone", HelpText = "Recipient phone number")]
        public string Phone { get; set; }
        [Option("webhook", HelpText = "Recipient webhook URL")]
        public string Webhook { get; set; }
        [Option("http-body", HelpText = "Webhook body or @file path")]
        public string HttpBody { get; set; }
        [Option("cert-errors", HelpText = "ignore or enforce webhook certificate errors")]
        public string CertErrors { get; set; }
        [Option("generate-token", HelpText = "Regenerate the webhook access token")]
        public bool GenerateToken { get; set; }
        [Option("active", HelpText = "on or off")]
        public string Active { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option('o', "output", HelpText = "Write output to file")]
        public string Output { get; set; }
    }

    internal static class AuditAlertCommand
    {
        internal static async Task ExecuteAsync(IEnterpriseContext context, AuditAlertOptions options)
        {
            var auth = context.Enterprise.Auth;
            var action = (options.Action ?? "list").ToLowerInvariant() switch
            {
                "l" => "list", "v" => "view", "h" => "history", "d" => "delete",
                "a" => "add", "e" => "edit", "r" => "recipient", var value => value
            };
            var format = (options.Format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Format must be table, csv, or json.");
            var alerts = await auth.GetAuditAlertsAsync();
            AuditAlertReportRow Find(string target)
            {
                var alert = AuditAlertExtensions.ResolveAuditAlert(alerts.Select(x => x.Alert), target);
                return alerts.First(x => x.Alert.Id == alert.Id);
            }

            if (action == "add" || action == "edit")
            {
                var edit = new AuditAlertDefinitionOptions
                {
                    Name = options.Name, Frequency = options.Frequency, AuditEvents = options.AuditEvents,
                    Users = options.Users, RecordUids = options.RecordUids,
                    SharedFolderUids = options.SharedFolderUids,
                    Active = options.Active == null ? null : ParseActive(options.Active)
                };
                var item = action == "add"
                    ? await auth.CreateAuditAlertAsync(context.EnterpriseData, edit, context.GetVault())
                    : await auth.EditAuditAlertAsync(context.EnterpriseData, options.Target, edit, context.GetVault());
                alerts = await auth.GetAuditAlertsAsync();
                action = "view";
                options.Target = item.Id.ToString();
            }
            else if (action == "delete" || action == "enable" || action == "disable")
            {
                var selectedAlerts = AuditAlertExtensions.SelectAuditAlerts(alerts.Select(x => x.Alert),
                    options.Target, options.All, action == "delete" ? options.From : null,
                    action == "delete" ? options.To : null);
                var byId = alerts.ToDictionary(x => x.Alert.Id);
                var selected = selectedAlerts.Select(alert => byId[alert.Id]).ToArray();
                if (selected.Length == 0)
                {
                    Console.WriteLine("No alerts found.");
                    return;
                }
                if (action == "delete" && !options.Force)
                {
                    Console.Write($"Delete {selected.Length} audit alert(s)? (y/n): ");
                    var answer = (await Program.GetInputManager().ReadLine())?.Trim();
                    if (!string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine("Deletion cancelled by user.");
                        return;
                    }
                }
                if (action == "delete") await auth.DeleteAuditAlertsAsync(selectedAlerts);
                else await auth.SetAuditAlertsEnabledAsync(selectedAlerts, action == "enable");
                alerts = await auth.GetAuditAlertsAsync();
                action = "list";
            }
            else if (action == "reset-counts")
            {
                await auth.ResetAuditAlertCountsAsync(Find(options.Target).Alert.Id);
                alerts = await auth.GetAuditAlertsAsync();
                action = "view";
            }
            else if (action == "recipient")
            {
                var item = Find(options.Target).Alert;
                await auth.ApplyAuditAlertRecipientActionAsync(item, options.RecipientAction,
                    options.Recipient, new AuditAlertRecipientOptions
                    {
                        Name = options.Name, Email = options.Email, Phone = options.Phone,
                        Webhook = options.Webhook, HttpBody = options.HttpBody,
                        CertErrors = options.CertErrors, GenerateToken = options.GenerateToken
                    });
                alerts = await auth.GetAuditAlertsAsync();
                action = "view";
            }

            if (action == "history")
            {
                var history = await auth.GetAuditAlertHistoryAsync(Find(options.Target).Alert.AlertUid);
                Write(options, format, new[] { "alert_sent_at", "occurrences" },
                    history.Select(x => new object[] { x.AlertSentAt, x.Occurrences }).ToList());
                return;
            }

            if (action == "view")
            {
                var selected = options.All || string.IsNullOrWhiteSpace(options.Target) ? alerts : new[] { Find(options.Target) };
                var eventNames = (await auth.GetAvailableEvents()).ToDictionary(x => x.Id, x => x.Name);
                var userNames = context.EnterpriseData.Users.GroupBy(x => x.Id)
                    .ToDictionary(x => x.Key, x => x.First().Email);
                if (selected.Count == 1 && !options.All && !string.IsNullOrWhiteSpace(options.Target))
                {
                    var entry = selected[0];
                    var filter = entry.Alert.Filter;
                    var detail = new List<object[]>
                    {
                        new object[] { "Alert ID", entry.Alert.Id },
                        new object[] { "Alert name", entry.Alert.Name },
                        new object[] { "Status", entry.Context?.Disabled == true ? "Disabled" : "Enabled" },
                        new object[] { "Frequency", AuditAlertExtensions.FormatAuditAlertFrequency(entry.Alert.Frequency) },
                        new object[] { "Occurrences", entry.Context?.Counter },
                        new object[] { "Sent Counter", entry.Context?.SentCounter },
                        new object[] { "Last Sent", entry.Context?.LastSent ?? "" },
                        new object[] { "", "" }, new object[] { "Alert Filter:", "" }
                    };
                    if (filter?.Events != null) detail.Add(new object[] { "Event Types", filter.Events.Select(id => eventNames.TryGetValue(id, out var name) ? name : id.ToString()).ToArray() });
                    if (filter?.UserIds != null) detail.Add(new object[] { "User", filter.UserIds.Select(id => userNames.TryGetValue(id, out var name) ? name : id.ToString()).ToArray() });
                    if (filter?.SharedFolderUids != null) detail.Add(new object[] { "Shared Folder", filter.SharedFolderUids.Select(x => x.Id).ToArray() });
                    if (filter?.RecordUids != null) detail.Add(new object[] { "Record", filter.RecordUids.Select(x => x.Id).ToArray() });
                    detail.Add(new object[] { "", "" });
                    detail.Add(new object[] { "Recipients:", "" });
                    detail.Add(new object[] { "Send To Originator (*)", entry.Alert.SendToOriginator });
                    foreach (var recipient in entry.Alert.Recipients ?? Array.Empty<AlertRecipient>())
                    {
                        detail.Add(new object[] { "", "" });
                        detail.Add(new object[] { "Recipient ID", recipient.Id });
                        detail.Add(new object[] { "Name", recipient.Name });
                        detail.Add(new object[] { "Status", recipient.Disabled ? "Disabled" : "Enabled" });
                        if (recipient.Webhook != null)
                        {
                            detail.Add(new object[] { "Webhook URL", recipient.Webhook.Url });
                            if (!string.IsNullOrEmpty(recipient.Webhook.Template)) detail.Add(new object[] { "HTTP Body", recipient.Webhook.Template });
                            detail.Add(new object[] { "Webhook Token", recipient.Webhook.Token });
                            detail.Add(new object[] { "Certificate Errors", recipient.Webhook.AllowUnverifiedCertificate ? "Ignore" : "Enforce" });
                        }
                        if (!string.IsNullOrEmpty(recipient.Email)) detail.Add(new object[] { "Email To", recipient.Email });
                        if (!string.IsNullOrEmpty(recipient.Phone)) detail.Add(new object[] { "Text To", recipient.PhoneCountry.HasValue ? $"(+{recipient.PhoneCountry}) {recipient.Phone}" : recipient.Phone });
                    }
                    WriteDetails(options, format, detail);
                    return;
                }
                Write(options, format, new[] { "alert_id", "alert_name", "status", "frequency", "occurrences", "sent_counter", "last_sent", "event_types", "users", "shared_folders", "records", "recipients" },
                    selected.Select(x => new object[] { x.Alert.Id, x.Alert.Name, x.Context?.Disabled == true ? "Disabled" : "Enabled",
                        AuditAlertExtensions.FormatAuditAlertFrequency(x.Alert.Frequency), x.Context?.Counter, x.Context?.SentCounter,
                        x.Context?.LastSent,
                        (x.Alert.Filter?.Events ?? Array.Empty<int>()).Select(id => eventNames.TryGetValue(id, out var name) ? name : id.ToString()).ToArray(),
                        (x.Alert.Filter?.UserIds ?? Array.Empty<long>()).Select(id => userNames.TryGetValue(id, out var name) ? name : id.ToString()).ToArray(),
                        (x.Alert.Filter?.SharedFolderUids ?? Array.Empty<IdSelectedEntry>()).Select(item => item.Id).ToArray(),
                        (x.Alert.Filter?.RecordUids ?? Array.Empty<IdSelectedEntry>()).Select(item => item.Id).ToArray(),
                        x.Alert.Recipients ?? Array.Empty<AlertRecipient>() }).ToList());
                return;
            }

            if (action != "list") throw new ArgumentException($"Unsupported audit-alert action: {options.Action}.");
            var names = (await auth.GetAvailableEvents()).ToDictionary(x => x.Id, x => x.Name);
            Write(options, format, new[] { "id", "name", "events", "frequency", "occurrences", "alerts_sent", "last_sent", "active" },
                alerts.Select(x => new object[] { x.Alert.Id, x.Alert.Name,
                    string.Join("\n", (x.Alert.Filter?.Events ?? Array.Empty<int>()).Select(id => names.TryGetValue(id, out var name) ? name : id.ToString())),
                    AuditAlertExtensions.FormatAuditAlertFrequency(x.Alert.Frequency), x.Context?.Counter, x.Context?.SentCounter,
                    x.Context?.LastSent, x.Context?.Disabled != true }).ToList());
        }

        private static bool ParseActive(string value) => value.ToLowerInvariant() switch
        {
            "on" => true, "off" => false, _ => throw new ArgumentException("--active must be on or off.")
        };

        private static void Write(AuditAlertOptions options, string format, string[] fields, List<object[]> data)
        {
            var headers = fields.Select(x => string.Join(" ", x.Split('_').Select(y => char.ToUpperInvariant(y[0]) + y.Substring(1)))).ToArray();
            var rows = data.Select(row => row.Select(value => value is AlertRecipient[] recipients
                ? (object)string.Join("\n", recipients.Select(recipient =>
                    recipient.Name ?? recipient.Email ?? recipient.Phone ?? recipient.Webhook?.Url ?? recipient.Id.ToString()))
                : value is Array values && format != "json"
                    ? (object)string.Join("\n", values.Cast<object>()) : value).ToArray()).ToList();
            var json = data.Select(row => fields.Select((field, index) => (field, index))
                .ToDictionary(x => x.field, x => row[x.index])).ToList();
            if (!string.IsNullOrWhiteSpace(options.Output))
            {
                using var writer = new StreamWriter(options.Output);
                EnterpriseExtensions.WriteFormattedOutput(writer, format, headers, rows, json, rowNumber: false);
            }
            else EnterpriseExtensions.WriteFormattedOutput(Console.Out, format, headers, rows, json, rowNumber: false);
        }

        private static void WriteDetails(AuditAlertOptions options, string format, List<object[]> detail)
        {
            if (format != "table")
            {
                Write(options, format, new[] { "name", "value" }, detail);
                return;
            }
            var tab = new Tabulate(2);
            foreach (var row in detail)
                tab.AddRow(row[0], row[1] is string[] values ? string.Join("\n", values) : row[1]);
            if (string.IsNullOrWhiteSpace(options.Output)) tab.Dump();
            else
            {
                using var writer = new StreamWriter(options.Output);
                var original = Console.Out;
                try { Console.SetOut(writer); tab.Dump(); }
                finally { Console.SetOut(original); }
            }
        }
    }
}

namespace Commander
{
    internal class ComplianceBaseOptions
    {
        [Option('r', "rebuild", HelpText = "Rebuild local report data")]
        public bool Rebuild { get; set; }
        [Option("no-rebuild", HelpText = "Use cached data when present")]
        public bool NoRebuild { get; set; }
        [Option("no-cache", HelpText = "Use memory only for report data")]
        public bool NoCache { get; set; }
        [Option("node", HelpText = "Node ID or name")]
        public string Node { get; set; }
        [Option('u', "username", HelpText = "Record owner; repeat for multiple users")]
        public IEnumerable<string> Usernames { get; set; }
        [Option("team", HelpText = "Team name or UID; repeat for multiple teams")]
        public IEnumerable<string> Teams { get; set; }
        [Option("regex", HelpText = "Treat search patterns as regular expressions")]
        public bool Regex { get; set; }
        [Value(0, MetaName = "pattern", HelpText = "Search patterns")]
        public IEnumerable<string> Patterns { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option("output", HelpText = "Write report to a file")]
        public string Output { get; set; }
    }

    internal sealed class ComplianceDefaultOptions : ComplianceBaseOptions
    {
        [Option("job-title", HelpText = "Owner job title; repeat for multiple titles")]
        public IEnumerable<string> JobTitles { get; set; }
        [Option("record", HelpText = "Record UID or title; repeat for multiple records")]
        public IEnumerable<string> Records { get; set; }
        [Option("url", HelpText = "Record URL; repeat for multiple URLs")]
        public IEnumerable<string> Urls { get; set; }
        [Option("shared", HelpText = "Show shared records only")]
        public bool Shared { get; set; }
        [Option("deleted-items", HelpText = "Show deleted records only")]
        public bool DeletedItems { get; set; }
        [Option("active-items", HelpText = "Show active records only")]
        public bool ActiveItems { get; set; }
        [Option("aging", HelpText = "Include record aging columns")]
        public bool Aging { get; set; }
    }

    internal sealed class ComplianceTeamOptions : ComplianceBaseOptions
    {
        [Option("show-team-users", HelpText = "Expand team members")]
        public bool ShowTeamUsers { get; set; }
        [Option("resolve-teams", HelpText = "Expand team filters to individual members")]
        public bool ResolveTeams { get; set; }
    }

    internal sealed class ComplianceAccessOptions : ComplianceBaseOptions
    {
        [Option('e', "email", HelpText = "User email or ID; repeat, or use @all")]
        public IEnumerable<string> Emails { get; set; }
        [Option("report-type", Default = "history", HelpText = "history or vault")]
        public string ReportType { get; set; }
        [Option("aging", HelpText = "Include record aging columns")]
        public bool Aging { get; set; }
    }

    internal static class ComplianceReportCommand
    {
        internal static async Task ExecuteAsync(IEnterpriseContext context, string command,
            ComplianceBaseOptions arguments)
        {
            var options = new ComplianceReportRequestOptions
            {
                RoleData = context.RoleManagement,
                Rebuild = arguments.Rebuild, NoRebuild = arguments.NoRebuild,
                NoCache = arguments.NoCache, Node = arguments.Node,
                Usernames = arguments.Usernames?.ToArray(), Teams = arguments.Teams?.ToArray(),
                Patterns = arguments.Patterns?.ToArray(), Regex = arguments.Regex
            };
            var storage = options.NoCache ? null : context.CreateReportingStorage();
            ComplianceTabularResult result;
            switch (command)
            {
                case "report":
                    var report = (ComplianceDefaultOptions)arguments;
                    options.JobTitles = report.JobTitles?.ToArray();
                    options.Records = report.Records?.ToArray();
                    options.Urls = report.Urls?.ToArray();
                    options.Shared = report.Shared;
                    options.DeletedItems = report.DeletedItems;
                    options.ActiveItems = report.ActiveItems;
                    options.Aging = report.Aging;
                    result = await context.Enterprise.GenerateComplianceReportRowsAsync(context.EnterpriseData, options, storage);
                    break;
                case "team-report":
                    var team = (ComplianceTeamOptions)arguments;
                    options.ShowTeamUsers = team.ShowTeamUsers;
                    options.ResolveTeams = team.ResolveTeams;
                    result = await context.Enterprise.GenerateComplianceTeamReportAsync(context.EnterpriseData, options, storage);
                    break;
                case "record-access-report":
                    var access = (ComplianceAccessOptions)arguments;
                    options.Emails = access.Emails?.ToArray();
                    options.ReportType = access.ReportType;
                    options.Aging = access.Aging;
                    result = await context.Enterprise.GenerateComplianceRecordAccessReportAsync(context.EnterpriseData, options, storage);
                    break;
                case "summary-report":
                    result = await context.Enterprise.GenerateComplianceSummaryReportAsync(context.EnterpriseData, options, storage);
                    break;
                case "shared-folder-report":
                    var folder = (ComplianceTeamOptions)arguments;
                    options.ShowTeamUsers = folder.ShowTeamUsers;
                    options.ResolveTeams = folder.ResolveTeams;
                    result = await context.Enterprise.GenerateComplianceSharedFolderReportAsync(context.EnterpriseData, options, storage);
                    break;
                default: throw new ArgumentException($"Unknown compliance report '{command}'.", nameof(command));
            }
            var fields = result.Columns.ToArray();
            ReportCommandRegistration.WriteReport(arguments.Format, arguments.Output, fields,
                result.Rows.Select(row => fields.Select(field => row.TryGetValue(field, out var value)
                    ? value : null).ToArray()));
        }
    }

    internal class RiskManagementOptions
    {
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")]
        public string Format { get; set; }
        [Option("output", HelpText = "Write report to a file")]
        public string Output { get; set; }
    }

    internal sealed class RiskManagementDetailOptions : RiskManagementOptions
    {
        [Value(0, MetaName = "aet", HelpText = "Audit event code or name")]
        public string AuditEventType { get; set; }
    }

    internal sealed class RiskManagementGetOptions : RiskManagementOptions
    {
        [Option("description", HelpText = "Include benchmark descriptions")]
        public bool Description { get; set; }
    }

    internal sealed class RiskManagementSetOptions : RiskManagementOptions
    {
        [Value(0, MetaName = "fields", HelpText = "Benchmark NAME:STATUS values")]
        public IEnumerable<string> Fields { get; set; }
    }

    internal static class RiskManagementCommand
    {
        internal static async Task ExecuteAsync(IEnterpriseContext context, string name, RiskManagementOptions options)
        {
            var auth = context.Enterprise.Auth;
            var format = options.Format;
            var output = options.Output;
            switch (name)
            {
                case "enterprise-stat":
                {
                    var result = await auth.GetRiskManagementEnterpriseStat();
                    ReportCommandRegistration.WriteReport(format, output, new[] { "metric", "value" },
                        new[] { new object[] { "Logged In (Recent)", result.UsersLoggedRecent },
                            new object[] { "Has Records", result.UsersHasRecords } });
                    break;
                }
                case "enterprise-stat-details": case "user":
                {
                    var result = await context.EnterpriseData.GetRiskManagementEnterpriseStatDetails(auth);
                    ReportCommandRegistration.WriteReport(format, output,
                        new[] { "username", "last_logged_in", "has_records" },
                        result.Select(x => new object[] { x.Username, Date(x.LastLoggedInMs), x.HasRecords }));
                    break;
                }
                case "security-alerts-summary": case "alert":
                {
                    var result = await auth.GetRiskManagementSecurityAlertsSummary();
                    var fields = format == "json"
                        ? new[] { "event", "event_occurrences", "last_events", "unique_users", "last_users", "event_title" }
                        : new[] { "event", "event_occurrences", "last_events", "unique_users", "last_users", "event_title", "event_trend", "user_trend" };
                    ReportCommandRegistration.WriteReport(format, output, fields, result.Select(x =>
                        (format == "json" ? new object[] { x.EventName ?? x.AuditEventTypeId.ToString(),
                            x.CurrentCount, x.PreviousCount, x.CurrentUserCount, x.PreviousUserCount, x.EventTitle }
                        : new object[] { x.EventName ?? x.AuditEventTypeId.ToString(), x.CurrentCount,
                            x.PreviousCount, x.CurrentUserCount, x.PreviousUserCount, x.EventTitle,
                            Trend(x.CurrentCount, x.PreviousCount), Trend(x.CurrentUserCount, x.PreviousUserCount) })));
                    break;
                }
                case "security-alerts-detail":
                {
                    var value = ((RiskManagementDetailOptions)options).AuditEventType;
                    if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException("Valid audit event code or name required.");
                    int id;
                    if (!int.TryParse(value, out id))
                    {
                        var dimensions = await auth.GetAuditEventDimensions();
                        id = dimensions.FirstOrDefault(x => string.Equals(x.Value, value,
                            StringComparison.OrdinalIgnoreCase)).Key;
                    }
                    if (id <= 0) throw new ArgumentException($"Unknown audit event type '{value}'.");
                    var result = await context.EnterpriseData.GetRiskManagementSecurityAlertsDetail(auth, id);
                    ReportCommandRegistration.WriteReport(format, output,
                        new[] { "enterprise_user_id", "current_count", "previous_count", "last_occurrence" },
                        result.Select(x => new object[] { x.Username, x.CurrentCount, x.PreviousCount,
                            Date(x.LastOccurrenceMs) }));
                    break;
                }
                case "security-benchmarks-get":
                {
                    var result = await auth.GetRiskManagementSecurityBenchmarks();
                    var includeDescription = ((RiskManagementGetOptions)options).Description;
                    var fields = includeDescription
                        ? new[] { "id", "status", "last_updated", "auto_resolve", "title", "description" }
                        : new[] { "id", "status", "last_updated", "auto_resolve", "title" };
                    ReportCommandRegistration.WriteReport(format, output, fields,
                        result.Select(x => includeDescription
                            ? new object[] { x.BenchmarkName, x.Status, Date(x.LastUpdatedMs), x.AutoResolve,
                                x.Title, x.Description }
                            : new object[] { x.BenchmarkName, x.Status, Date(x.LastUpdatedMs), x.AutoResolve,
                                x.Title }));
                    break;
                }
                case "security-benchmarks-set":
                {
                    var fields = ((RiskManagementSetOptions)options).Fields?.ToArray() ?? Array.Empty<string>();
                    if (fields.Length == 0) throw new ArgumentException("At least one NAME:STATUS field is required.");
                    var updates = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var field in fields)
                    {
                        var split = field?.Split(new[] { ':' }, 2);
                        if (split?.Length != 2 || string.IsNullOrWhiteSpace(split[0]) ||
                            string.IsNullOrWhiteSpace(split[1]))
                            throw new ArgumentException($"Invalid benchmark field '{field}'. Expected NAME:STATUS.");
                        updates[split[0].Trim()] = split[1].Trim();
                    }
                    await auth.SetRiskManagementSecurityBenchmarks(updates);
                    Console.WriteLine("Done");
                    break;
                }
            }
        }

        private static string Date(long milliseconds) => milliseconds > 0
            ? DateTimeOffset.FromUnixTimeMilliseconds(milliseconds).LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture) : null;

        private static string Trend(int current, int previous) => current == previous ? "[  -  ]"
            : previous == 0 ? "[    ↑]" : current == 0 ? "[↓    ]"
                : current > previous ? "[   ↗ ]" : "[ ↘   ]";
    }

    internal sealed class AuditLogCommandOptions
    {
        [Option("target", Required = true, HelpText = "splunk, sumo, syslog, syslog-port, azure-la, json")]
        public string Target { get; set; }
        [Option("record", HelpText = "Keeper export settings record name or UID")]
        public string Record { get; set; }
        [Option("shared-folder-uid", HelpText = "Shared folder UID filter; repeat for multiple folders")]
        public IEnumerable<string> SharedFolderUids { get; set; }
        [Option("node-id", HelpText = "Node ID filter; repeat for multiple nodes")]
        public IEnumerable<long> NodeIds { get; set; }
        [Option("days", HelpText = "Maximum event age in days")]
        public int? Days { get; set; }
        [Option("anonymize", HelpText = "Replace user names with enterprise user IDs")]
        public bool Anonymize { get; set; }
    }

    internal static class AuditLogCommand
    {
        internal static async Task ExecuteAsync(IEnterpriseContext context, AuditLogCommandOptions arguments)
        {
            var vault = context.GetVault();
            var options = new AuditLogDeliveryOptions
            {
                Target = arguments.Target, Record = arguments.Record,
                SharedFolderUids = arguments.SharedFolderUids?.ToArray(),
                NodeIds = arguments.NodeIds?.ToArray(), Days = arguments.Days,
                Anonymize = arguments.Anonymize, EnterpriseName = context.Enterprise.EnterpriseName
            };
            var resolved = vault.ResolveAuditLogSettings(options);
            options = resolved.Options;
            if (!resolved.RecordFound && vault != null)
            {
                Console.Write("Create a Keeper record to store audit export settings? [y/N] ");
                var answer = await Program.GetInputManager().ReadLine();
                options.CreateRecord = string.Equals(answer?.Trim(), "y", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(answer?.Trim(), "yes", StringComparison.OrdinalIgnoreCase);
                if (options.CreateRecord) options.RecordTitle = arguments.Record ?? resolved.DefaultRecordTitle;
                else if (!string.IsNullOrWhiteSpace(arguments.Record))
                    throw new ArgumentException($"Audit export state record '{arguments.Record}' was not found.");
            }
            async Task<string> Ask(string label)
            {
                Console.Write(label + ": ");
                return (await Program.GetInputManager().ReadLine())?.Trim();
            }
            switch (options.Target)
            {
                case "json": case "syslog":
                    options.FilePath ??= await Ask("Output file path"); break;
                case "splunk":
                    options.Url ??= await Ask("Splunk HEC endpoint");
                    options.Token ??= await Ask("Splunk token"); break;
                case "sumo":
                    options.Url ??= await Ask("Sumo collector HTTPS URL"); break;
                case "azure-la":
                    options.WorkspaceId ??= await Ask("Workspace ID");
                    options.WorkspaceKey ??= await Ask("Workspace key"); break;
                case "syslog-port":
                    options.SyslogHost ??= await Ask("Syslog host");
                    if (options.SyslogPort <= 0)
                    {
                        if (!int.TryParse(await Ask("Syslog port"), out var port))
                            throw new ArgumentException("Syslog port must be an integer.");
                        options.SyslogPort = port;
                    }
                    break;
            }
            var result = await context.Enterprise.Auth.RunAuditLogExportAsync(
                context.EnterpriseData, vault, options);
            Console.WriteLine($"Exported {result.ExportedCount} audit event(s).");
        }
    }
}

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
