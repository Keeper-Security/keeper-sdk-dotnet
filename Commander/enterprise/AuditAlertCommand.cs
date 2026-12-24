using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Cli;
using CommandLine;
using KeeperSecurity.Enterprise;
using KeeperSecurity.Utils;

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
            var action = (options.Action ?? "list").ToLowerInvariant();
            var format = (options.Format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Format must be table, csv, or json.");
            var alerts = await auth.GetAuditAlertsAsync();
            AuditAlertReportRow Find(string target)
            {
                if (string.IsNullOrWhiteSpace(target)) throw new ArgumentException("Alert ID/Name is required.");
                var matches = alerts.Where(x => x.Alert.Id.ToString() == target ||
                    string.Equals(x.Alert.Name, target, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (matches.Length != 1) throw new ArgumentException(matches.Length == 0 ? $"Alert {target} not found." : $"Alert {target} is ambiguous.");
                return matches[0];
            }

            if (action == "add" || action == "edit")
            {
                var item = action == "edit" ? Find(options.Target).Alert : new AuditAlertFilterEntry
                {
                    Id = alerts.Select(x => x.Alert.Id).DefaultIfEmpty().Max() + 1,
                    AlertUid = NextAlertUid(),
                    Frequency = new AlertFrequency { Period = "event" }, Filter = new AuditAlertFilterDetail()
                };
                if (action == "add" && string.IsNullOrWhiteSpace(options.Name)) throw new ArgumentException("Alert name is required parameter.");
                if (!string.IsNullOrWhiteSpace(options.Name)) item.Name = options.Name;
                if (alerts.Any(x => x.Alert.Id != item.Id && string.Equals(x.Alert.Name, item.Name, StringComparison.OrdinalIgnoreCase)))
                    throw new ArgumentException($"Alert name \"{item.Name}\" is not unique.");
                if (!string.IsNullOrWhiteSpace(options.Frequency)) item.Frequency = ParseFrequency(options.Frequency);
                var requestedEvents = options.AuditEvents == null ? null : SplitValues(options.AuditEvents).ToArray();
                if (requestedEvents?.Length > 0)
                {
                    var known = (await auth.GetAvailableEvents()).ToArray();
                    item.Filter ??= new AuditAlertFilterDetail();
                    item.Filter.Events = requestedEvents.Select(value =>
                    {
                        var match = known.FirstOrDefault(x => x.Name.Equals(value, StringComparison.OrdinalIgnoreCase));
                        if (match != null) return match.Id;
                        if (int.TryParse(value, out var id) && known.Any(x => x.Id == id)) return id;
                        throw new ArgumentException($"Audit event {value} not found.");
                    }).Distinct().ToArray();
                }
                if (options.Users != null)
                {
                    item.Filter ??= new AuditAlertFilterDetail();
                    item.Filter.UserIds = SplitValues(options.Users).Select(email =>
                    {
                        if (!context.EnterpriseData.TryGetUserByEmail(email, out var user))
                            throw new ArgumentException($"Username \"{email}\" is unknown.");
                        return (long)user.UserId;
                    }).Distinct().ToArray();
                }
                if (options.RecordUids != null)
                {
                    item.Filter ??= new AuditAlertFilterDetail();
                    item.Filter.RecordUids = SplitValues(options.RecordUids)
                        .Select(uid => new IdSelectedEntry { Id = uid, Selected = true }).ToArray();
                }
                if (options.SharedFolderUids != null)
                {
                    item.Filter ??= new AuditAlertFilterDetail();
                    item.Filter.SharedFolderUids = SplitValues(options.SharedFolderUids)
                        .Select(uid => new IdSelectedEntry { Id = uid, Selected = true }).ToArray();
                }
                await auth.SaveAuditAlertAsync(item);
                if (options.Active != null) await auth.SetAuditAlertEnabledAsync(item.Id, ParseActive(options.Active));
                alerts = await auth.GetAuditAlertsAsync();
                action = "view";
                options.Target = item.Id.ToString();
            }
            else if (action == "delete" || action == "enable" || action == "disable")
            {
                if (options.All && !string.IsNullOrWhiteSpace(options.Target))
                    throw new ArgumentException("Cannot specify both alert target and --all flag.");
                if (options.All && (options.From.HasValue || options.To.HasValue))
                    throw new ArgumentException("Cannot combine --all with an alert ID range.");
                IReadOnlyList<AuditAlertReportRow> selected;
                if (action == "delete" && (options.From.HasValue || options.To.HasValue))
                {
                    if (!options.From.HasValue || !options.To.HasValue)
                        throw new ArgumentException("Both --from and --to are required for range deletion.");
                    if (options.From <= 0 || options.To <= options.From)
                        throw new ArgumentException("The deletion range requires positive IDs with --from less than --to.");
                    selected = alerts.Where(x => x.Alert.Id >= options.From && x.Alert.Id <= options.To).ToArray();
                }
                else selected = options.All ? alerts : new[] { Find(options.Target) };
                if (selected.Count == 0)
                {
                    Console.WriteLine("No alerts found.");
                    return;
                }
                if (action == "delete" && !options.Force)
                {
                    Console.Write($"Delete {selected.Count} audit alert(s)? (y/n): ");
                    var answer = (await Program.GetInputManager().ReadLine())?.Trim();
                    if (!string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine("Deletion cancelled by user.");
                        return;
                    }
                }
                foreach (var item in selected)
                {
                    if (action == "delete") await auth.DeleteAuditAlertAsync(item.Alert.Id);
                    else await auth.SetAuditAlertEnabledAsync(item.Alert.Id, action == "enable");
                }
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
                var recipients = item.Recipients?.ToList() ?? new List<AlertRecipient>();
                var subAction = (options.RecipientAction ?? "").ToLowerInvariant();
                if (options.Recipient == "*" && (subAction == "enable" || subAction == "disable"))
                {
                    item.SendToOriginator = subAction == "enable";
                    await auth.SaveAuditAlertAsync(item);
                    alerts = await auth.GetAuditAlertsAsync();
                    action = "view";
                }
                else
                {
                var recipientMatches = recipients.Where(x => x.Id.ToString() == options.Recipient ||
                    string.Equals(x.Name, options.Recipient, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (subAction != "add" && recipientMatches.Length > 1)
                    throw new ArgumentException($"There are {recipientMatches.Length} recipients with name \"{options.Recipient}\". Use recipient ID.");
                var recipient = recipientMatches.FirstOrDefault();
                if (subAction == "add")
                {
                    recipient = new AlertRecipient { Id = recipients.Select(x => x.Id).DefaultIfEmpty().Max() + 1 };
                    recipients.Add(recipient);
                }
                else if (recipient == null) throw new ArgumentException("Recipient ID/Name is required and must identify an existing recipient.");
                if (subAction == "delete") recipients.Remove(recipient);
                else if (subAction == "enable" || subAction == "disable") recipient.Disabled = subAction == "disable";
                else if (subAction == "add" || subAction == "edit")
                {
                    if (options.Name != null) recipient.Name = options.Name;
                    if (options.Email != null) recipient.Email = options.Email;
                    if (options.Phone != null)
                    {
                        var phone = options.Phone.Trim();
                        if (phone.StartsWith("+", StringComparison.Ordinal))
                        {
                            var digits = new string(phone.Skip(1).TakeWhile(char.IsDigit).ToArray());
                            recipient.PhoneCountry = int.TryParse(digits, out var country) ? country : 1;
                            phone = phone.Substring(digits.Length + 1).Trim();
                        }
                        else recipient.PhoneCountry = phone.Length == 0 ? null : 1;
                        recipient.Phone = phone;
                    }
                    if (options.Webhook != null)
                    {
                        if (options.Webhook.Length == 0) recipient.Webhook = null;
                        else
                        {
                            recipient.Webhook ??= new AlertWebhookInfo { Token = CryptoUtils.GenerateUid() };
                            recipient.Webhook.Url = options.Webhook;
                        }
                    }
                    if (options.HttpBody != null)
                    {
                        if (recipient.Webhook == null) throw new ArgumentException("--http-body requires a webhook.");
                        recipient.Webhook.Template = options.HttpBody.StartsWith("@", StringComparison.Ordinal)
                            ? File.ReadAllText(options.HttpBody.Substring(1)) : options.HttpBody;
                    }
                    if (options.CertErrors != null)
                    {
                        if (recipient.Webhook == null) throw new ArgumentException("--cert-errors requires a webhook.");
                        recipient.Webhook.AllowUnverifiedCertificate = options.CertErrors.ToLowerInvariant() switch
                        {
                            "ignore" => true, "enforce" => false,
                            _ => throw new ArgumentException("--cert-errors must be ignore or enforce.")
                        };
                    }
                    if (options.GenerateToken)
                    {
                        if (recipient.Webhook == null) throw new ArgumentException("--generate-token requires a webhook.");
                        recipient.Webhook.Token = CryptoUtils.GenerateUid();
                    }
                    if (string.IsNullOrWhiteSpace(recipient.Email) && string.IsNullOrWhiteSpace(recipient.Phone) && recipient.Webhook == null)
                        throw new ArgumentException("A recipient email, phone, or webhook is required.");
                }
                else throw new ArgumentException($"Unsupported recipient action: {options.RecipientAction}.");
                item.Recipients = recipients.ToArray();
                await auth.SaveAuditAlertAsync(item);
                alerts = await auth.GetAuditAlertsAsync();
                action = "view";
                }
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
                var userNames = context.EnterpriseData.Users.GroupBy(x => (long)x.UserId)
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
                        new object[] { "Frequency", FrequencyText(entry.Alert.Frequency) },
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
                        FrequencyText(x.Alert.Frequency), x.Context?.Counter, x.Context?.SentCounter,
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
                    FrequencyText(x.Alert.Frequency), x.Context?.Counter, x.Context?.SentCounter,
                    x.Context?.LastSent, x.Context?.Disabled != true }).ToList());
        }

        private static bool ParseActive(string value) => value.ToLowerInvariant() switch
        {
            "on" => true, "off" => false, _ => throw new ArgumentException("--active must be on or off.")
        };

        private static IEnumerable<string> SplitValues(IEnumerable<string> values) => values
            .SelectMany(value => value.Split(','))
            .Select(value => value.Trim())
            .Where(value => value.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase);

        private static int NextAlertUid()
        {
            using var random = RandomNumberGenerator.Create();
            var bytes = new byte[4];
            random.GetBytes(bytes);
            var value = BitConverter.ToInt32(bytes, 0) & int.MaxValue;
            return value == 0 ? 1 : value;
        }

        private static AlertFrequency ParseFrequency(string value)
        {
            var parts = value.Split(':');
            if (parts.Length > 2) throw new ArgumentException("Invalid alert frequency.");
            var period = parts[parts.Length - 1].ToLowerInvariant();
            period = period switch
            {
                "e" or "event" => "event", "m" or "minute" or "minutes" => "minutes",
                "h" or "hour" => "hour", "d" or "day" => "day",
                _ => throw new ArgumentException("Invalid alert frequency. Use event, minute, hour, or day.")
            };
            var count = parts.Length == 2 && int.TryParse(parts[0], out var parsed) ? parsed : 0;
            return new AlertFrequency { Period = period, Count = count > 0 ? count : period == "event" ? null : 1 };
        }

        private static string FrequencyText(AlertFrequency value) => value?.Period switch
        {
            "event" => value.Count.HasValue ? $"{value.Count} of Occurrences Triggered" : "Every Occurrence",
            "day" or "hour" or "minutes" => $"{value.Count ?? 1} {(value.Period == "minutes" ? "Minute" : char.ToUpperInvariant(value.Period[0]) + value.Period.Substring(1))}(s) from First Occurrence",
            _ => "Not supported"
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
