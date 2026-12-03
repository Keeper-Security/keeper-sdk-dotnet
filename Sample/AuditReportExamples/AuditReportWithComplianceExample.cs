using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Cli;
using KeeperSecurity.Commands;
using KeeperSecurity.Enterprise;
using KeeperSecurity.Enterprise.ReportingPlugin;
using KeeperSecurity.Utils;
using KeeperSecurity.Vault;
using Sample.Helpers;
// Same alias the SDK defines in GlobalUsings.cs (the key type differs per target framework).
#if NET8_0_OR_GREATER
using EcPrivateKey = System.Security.Cryptography.ECDiffieHellman;
#else
using EcPrivateKey = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
#endif

namespace Sample.AuditReportExamples
{
    /// <summary>
    /// Audit report that fetches compliance data and shows the default audit columns plus Record Title.
    /// </summary>
    /// <remarks>
    /// The raw audit API only returns <c>record_uid</c>, never the record title (records are end-to-end encrypted).
    /// Titles are resolved on the client:
    ///   1. from the local vault (always current), then
    ///   2. from the enterprise compliance data (for records that are not in the vault).
    /// The compliance fallback requires the compliance-report add-on and the "run_compliance_reports" privilege.
    /// </remarks>
    public static class AuditReportWithComplianceExample
    {
        private static readonly Regex ParameterRegex = new Regex(@"\${(\w+)}", RegexOptions.Compiled);

        /// <summary>
        /// Record-access events reported by default: open/copy of a record or its password, and record changes.
        /// Add or remove names as needed (see the audit event list from GetAvailableEvents).
        /// </summary>
        public static readonly string[] DefaultEventTypes =
        {
            "open_record",
            "copy_password",
            "record_add",
            "record_update",
            "record_password_change",
            "record_delete",
        };

        /// <param name="vault">Authenticated vault from Main; if null, authenticates.</param>
        /// <param name="limit">Maximum number of events to retrieve.</param>
        /// <param name="days">How many days back to report on.</param>
        /// <param name="onlyEventTypes">
        /// Report only these audit event types. null = <see cref="DefaultEventTypes"/>; an empty array = no filter (all events).
        /// Names not known to the server are skipped with a message.
        /// </param>
        public static async Task RunAuditReportWithCompliance(VaultOnline vault = null, int limit = 200, int days = 7,
            string[] onlyEventTypes = null)
        {
            vault = await AuthenticateAndGetVault.ResolveVaultAsync(vault);
            if (vault == null) return;

            try
            {
                if (!EnterpriseHelper.RequireEnterpriseAdmin(vault)) return;

                var enterpriseData = new EnterpriseData();
                var enterpriseLoader = new EnterpriseLoader(vault.Auth, new EnterpriseDataPlugin[] { enterpriseData });
                await enterpriseLoader.Load();

                var hasEnterpriseKey = enterpriseLoader.EcPrivateKey != null;
                var enterpriseKey = hasEnterpriseKey
                    ? CryptoUtils.LoadEcPrivateKey(enterpriseLoader.EcPrivateKey)
                    : null;
                if (!hasEnterpriseKey)
                {
                    Console.WriteLine("Enterprise EC key is not registered; compliance titles are unavailable (vault titles only).");
                }

                // Message templates for the "Message" column.
                var eventTypes = await vault.Auth.GetAvailableEvents();
                var eventByName = (eventTypes ?? Array.Empty<AuditEventType>())
                    .Where(e => !string.IsNullOrEmpty(e?.Name))
                    .GroupBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

                // Keep only the requested event types that the server actually knows about.
                var requested = onlyEventTypes ?? DefaultEventTypes;
                var selectedEvents = requested
                    .Where(name => !string.IsNullOrWhiteSpace(name) && eventByName.ContainsKey(name.Trim()))
                    .Select(name => eventByName[name.Trim()].Name)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var unknown = requested
                    .Where(name => !string.IsNullOrWhiteSpace(name) && !eventByName.ContainsKey(name.Trim()))
                    .ToList();
                if (unknown.Count > 0)
                {
                    Console.WriteLine($"Skipping unknown event types: {string.Join(", ", unknown)}");
                }
                if (requested.Length > 0 && selectedEvents.Count == 0)
                {
                    Console.WriteLine("None of the requested event types are available; nothing to report.");
                    return;
                }

                // Compliance data is fetched through the plugin (default in-memory storage, no SQLite).
                var plugin = new ReportingPlugin(enterpriseData, null, enterpriseKey);
                var config = new AuditReportConfig
                {
                    // Compliance data is used so titles of records outside the vault can be resolved.
                    // Resolves entry.RecordTitle: vault first, then compliance data.
                    MaxRecordDetails = true,
                    Vault = vault,
                    IncludeComplianceContext = hasEnterpriseKey,
                    StartDate = DateTime.UtcNow.AddDays(-Math.Max(1, days)),
                    EndDate = DateTime.UtcNow,
                    Limit = Math.Max(1, limit),
                    Order = "desc",
                    EventTypes = selectedEvents,
                };

                var report = await plugin.GenerateAuditReportAsync(vault.Auth, config);
                if (!string.IsNullOrEmpty(report.ErrorMessage))
                {
                    Console.WriteLine(report.ErrorMessage);
                    return;
                }

                if (report.Entries.Count == 0)
                {
                    Console.WriteLine("No audit events found.");
                    return;
                }

                Console.WriteLine($"======== Audit Report with Record Titles ({report.Entries.Count} events) ========");
                Console.WriteLine();

                // Default columns, plus Record Title.
                var tab = new Tabulate(9) { DumpRowNo = true, MaxColumnWidth = 100 };
                tab.AddHeader("Created", "Event Type", "Username", "IP Address", "Keeper Version",
                    "Geo Location", "Record UID", "Record Title", "Message");

                foreach (var entry in report.Entries)
                {
                    var details = entry.Details ?? new Dictionary<string, object>();
                    var keeperVersion = details.TryGetValue("keeper_version", out var kv) ? kv?.ToString() ?? "" : "";
                    var message = "";
                    if (eventByName.TryGetValue(entry.EventType ?? "", out var et) && !string.IsNullOrEmpty(et.SyslogMessage))
                    {
                        message = RenderMessage(et.SyslogMessage, entry.Username, details);
                    }

                    tab.AddRow(
                        entry.EventTime.ToString("O"),
                        entry.EventType,
                        entry.Username,
                        entry.IpAddress,
                        keeperVersion,
                        entry.GeoLocation,
                        entry.RecordUid,
                        entry.RecordTitle,
                        message);
                }

                tab.Dump();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
            }
        }

        private static string RenderMessage(string template, string username, IDictionary<string, object> details)
        {
            return ParameterRegex.Replace(template, m =>
            {
                var key = m.Groups[1].Value;
                if (string.Equals(key, "username", StringComparison.OrdinalIgnoreCase)) return username ?? "";
                return details.TryGetValue(key, out var v) && v != null ? v.ToString() : "";
            });
        }
    }
}
