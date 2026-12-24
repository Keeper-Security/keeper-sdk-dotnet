using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Enterprise.AuditLogCommands;

namespace KeeperSecurity.Enterprise
{
    /// <summary>Selection for audit alert settings and optional history.</summary>
    public sealed class AuditAlertReportOptions
    {
        public int? AlertUid { get; set; }
        public bool IncludeHistory { get; set; }
    }

    /// <summary>Typed settings and history rows returned for audit alerts.</summary>
    public sealed class AuditAlertReportResult
    {
        public IReadOnlyList<AuditAlertReportRow> Alerts { get; internal set; }
        public IReadOnlyList<AuditAlertHistoryRow> History { get; internal set; }
    }
    /// <summary>An audit alert with its current counters and enabled state.</summary>
    public sealed class AuditAlertReportRow
    {
        public AuditAlertFilterEntry Alert { get; set; }
        public AuditAlertContextEntry Context { get; set; }
    }

    /// <summary>A notification sent for an audit alert.</summary>
    public sealed class AuditAlertHistoryRow
    {
        public object AlertSentAt { get; set; }
        public int Occurrences { get; set; }
    }

    /// <summary>Enterprise audit alert configuration and history operations.</summary>
    public static class AuditAlertExtensions
    {
        /// <summary>Load alert definitions, contexts, and report filters used by alert editors.</summary>
        public static async Task<GetEnterpriseSettingResponse> GetAuditAlertSettingsAsync(this IAuthentication auth)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            var response = await auth.ExecuteAuthCommand<GetEnterpriseSettingCommand, GetEnterpriseSettingResponse>(
                new GetEnterpriseSettingCommand { Include = new[] { "AuditAlertContext", "AuditAlertFilter", "AuditReportFilter" } });
            AuditLogExtensions.EnsureAuditReportSuccess(response, "Audit alert settings request");
            return response;
        }

        /// <summary>Get all alerts or one alert and its notification history.</summary>
        public static async Task<AuditAlertReportResult> GenerateAuditAlertReportAsync(
            this IAuthentication auth, AuditAlertReportOptions options = null)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            options ??= new AuditAlertReportOptions();
            var alerts = await auth.GetAuditAlertsAsync();
            if (options.AlertUid.HasValue)
            {
                alerts = alerts.Where(x => x.Alert.Id == options.AlertUid.Value).ToArray();
                if (alerts.Count == 0) throw new ArgumentException($"Audit alert {options.AlertUid.Value} was not found.");
            }
            return new AuditAlertReportResult
            {
                Alerts = alerts,
                History = options.IncludeHistory && options.AlertUid.HasValue
                    ? await auth.GetAuditAlertHistoryAsync(options.AlertUid.Value)
                    : Array.Empty<AuditAlertHistoryRow>()
            };
        }

        /// <summary>Load audit alert definitions with their context state.</summary>
        public static async Task<IReadOnlyList<AuditAlertReportRow>> GetAuditAlertsAsync(this IAuthentication auth)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            var response = await auth.GetAuditAlertSettingsAsync();
            var contexts = (response.AuditAlertContext ?? Array.Empty<AuditAlertContextEntry>())
                .GroupBy(x => x.Id).ToDictionary(x => x.Key, x => x.First());
            return (response.AuditAlertFilter ?? Array.Empty<AuditAlertFilterEntry>())
                .Select(alert => new AuditAlertReportRow
                {
                    Alert = alert, Context = contexts.TryGetValue(alert.Id, out var context) ? context : null
                }).OrderBy(x => x.Alert.Id).ToArray();
        }

        /// <summary>Create or update an audit alert definition.</summary>
        public static async Task SaveAuditAlertAsync(this IAuthentication auth, AuditAlertFilterEntry alert)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (alert == null || string.IsNullOrWhiteSpace(alert.Name))
                throw new ArgumentException("An alert name is required.", nameof(alert));
            var response = await auth.ExecuteAuthCommand<PutAuditAlertFilterEnterpriseSettingCommand, KeeperSecurity.Commands.KeeperApiResponse>(
                new PutAuditAlertFilterEnterpriseSettingCommand { Settings = alert });
            AuditLogExtensions.EnsureAuditReportSuccess(response, "Audit alert save");
        }

        /// <summary>Remove one audit alert by ID.</summary>
        public static async Task DeleteAuditAlertAsync(this IAuthentication auth, int alertId)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (alertId <= 0) throw new ArgumentOutOfRangeException(nameof(alertId));
            var response = await auth.ExecuteAuthCommand<DeleteEnterpriseSettingCommand, KeeperSecurity.Commands.KeeperApiResponse>(
                new DeleteEnterpriseSettingCommand { Type = "AuditAlertFilter", Id = alertId });
            AuditLogExtensions.EnsureAuditReportSuccess(response, "Audit alert delete");
        }

        /// <summary>Enable or disable an audit alert.</summary>
        public static Task SetAuditAlertEnabledAsync(this IAuthentication auth, int alertId, bool enabled) =>
            auth.UpdateAuditAlertContextAsync(new AuditAlertContextPatch { Id = alertId, Disabled = !enabled });

        /// <summary>Reset an audit alert's trigger and sent counters.</summary>
        public static Task ResetAuditAlertCountsAsync(this IAuthentication auth, int alertId) =>
            auth.UpdateAuditAlertContextAsync(new AuditAlertContextPatch
            {
                Id = alertId, Counter = 0, SentCounter = 0, LastReset = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
            });

        /// <summary>Update an alert's counter or enabled state.</summary>
        public static async Task UpdateAuditAlertContextAsync(this IAuthentication auth, AuditAlertContextPatch patch)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (patch == null || patch.Id <= 0) throw new ArgumentException("A positive alert ID is required.", nameof(patch));
            var response = await auth.ExecuteAuthCommand<PutAuditAlertContextEnterpriseSettingCommand, KeeperSecurity.Commands.KeeperApiResponse>(
                new PutAuditAlertContextEnterpriseSettingCommand { Settings = patch });
            AuditLogExtensions.EnsureAuditReportSuccess(response, "Audit alert context update");
        }

        /// <summary>Get the last 100 sent-notification events for an alert.</summary>
        public static async Task<IReadOnlyList<AuditAlertHistoryRow>> GetAuditAlertHistoryAsync(this IAuthentication auth, int alertUid)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (alertUid <= 0) throw new ArgumentOutOfRangeException(nameof(alertUid));
            var response = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(
                new GetAuditEventReportsCommand
                {
                    ReportType = "raw", ReportFormat = "fields", Limit = 100,
                    Filter = new ReportFilter { EventTypes = new[] { "audit_alert_sent" }, ParentId = alertUid }
                });
            AuditLogExtensions.EnsureAuditReportSuccess(response, "Audit alert history");
            var result = new List<AuditAlertHistoryRow>();
            foreach (var row in response.Events ?? new List<Dictionary<string, object>>())
            {
                if (!row.TryGetValue("recipient", out var recipient)) continue;
                if (string.Equals(recipient?.ToString(), "throttled", StringComparison.OrdinalIgnoreCase))
                {
                    if (result.Count > 0) result[result.Count - 1].Occurrences++;
                }
                else result.Add(new AuditAlertHistoryRow
                {
                    AlertSentAt = row.TryGetValue("created", out var created) ? created : null,
                    Occurrences = 1
                });
            }
            return result;
        }
    }
}
