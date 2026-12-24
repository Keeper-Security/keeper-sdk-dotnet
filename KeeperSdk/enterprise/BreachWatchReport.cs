using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace KeeperSecurity.Enterprise
{
    /// <summary>Selection for an enterprise BreachWatch report.</summary>
    public sealed class BreachWatchReportOptions
    {
        public IReadOnlyCollection<long> NodeIds { get; set; }
        public bool ShowUpdated { get; set; }
        public bool Save { get; set; } = true;
        public bool AttemptFix { get; set; }
    }

    /// <summary>One enterprise user's BreachWatch totals.</summary>
    public sealed class BreachWatchReportRow
    {
        public string Email { get; set; }
        public string Name { get; set; }
        public string SyncPending { get; set; }
        public int AtRisk { get; set; }
        public int Passed { get; set; }
        public int Ignored { get; set; }
    }

    /// <summary>Read-only BreachWatch report data and any security data sync outcome.</summary>
    public sealed class BreachWatchReportResult
    {
        public IReadOnlyList<BreachWatchReportRow> Rows { get; internal set; }
        public SecurityAuditReportResult SecurityData { get; internal set; }
    }

    public static class BreachWatchReportExtensions
    {
        /// <summary>Get BreachWatch totals using the same enterprise security data as the security audit report.</summary>
        public static async Task<BreachWatchReportResult> GenerateBreachWatchReportAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, BreachWatchReportOptions options = null)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (data == null) throw new ArgumentNullException(nameof(data));
            options ??= new BreachWatchReportOptions();
            var report = await enterprise.GetSecurityAuditReportAsync(data, new SecurityAuditReportRequest
            {
                NodeIds = options.NodeIds,
                ShowUpdated = options.ShowUpdated || options.Save,
                Save = options.Save,
                AttemptFix = options.AttemptFix
            }).ConfigureAwait(false);
            if (options.Save) await enterprise.SyncSecurityDataAsync(report).ConfigureAwait(false);
            return new BreachWatchReportResult
            {
                Rows = report.Rows.Select(row => new BreachWatchReportRow
                {
                    Email = row.Email, Name = row.Name, SyncPending = row.SyncPending,
                    AtRisk = row.AtRisk, Passed = row.Passed, Ignored = row.Ignored
                }).ToArray(),
                SecurityData = report
            };
        }
    }
}
