using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Enterprise.AuditLogCommands;

namespace KeeperSecurity.Enterprise
{
    /// <summary>Selection and paging bounds for an incremental audit export.</summary>
    public sealed class AuditLogExportOptions
    {
        public long LastEventTime { get; set; }
        public int? Days { get; set; }
        public IReadOnlyCollection<string> SharedFolderUids { get; set; }
        public IReadOnlyCollection<long> NodeIds { get; set; }
        public int Limit { get; set; } = int.MaxValue;
    }

    /// <summary>One raw audit event, preserving its server fields for exporters.</summary>
    public sealed class AuditLogExportRow
    {
        public long Created { get; internal set; }
        public string EventType { get; internal set; }
        public string Username { get; internal set; }
        public string IpAddress { get; internal set; }
        public IReadOnlyDictionary<string, object> Fields { get; internal set; }
    }

    /// <summary>Rows and continuation time for an incremental audit export.</summary>
    public sealed class AuditLogExportResult
    {
        public IReadOnlyList<AuditLogExportRow> Rows { get; internal set; }
        public long LastEventTime { get; internal set; }
    }

    /// <summary>Read-only audit export queries. Target delivery remains with the caller.</summary>
    public static class AuditLogExportExtensions
    {
        public static async Task<AuditLogExportResult> GenerateAuditLogExportAsync(
            this IAuthentication auth, AuditLogExportOptions options = null)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            options ??= new AuditLogExportOptions();
            if (options.LastEventTime < 0) throw new ArgumentOutOfRangeException(nameof(options.LastEventTime));
            if (options.Days.HasValue && options.Days.Value <= 0)
                throw new ArgumentOutOfRangeException(nameof(options.Days));
            if (options.Limit <= 0) throw new ArgumentOutOfRangeException(nameof(options.Limit));
            var start = options.Days.HasValue
                ? DateTimeOffset.UtcNow.AddDays(-options.Days.Value).ToUnixTimeSeconds()
                : options.LastEventTime;
            var filter = new ReportFilter
            {
                SharedFolderUid = options.SharedFolderUids?.ToArray(),
                NodeId = options.NodeIds?.ToArray(),
                Created = new CreatedFilter { Min = start, ExcludeMin = options.LastEventTime > 0 }
            };
            var events = await auth.GetAuditReportRowsAsync(new GetAuditEventReportsCommand
            {
                ReportType = "raw", Order = "ascending", Filter = filter
            }, options.Limit, TimeZoneInfo.Utc);
            var rows = events.Where(item => item != null)
                .Select(item => new AuditLogExportRow
                {
                    Created = item.TryGetValue("created", out var created) &&
                        long.TryParse(created?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var stamp)
                        ? stamp : 0,
                    EventType = item.TryGetValue("audit_event_type", out var type) ? type?.ToString() : null,
                    Username = item.TryGetValue("username", out var user) ? user?.ToString() : null,
                    IpAddress = item.TryGetValue("ip_address", out var ip) ? ip?.ToString() : null,
                    Fields = item
                }).OrderBy(item => item.Created).ToArray();
            return new AuditLogExportResult
            {
                Rows = rows,
                LastEventTime = rows.Length == 0 ? options.LastEventTime : Math.Max(options.LastEventTime,
                    rows[rows.Length - 1].Created)
            };
        }
    }
}
