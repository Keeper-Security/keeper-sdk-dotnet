using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;
using KeeperSecurity.Enterprise.AuditLogCommands;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using KeeperSecurity.Vault;

namespace KeeperSecurity.Enterprise
{
    /// <summary>Options for raw or aggregated audit report queries.</summary>
    public sealed class AuditReportQueryRequest
    {
        public string ReportType { get; set; } = "raw";
        public string Order { get; set; } = "descending";
        public string[] Columns { get; set; }
        public string[] Aggregate { get; set; }
        public ReportFilter Filter { get; set; }
        public string Timezone { get; set; }
        public string ReportFormat { get; set; }
        public int Limit { get; set; } = 1000;
    }

    /// <summary>One server audit report row with its requested dimensions and aggregate values.</summary>
    public sealed class AuditReportQueryRow
    {
        public IReadOnlyDictionary<string, object> Fields { get; internal set; }
    }

    /// <summary>Paged audit report queries for raw and aggregated report types.</summary>
    public static class AuditReportQueryExtensions
    {
        /// <summary>Query a raw or grouped report, paging across the requested time range.</summary>
        public static async Task<IReadOnlyList<AuditReportQueryRow>> GenerateAuditReportQueryAsync(
            this IAuthentication auth, AuditReportQueryRequest options)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (options == null) throw new ArgumentNullException(nameof(options));
            if (options.Limit == 0 || options.Limit < -1)
                throw new ArgumentOutOfRangeException(nameof(options.Limit), "Limit must be positive or -1 for all rows.");
            var type = (options.ReportType ?? "raw").ToLowerInvariant();
            if (!new[] { "raw", "span", "hour", "day", "week", "month" }.Contains(type))
                throw new ArgumentException("Unsupported audit report type.", nameof(options));
            var timezone = string.IsNullOrWhiteSpace(options.Timezone) ? TimeZoneInfo.Utc
                : TimeZoneInfo.FindSystemTimeZoneById(options.Timezone);
            var command = new GetAuditEventReportsCommand
            {
                ReportType = type, Order = options.Order ?? "descending",
                Columns = options.Columns, Aggregate = options.Aggregate, Filter = options.Filter,
                Timezone = options.Timezone, ReportFormat = options.ReportFormat
            };
            var rows = await auth.GetAuditReportRowsAsync(command,
                options.Limit == -1 ? int.MaxValue : options.Limit, timezone);
            return rows.Select(x => new AuditReportQueryRow { Fields = x }).ToArray();
        }

        /// <summary>Fetch audit dimension values such as event types and record UIDs.</summary>
        public static async Task<ReportDimensions> GetAuditReportDimensionsAsync(this IAuthentication auth, params string[] columns)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            var response = await auth.ExecuteAuthCommand<GetAuditEventDimensionsCommand, GetAuditEventDimensionsResponse>(
                new GetAuditEventDimensionsCommand { Columns = columns?.Length > 0 ? columns : new[] { "audit_event_type" } });
            AuditLogExtensions.EnsureAuditReportSuccess(response, "Audit dimensions request");
            return response.Dimensions;
        }

        private static CreatedFilter ResolvePredefinedCreatedFilter(string value, TimeZoneInfo timeZone)
        {
            if (string.IsNullOrWhiteSpace(value))
                return null;

            var zone = timeZone ?? TimeZoneInfo.Utc;
            var now = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, zone);
            var today = DateTime.SpecifyKind(now.Date, DateTimeKind.Unspecified);
            DateTime start;
            DateTime end;
            switch (value.Trim().ToLowerInvariant())
            {
                case "today":
                    start = today;
                    end = today.AddDays(1);
                    break;
                case "yesterday":
                    start = today.AddDays(-1);
                    end = today;
                    break;
                case "last_7_days":
                    start = today.AddDays(-6);
                    end = today.AddDays(1);
                    break;
                case "last_30_days":
                    start = today.AddDays(-29);
                    end = today.AddDays(1);
                    break;
                case "month_to_date":
                    start = new DateTime(today.Year, today.Month, 1);
                    end = today.AddDays(1);
                    break;
                case "last_month":
                    end = new DateTime(today.Year, today.Month, 1);
                    start = end.AddMonths(-1);
                    break;
                case "year_to_date":
                    start = new DateTime(today.Year, 1, 1);
                    end = today.AddDays(1);
                    break;
                case "last_year":
                    start = new DateTime(today.Year - 1, 1, 1);
                    end = new DateTime(today.Year, 1, 1);
                    break;
                default:
                    return null;
            }

            return new CreatedFilter
            {
                Min = new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(start, zone)).ToUnixTimeSeconds(),
                Max = new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(end, zone)).ToUnixTimeSeconds(),
                ExcludeMin = false,
                ExcludeMax = true
            };
        }

        private static CreatedFilter CloneCreatedFilter(CreatedFilter source)
        {
            return source == null
                ? null
                : new CreatedFilter
                {
                    Min = source.Min,
                    Max = source.Max,
                    ExcludeMin = source.ExcludeMin,
                    ExcludeMax = source.ExcludeMax
                };
        }

        private static ReportFilter CloneReportFilter(ReportFilter source, CreatedFilter created)
        {
            if (source == null)
                return new ReportFilter { Created = created };
            return new ReportFilter
            {
                EventTypesValue = source.EventTypesValue,
                UsernameValue = source.UsernameValue,
                ToUsername = source.ToUsername,
                RecordUidValue = source.RecordUidValue,
                SharedFolderUidValue = source.SharedFolderUidValue,
                NodeId = source.NodeId,
                IpAddressValue = source.IpAddressValue,
                GeoLocation = source.GeoLocation,
                DeviceType = source.DeviceType,
                KeeperVersion = source.KeeperVersion,
                ParentId = source.ParentId,
                Created = created
            };
        }

        public static async Task<List<Dictionary<string, object>>> GetAuditReportRowsAsync(
            this IAuthentication auth,
            GetAuditEventReportsCommand request,
            int requestedLimit,
            TimeZoneInfo timeZone)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (request == null) throw new ArgumentNullException(nameof(request));
            if (requestedLimit <= 0) throw new ArgumentOutOfRangeException(nameof(requestedLimit));
            var isRaw = string.Equals(request.ReportType, "raw", StringComparison.OrdinalIgnoreCase);
            var pageSize = isRaw ? 1000 : 2000;
            if (requestedLimit <= pageSize)
            {
                var singlePage = new GetAuditEventReportsCommand
                {
                    ReportType = request.ReportType, Order = request.Order, Limit = requestedLimit,
                    Filter = request.Filter, Columns = request.Columns, Aggregate = request.Aggregate,
                    ReportFormat = request.ReportFormat, Timezone = request.Timezone
                };
                var response = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(singlePage);
                AuditLogExtensions.EnsureAuditReportSuccess(response, "Audit report request");
                return response.Events ?? new List<Dictionary<string, object>>();
            }

            var originalCreated = request.Filter?.Created;
            var range = originalCreated as CreatedFilter ??
                ResolvePredefinedCreatedFilter(originalCreated as string, timeZone);
            if (range == null)
            {
                range = new CreatedFilter
                {
                    Min = 0,
                    Max = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    ExcludeMin = false,
                    ExcludeMax = false
                };
            }
            else
            {
                range = CloneCreatedFilter(range);
                range.Min ??= 0;
                range.Max ??= DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            }

            if (isRaw)
            {
                var rows = new List<Dictionary<string, object>>();
                var seenIds = new HashSet<string>(StringComparer.Ordinal);
                var ascending = string.Equals(request.Order, "ascending", StringComparison.OrdinalIgnoreCase);
                var cursor = ascending ? range.Min.Value : range.Max.Value;
                while (rows.Count < requestedLimit)
                {
                    var pageCreated = CloneCreatedFilter(range);
                    if (ascending)
                    {
                        pageCreated.Min = cursor;
                        pageCreated.ExcludeMin = rows.Count > 0 ? false : range.ExcludeMin;
                    }
                    else
                    {
                        pageCreated.Max = cursor;
                        pageCreated.ExcludeMax = rows.Count > 0 ? false : range.ExcludeMax;
                    }

                    var pageRequest = new GetAuditEventReportsCommand
                    {
                        ReportType = request.ReportType,
                        Order = request.Order,
                        Limit = Math.Min(pageSize, requestedLimit - rows.Count),
                        Filter = CloneReportFilter(request.Filter, pageCreated),
                        Columns = request.Columns,
                        Aggregate = request.Aggregate,
                        ReportFormat = request.ReportFormat,
                        Timezone = request.Timezone
                    };
                    var page = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(pageRequest);
                    AuditLogExtensions.EnsureAuditReportSuccess(page, "Audit report request");
                    var pageRows = page.Events ?? new List<Dictionary<string, object>>();
                    var added = 0;
                    foreach (var row in pageRows)
                    {
                        var id = row != null && row.TryGetValue("id", out var idValue) && idValue != null
                            ? idValue.ToString()
                            : string.Join("|", (row ?? new Dictionary<string, object>())
                                .OrderBy(pair => pair.Key, StringComparer.Ordinal)
                                .Select(pair => $"{pair.Key}={pair.Value}"));
                        if (seenIds.Add(id))
                        {
                            rows.Add(row);
                            added++;
                        }
                    }

                    if (pageRows.Count < pageRequest.Limit || rows.Count >= requestedLimit)
                        break;
                    if (added == 0)
                        throw new InvalidOperationException("Audit report pagination could not advance past events sharing the same timestamp.");

                    var timestamps = pageRows
                        .Where(row => row != null && row.TryGetValue("created", out var created) &&
                                      long.TryParse(created?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
                        .Select(row => long.Parse(row["created"].ToString(), CultureInfo.InvariantCulture))
                        .ToArray();
                    if (timestamps.Length == 0)
                        throw new InvalidOperationException("Audit report pagination cannot continue because the response has no event timestamps.");
                    cursor = ascending ? timestamps.Max() : timestamps.Min();
                }
                return rows.Take(requestedLimit).ToList();
            }

            var reportRows = new List<Dictionary<string, object>>();
            var min = range.Min.Value;
            var max = range.Max.Value;
            async Task FetchRange(long rangeMin, long rangeMax, bool excludeMin, bool excludeMax, int depth)
            {
                var pageRequest = new GetAuditEventReportsCommand
                {
                    ReportType = request.ReportType,
                    Order = request.Order,
                    Limit = pageSize,
                    Filter = CloneReportFilter(request.Filter, new CreatedFilter
                    {
                        Min = rangeMin,
                        Max = rangeMax,
                        ExcludeMin = excludeMin,
                        ExcludeMax = excludeMax
                    }),
                    Columns = request.Columns,
                    Aggregate = request.Aggregate,
                    ReportFormat = request.ReportFormat,
                    Timezone = request.Timezone
                };
                var page = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(pageRequest);
                AuditLogExtensions.EnsureAuditReportSuccess(page, "Audit report request");
                var pageRows = page.Events ?? new List<Dictionary<string, object>>();
                if (pageRows.Count < pageSize)
                {
                    reportRows.AddRange(pageRows);
                    return;
                }
                if (depth >= 40 || rangeMax - rangeMin <= 1)
                    throw new InvalidOperationException("Aggregated audit report pagination reached a time interval that is still larger than the API page limit.");

                var midpoint = rangeMin + (rangeMax - rangeMin) / 2;
                await FetchRange(rangeMin, midpoint, excludeMin, true, depth + 1);
                await FetchRange(midpoint, rangeMax, false, excludeMax, depth + 1);
            }
            await FetchRange(min, max, range.ExcludeMin, range.ExcludeMax, 0);

            var aggregateColumns = new HashSet<string>(
                (request.Aggregate ?? new[] { "occurrences" }).Concat(new[] { "occurrences" }),
                StringComparer.OrdinalIgnoreCase);
            var merged = new Dictionary<string, Dictionary<string, object>>(StringComparer.Ordinal);
            foreach (var row in reportRows)
            {
                var groupingValues = row
                    .Where(pair => !aggregateColumns.Contains(pair.Key))
                    .OrderBy(pair => pair.Key, StringComparer.Ordinal)
                    .ToDictionary(pair => pair.Key, pair => pair.Value);
                var key = string.Join("|", groupingValues.Select(pair => $"{pair.Key}={pair.Value}"));
                if (!merged.TryGetValue(key, out var existing))
                {
                    existing = new Dictionary<string, object>(row, StringComparer.OrdinalIgnoreCase);
                    merged[key] = existing;
                    continue;
                }

                foreach (var aggregate in aggregateColumns)
                {
                    if (!row.TryGetValue(aggregate, out var newValue) || newValue == null)
                        continue;
                    if (!existing.TryGetValue(aggregate, out var oldValue) || oldValue == null)
                    {
                        existing[aggregate] = newValue;
                        continue;
                    }
                    if (!long.TryParse(oldValue.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var oldNumber) ||
                        !long.TryParse(newValue.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var newNumber))
                        continue;
                    existing[aggregate] = string.Equals(aggregate, "first_created", StringComparison.OrdinalIgnoreCase)
                        ? Math.Min(oldNumber, newNumber)
                        : string.Equals(aggregate, "last_created", StringComparison.OrdinalIgnoreCase)
                            ? Math.Max(oldNumber, newNumber)
                            : oldNumber + newNumber;
                }
            }
            var mergedRows = merged.Values.ToList();
            var sortColumn = request.Aggregate?.FirstOrDefault() ?? request.Columns?.FirstOrDefault();
            if (!string.IsNullOrEmpty(sortColumn))
            {
                var descending = !string.Equals(request.Order, "ascending", StringComparison.OrdinalIgnoreCase);
                mergedRows.Sort((left, right) =>
                {
                    left.TryGetValue(sortColumn, out var leftValue);
                    right.TryGetValue(sortColumn, out var rightValue);
                    var comparison = 0;
                    if (decimal.TryParse(leftValue?.ToString(), NumberStyles.Number, CultureInfo.InvariantCulture, out var leftNumber) &&
                        decimal.TryParse(rightValue?.ToString(), NumberStyles.Number, CultureInfo.InvariantCulture, out var rightNumber))
                    {
                        comparison = leftNumber.CompareTo(rightNumber);
                    }
                    else
                    {
                        comparison = string.Compare(
                            leftValue?.ToString(),
                            rightValue?.ToString(),
                            StringComparison.OrdinalIgnoreCase);
                    }
                    return descending ? -comparison : comparison;
                });
            }
            return mergedRows.Take(requestedLimit).ToList();
        }

    }
}

namespace KeeperSecurity.Enterprise
{
    /// <summary>Target settings and state for an incremental audit-log export.</summary>
    public sealed class AuditLogDeliveryOptions
    {
        public string Target { get; set; }
        public string Record { get; set; }
        public bool CreateRecord { get; set; }
        public string RecordTitle { get; set; }
        public string FolderUid { get; set; }
        public string FilePath { get; set; }
        public string Url { get; set; }
        public string Token { get; set; }
        public string SyslogHost { get; set; }
        public int SyslogPort { get; set; }
        public string SyslogProtocol { get; set; } = "tcp";
        public bool UseSsl { get; set; }
        public bool OctetCounting { get; set; }
        public string WorkspaceId { get; set; }
        public string WorkspaceKey { get; set; }
        public string EnterpriseName { get; set; }
        public IReadOnlyCollection<string> SharedFolderUids { get; set; }
        public IReadOnlyCollection<long> NodeIds { get; set; }
        public int? Days { get; set; }
        public long? LastEventTime { get; set; }
        public bool Anonymize { get; set; }
        public bool IgnoreCertificateErrors { get; set; }
        public int Limit { get; set; } = int.MaxValue;
    }

    /// <summary>Settings resolved from an optional Keeper export-state record.</summary>
    public sealed class AuditLogResolvedSettings
    {
        public bool RecordFound { get; internal set; }
        public string DefaultRecordTitle { get; internal set; }
        public AuditLogDeliveryOptions Options { get; internal set; }
    }

    /// <summary>Count and continuation state of a completed export.</summary>
    public sealed class AuditLogDeliveryResult
    {
        public int ExportedCount { get; internal set; }
        public long LastEventTime { get; internal set; }
        public string RecordUid { get; internal set; }
    }

    /// <summary>Audit-log delivery and persisted export state.</summary>
    public static class AuditLogDeliveryExtensions
    {
        private static readonly string[] Targets = { "splunk", "sumo", "syslog", "syslog-port", "azure-la", "json" };

        public static AuditLogResolvedSettings ResolveAuditLogSettings(this VaultOnline vault, AuditLogDeliveryOptions options)
        {
            if (options == null) throw new ArgumentNullException(nameof(options));
            ValidateTarget(options.Target);
            var title = DefaultTitle(options.Target);
            var state = FindStateRecord(vault, options.Record ?? title);
            var resolved = Copy(options);
            if (state != null)
            {
                resolved.FilePath ??= GetField(state, "login");
                resolved.Url ??= GetField(state, "url");
                resolved.Token ??= GetField(state, "password");
                resolved.WorkspaceId ??= GetField(state, "login");
                resolved.WorkspaceKey ??= GetField(state, "password");
                if (resolved.SharedFolderUids == null)
                    resolved.SharedFolderUids = Split(GetField(state, "shared_folder_uids"));
                if (resolved.NodeIds == null)
                    resolved.NodeIds = Split(GetField(state, "node_ids"))
                        .Select(x => long.TryParse(x, out var value) ? value : 0).Where(x => x > 0).ToArray();
                if (!resolved.Days.HasValue && !resolved.LastEventTime.HasValue &&
                    long.TryParse(GetField(state, "last_event_time"), out var stamp))
                    resolved.LastEventTime = stamp;
                if (options.Target == "syslog-port" && Uri.TryCreate(resolved.Url, UriKind.Absolute, out var endpoint))
                {
                    resolved.SyslogHost ??= endpoint.Host;
                    if (resolved.SyslogPort <= 0) resolved.SyslogPort = endpoint.Port;
                    if (endpoint.Scheme == "syslogu") resolved.SyslogProtocol = "udp";
                    if (endpoint.Scheme == "syslogs") resolved.UseSsl = true;
                    if (!resolved.OctetCounting)
                        resolved.OctetCounting = GetField(state, "is_octet_counting") == "1";
                }
            }
            return new AuditLogResolvedSettings { RecordFound = state != null,
                DefaultRecordTitle = title, Options = resolved };
        }

        public static async Task<AuditLogDeliveryResult> RunAuditLogExportAsync(this IAuthentication auth,
            EnterpriseData enterprise, VaultOnline vault, AuditLogDeliveryOptions options)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (options == null) throw new ArgumentNullException(nameof(options));
            ValidateTarget(options.Target);
            await auth.ValidateAuditReportAccess();
            var resolved = vault == null ? Copy(options) : vault.ResolveAuditLogSettings(options).Options;
            ValidateSettings(resolved);
            var state = FindStateRecord(vault, options.Record ?? DefaultTitle(options.Target));
            if (options.Record != null && state == null && !options.CreateRecord)
                throw new ArgumentException($"Audit export state record '{options.Record}' was not found.", nameof(options));
            if (options.CreateRecord && state == null)
            {
                if (vault == null) throw new ArgumentException("A vault is required to create an export-state record.", nameof(vault));
                state = new PasswordRecord { Title = options.RecordTitle ?? options.Record ?? DefaultTitle(options.Target) };
                state = await vault.CreateRecord(state, options.FolderUid);
            }
            if (state != null)
            {
                switch (resolved.Target)
                {
                    case "json": case "syslog": SetField(state, "login", resolved.FilePath); break;
                    case "splunk": SetField(state, "url", NormalizeSplunkUrl(resolved.Url));
                        SetField(state, "password", resolved.Token); break;
                    case "sumo": SetField(state, "url", resolved.Url); break;
                    case "azure-la": SetField(state, "login", resolved.WorkspaceId);
                        SetField(state, "password", resolved.WorkspaceKey); break;
                    case "syslog-port":
                        var scheme = resolved.SyslogProtocol == "udp" ? "syslogu" : resolved.UseSsl ? "syslogs" : "syslog";
                        SetField(state, "url", $"{scheme}://{resolved.SyslogHost}:{resolved.SyslogPort}");
                        SetField(state, "is_octet_counting", resolved.OctetCounting ? "1" : "0"); break;
                }
                if (options.SharedFolderUids != null)
                    SetField(state, "shared_folder_uids", string.Join(", ", options.SharedFolderUids));
                if (options.NodeIds != null)
                    SetField(state, "node_ids", string.Join(", ", options.NodeIds));
                await vault.UpdateRecord(state);
            }

            var report = await auth.GenerateAuditLogExportAsync(new AuditLogExportOptions
            {
                LastEventTime = resolved.LastEventTime ?? 0, Days = resolved.Days,
                SharedFolderUids = resolved.SharedFolderUids, NodeIds = resolved.NodeIds, Limit = resolved.Limit
            });
            var userIds = options.Anonymize
                ? (enterprise?.Users ?? throw new ArgumentException("Enterprise users are required for anonymization.", nameof(enterprise)))
                    .Where(x => !string.IsNullOrWhiteSpace(x.Email))
                    .GroupBy(x => x.Email, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(x => x.Key, x => x.First().Id.ToString(), StringComparer.OrdinalIgnoreCase)
                : null;
            var needsTemplates = resolved.Target == "sumo" || resolved.Target == "syslog" ||
                resolved.Target == "syslog-port";
            var templates = needsTemplates
                ? (await auth.GetAvailableEvents() ?? Array.Empty<AuditEventType>())
                    .Where(x => !string.IsNullOrEmpty(x.Name))
                    .GroupBy(x => x.Name, StringComparer.Ordinal)
                    .ToDictionary(x => x.Key, x => x.First().SyslogMessage ?? "", StringComparer.Ordinal)
                : new Dictionary<string, string>(StringComparer.Ordinal);
            var last = resolved.LastEventTime ?? 0;
            var exported = 0;
            var jsonEvents = resolved.Target == "json" ? new List<object>() : null;
            var chunkSize = resolved.Target == "sumo" || resolved.Target == "azure-la" ? 250 : 1000;
            using var client = CreateHttpClient(resolved);
            for (var offset = 0; offset < report.Rows.Count; offset += chunkSize)
            {
                var chunk = report.Rows.Skip(offset).Take(chunkSize).ToArray();
                var payload = chunk.Select(x => ConvertEvent(x, resolved.Target, userIds, templates,
                    resolved.EnterpriseName ?? "")).ToArray();
                await DeliverAsync(client, resolved, payload, jsonEvents);
                exported += chunk.Length;
                last = Math.Max(last, chunk[chunk.Length - 1].Created);
                if (state != null && jsonEvents == null)
                {
                    SetField(state, "last_event_time", last.ToString(CultureInfo.InvariantCulture));
                    await vault.UpdateRecord(state);
                }
            }
            if (jsonEvents != null)
            {
                var path = ValidPath(resolved.FilePath);
                using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
                await JsonSerializer.SerializeAsync(stream, jsonEvents);
                await stream.FlushAsync();
                if (state != null && exported > 0)
                {
                    SetField(state, "last_event_time", last.ToString(CultureInfo.InvariantCulture));
                    await vault.UpdateRecord(state);
                }
            }
            return new AuditLogDeliveryResult { ExportedCount = exported, LastEventTime = last, RecordUid = state?.Uid };
        }

        private static AuditLogDeliveryOptions Copy(AuditLogDeliveryOptions source) => new AuditLogDeliveryOptions
        {
            Target = source.Target, Record = source.Record, CreateRecord = source.CreateRecord,
            RecordTitle = source.RecordTitle, FolderUid = source.FolderUid,
            FilePath = source.FilePath, Url = source.Url, Token = source.Token,
            SyslogHost = source.SyslogHost, SyslogPort = source.SyslogPort,
            SyslogProtocol = source.SyslogProtocol, UseSsl = source.UseSsl,
            OctetCounting = source.OctetCounting, WorkspaceId = source.WorkspaceId,
            WorkspaceKey = source.WorkspaceKey, EnterpriseName = source.EnterpriseName,
            SharedFolderUids = source.SharedFolderUids,
            NodeIds = source.NodeIds, Days = source.Days, LastEventTime = source.LastEventTime,
            Anonymize = source.Anonymize, IgnoreCertificateErrors = source.IgnoreCertificateErrors,
            Limit = source.Limit
        };

        private static void ValidateTarget(string target)
        {
            if (!Targets.Contains(target, StringComparer.Ordinal))
                throw new ArgumentException("Target must be splunk, sumo, syslog, syslog-port, azure-la, or json.", nameof(target));
        }

        private static void ValidateSettings(AuditLogDeliveryOptions settings)
        {
            if (settings.Days.HasValue && settings.Days.Value <= 0)
                throw new ArgumentOutOfRangeException(nameof(settings.Days));
            if (settings.SyslogProtocol != "tcp" && settings.SyslogProtocol != "udp")
                throw new ArgumentException("Syslog protocol must be tcp or udp.");
            switch (settings.Target)
            {
                case "json": case "syslog": ValidPath(settings.FilePath); break;
                case "splunk": ValidateHttps(NormalizeSplunkUrl(settings.Url));
                    if (string.IsNullOrWhiteSpace(settings.Token)) throw new ArgumentException("Splunk token is required."); break;
                case "sumo": ValidateHttps(settings.Url); break;
                case "azure-la":
                    if (string.IsNullOrWhiteSpace(settings.WorkspaceId) || string.IsNullOrWhiteSpace(settings.WorkspaceKey))
                        throw new ArgumentException("Azure workspace ID and key are required.");
                    if (!settings.WorkspaceId.All(x => char.IsLetterOrDigit(x) || x == '-'))
                        throw new ArgumentException("Azure workspace ID is invalid.");
                    Convert.FromBase64String(settings.WorkspaceKey); break;
                case "syslog-port":
                    if (string.IsNullOrWhiteSpace(settings.SyslogHost) || settings.SyslogHost.Contains("/") ||
                        settings.SyslogHost.Contains("\\") || settings.SyslogPort < 1 || settings.SyslogPort > 65535)
                        throw new ArgumentException("A valid syslog host and port are required."); break;
            }
        }

        private static string ValidPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException("A target file path is required.");
            var full = Path.GetFullPath(path);
            if (!Directory.Exists(Path.GetDirectoryName(full)))
                throw new DirectoryNotFoundException("Audit export output directory does not exist.");
            return full;
        }

        private static Uri ValidateHttps(string url)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                throw new ArgumentException("HTTP export targets require an HTTPS URL.");
            return uri;
        }

        private static string NormalizeSplunkUrl(string url)
        {
            if (string.IsNullOrWhiteSpace(url)) return url;
            var value = url.Contains("://") ? url : "https://" + url;
            return value.TrimEnd('/').EndsWith("/services/collector", StringComparison.OrdinalIgnoreCase)
                ? value.TrimEnd('/') : value.TrimEnd('/') + "/services/collector";
        }

        private static KeeperRecord FindStateRecord(VaultOnline vault, string identifier)
        {
            if (vault == null || string.IsNullOrWhiteSpace(identifier)) return null;
            if (vault.TryGetKeeperRecord(identifier, out var record)) return record;
            return vault.KeeperRecords.FirstOrDefault(x => string.Equals(x.Title, identifier, StringComparison.Ordinal));
        }

        private static string DefaultTitle(string target) => target switch
        {
            "splunk" => "Audit Log: Splunk", "sumo" => "Audit Log: Sumologic",
            "syslog" => "Audit Log: Syslog", "syslog-port" => "Audit Log: Syslog Port",
            "azure-la" => "Audit Log: Azure Log Analytics", _ => "Audit Log: JSON"
        };

        private static string[] Split(string value) => (value ?? "").Split(',')
            .Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();

        private static string GetField(KeeperRecord record, string name)
        {
            if (record is PasswordRecord legacy)
                return name switch
                {
                    "login" => legacy.Login, "password" => legacy.Password, "url" => legacy.Link,
                    _ => legacy.Custom.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase))?.Value
                };
            if (record is TypedRecord typed)
            {
                var field = typed.Fields.Concat(typed.Custom).OfType<TypedField<string>>()
                    .FirstOrDefault(x => string.Equals(x.FieldName, name, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(x.FieldLabel, name, StringComparison.OrdinalIgnoreCase));
                return field?.Values.FirstOrDefault();
            }
            return null;
        }

        private static void SetField(KeeperRecord record, string name, string value)
        {
            if (record is PasswordRecord legacy)
            {
                switch (name)
                {
                    case "login": legacy.Login = value; return;
                    case "password": legacy.Password = value; return;
                    case "url": legacy.Link = value; return;
                    default: legacy.SetCustomField(name, value ?? ""); return;
                }
            }
            if (record is TypedRecord typed)
            {
                var field = typed.Fields.Concat(typed.Custom).OfType<TypedField<string>>()
                    .FirstOrDefault(x => string.Equals(x.FieldName, name, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(x.FieldLabel, name, StringComparison.OrdinalIgnoreCase));
                if (field == null)
                {
                    field = new TypedField<string>(name == "login" || name == "password" || name == "url" ? name : "text",
                        name == "login" || name == "password" || name == "url" ? "" : name);
                    typed.Custom.Add(field);
                }
                field.Values.Clear();
                field.Values.Add(value ?? "");
            }
        }

        private static HttpClient CreateHttpClient(AuditLogDeliveryOptions settings)
        {
            var handler = new HttpClientHandler();
            if (settings.IgnoreCertificateErrors)
                handler.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;
            return new HttpClient(handler, true) { Timeout = TimeSpan.FromSeconds(30) };
        }

        private static object ConvertEvent(AuditLogExportRow row, string target,
            IReadOnlyDictionary<string, string> userIds, IReadOnlyDictionary<string, string> templates, string enterpriseName)
        {
            var fields = row.Fields.ToDictionary(x => x.Key, x => x.Value, StringComparer.Ordinal);
            if (userIds != null)
            {
                foreach (var name in new[] { "email", "username", "to_username", "from_username" })
                    if (fields.TryGetValue(name, out var value) && value != null)
                    {
                        var user = value.ToString();
                        if (userIds.TryGetValue(user, out var id)) fields[name] = id;
                        else
                        {
                            using var md5 = MD5.Create();
                            fields[name] = "DELETED-" + BitConverter.ToString(md5.ComputeHash(Encoding.UTF8.GetBytes(user)))
                                .Replace("-", "").ToLowerInvariant();
                        }
                    }
            }
            fields.Remove("id");
            if (target == "splunk")
            {
                fields.Remove("created");
                return JsonSerializer.Serialize(new { time = row.Created, host = Dns.GetHostName(),
                    source = enterpriseName, sourcetype = "_json", @event = fields });
            }
            fields["timestamp"] = DateTimeOffset.FromUnixTimeSeconds(row.Created)
                .UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
            fields.Remove("created");
            if (target == "json" || target == "azure-la") return fields;
            var template = templates.TryGetValue(row.EventType ?? "", out var message) ? message : "";
            foreach (var pair in fields)
                template = template.Replace("${" + pair.Key + "}", OneLine(pair.Value?.ToString() ?? "<missing>"));
            template = OneLine(template);
            if (target == "sumo")
            {
                fields["message"] = template;
                return JsonSerializer.Serialize(fields);
            }
            var ip = OneLine(row.IpAddress ?? "-");
            var structured = string.Join(" ", fields.Where(x => x.Key != "ip_address")
                .Select(x => x.Key + "=\"" + OneLine(x.Value?.ToString() ?? "").Replace("\\", "\\\\")
                    .Replace("\"", "\\\"").Replace("]", "\\]") + "\""));
            row.Fields.TryGetValue("id", out var eventId);
            return $"<110>1 {fields["timestamp"]} {ip} Keeper - {eventId} [Keeper@Commander {structured}] {template}";
        }

        private static string OneLine(string value) => value?.Replace('\r', ' ').Replace('\n', ' ') ?? "";

        private static async Task DeliverAsync(HttpClient client, AuditLogDeliveryOptions settings,
            object[] payload, List<object> jsonEvents)
        {
            if (payload.Length == 0) return;
            switch (settings.Target)
            {
                case "json": jsonEvents.AddRange(payload); return;
                case "syslog":
                    var path = ValidPath(settings.FilePath);
                    using (var file = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.None))
                    using (var stream = path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase)
                        ? (Stream)new GZipStream(file, CompressionMode.Compress) : file)
                    using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
                        foreach (var line in payload) await writer.WriteLineAsync(line.ToString());
                    return;
                case "syslog-port":
                {
                    if (settings.SyslogProtocol == "udp")
                    {
                        using var udp = new UdpClient();
                        udp.Connect(settings.SyslogHost, settings.SyslogPort);
                        foreach (var line in payload)
                        {
                            var bytes = Encoding.UTF8.GetBytes(line + "\n");
                            await udp.SendAsync(bytes, bytes.Length);
                        }
                    }
                    else
                    {
                        using var tcp = new TcpClient();
                        await tcp.ConnectAsync(settings.SyslogHost, settings.SyslogPort);
                        using var network = tcp.GetStream();
                        using var tls = settings.UseSsl ? new SslStream(network, false) : null;
                        if (tls != null) tls.AuthenticateAsClient(settings.SyslogHost);
                        var output = (Stream)tls ?? network;
                        foreach (var line in payload)
                        {
                            var message = line.ToString();
                            var bytes = Encoding.UTF8.GetBytes(settings.OctetCounting
                                ? Encoding.UTF8.GetByteCount(message) + " " + message : message + "\n");
                            await output.WriteAsync(bytes, 0, bytes.Length);
                        }
                        await output.FlushAsync();
                    }
                    return;
                }
                default:
                {
                    var body = settings.Target == "azure-la"
                        ? JsonSerializer.Serialize(payload) : string.Join("\n", payload.Select(x => x.ToString()));
                    var url = settings.Target switch
                    {
                        "splunk" => NormalizeSplunkUrl(settings.Url),
                        "sumo" => settings.Url,
                        _ => $"https://{settings.WorkspaceId}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01"
                    };
                    using var request = new HttpRequestMessage(HttpMethod.Post, ValidateHttps(url));
                    request.Content = new StringContent(body, Encoding.UTF8,
                        settings.Target == "sumo" ? "application/text" : "application/json");
                    if (settings.Target == "splunk") request.Headers.TryAddWithoutValidation("Authorization", "Splunk " + settings.Token);
                    if (settings.Target == "azure-la")
                    {
                        var date = DateTime.UtcNow.ToString("r", CultureInfo.InvariantCulture);
                        var bytes = Encoding.UTF8.GetBytes($"POST\n{Encoding.UTF8.GetByteCount(body)}\napplication/json\nx-ms-date:{date}\n/api/logs");
                        using var hmac = new HMACSHA256(Convert.FromBase64String(settings.WorkspaceKey));
                        var signature = Convert.ToBase64String(hmac.ComputeHash(bytes));
                        request.Headers.TryAddWithoutValidation("Authorization", $"SharedKey {settings.WorkspaceId}:{signature}");
                        request.Headers.TryAddWithoutValidation("Log-Type", "Keeper");
                        request.Headers.TryAddWithoutValidation("x-ms-date", date);
                    }
                    using var response = await client.SendAsync(request);
                    if (!response.IsSuccessStatusCode)
                        throw new InvalidOperationException($"Audit export target returned HTTP {(int)response.StatusCode}.");
                    return;
                }
            }
        }
    }
}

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
                Created = new CreatedFilter { Min = start, ExcludeMin = !options.Days.HasValue && options.LastEventTime > 0 }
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

    public sealed class AuditAlertDefinitionOptions
    {
        public string Name { get; set; }
        public string Frequency { get; set; }
        public IEnumerable<string> AuditEvents { get; set; }
        public IEnumerable<string> Users { get; set; }
        public IEnumerable<string> RecordUids { get; set; }
        public IEnumerable<string> SharedFolderUids { get; set; }
        public bool? Active { get; set; }
    }

    public sealed class AuditAlertRecipientOptions
    {
        public string Name { get; set; }
        public string Email { get; set; }
        public string Phone { get; set; }
        public string Webhook { get; set; }
        public string HttpBody { get; set; }
        public string CertErrors { get; set; }
        public bool GenerateToken { get; set; }
    }

    /// <summary>Enterprise audit alert configuration and history operations.</summary>
    public static class AuditAlertExtensions
    {
        public static AuditAlertFilterEntry ResolveAuditAlert(IEnumerable<AuditAlertFilterEntry> alerts, string target)
        {
            if (string.IsNullOrWhiteSpace(target)) throw new ArgumentException("Alert ID or name is required.", nameof(target));
            var matches = (alerts ?? Array.Empty<AuditAlertFilterEntry>()).Where(alert =>
                alert.Id.ToString(CultureInfo.InvariantCulture) == target ||
                string.Equals(alert.Name, target, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (matches.Length != 1)
                throw new ArgumentException(matches.Length == 0 ? $"Alert {target} was not found." :
                    $"Alert {target} is ambiguous; use its ID.", nameof(target));
            return matches[0];
        }

        public static IReadOnlyList<AuditAlertFilterEntry> SelectAuditAlerts(
            IEnumerable<AuditAlertFilterEntry> alerts, string target = null, bool all = false,
            int? from = null, int? to = null)
        {
            var values = (alerts ?? Array.Empty<AuditAlertFilterEntry>()).ToArray();
            if (all && (!string.IsNullOrWhiteSpace(target) || from.HasValue || to.HasValue))
                throw new ArgumentException("All cannot be combined with an alert target or range.");
            if (!all && (from.HasValue || to.HasValue))
            {
                if (!from.HasValue || !to.HasValue || from <= 0 || to <= from)
                    throw new ArgumentException("A range requires positive from and to IDs with from less than to.");
                return values.Where(alert => alert.Id >= from && alert.Id <= to).ToArray();
            }
            return all ? values : new[] { ResolveAuditAlert(values, target) };
        }

        public static async Task<AuditAlertFilterEntry> CreateAuditAlertAsync(this IAuthentication auth,
            EnterpriseData enterprise, AuditAlertDefinitionOptions options, VaultOnline vault = null)
        {
            if (options == null || string.IsNullOrWhiteSpace(options.Name))
                throw new ArgumentException("Alert name is required.", nameof(options));
            var alerts = await auth.GetAuditAlertsAsync();
            if (alerts.Any(x => string.Equals(x.Alert.Name, options.Name, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException($"Alert name \"{options.Name}\" is not unique.");
            var alert = new AuditAlertFilterEntry
            {
                Id = alerts.Select(x => x.Alert.Id).DefaultIfEmpty().Max() + 1,
                AlertUid = CreateAuditAlertUid(), Name = options.Name,
                Frequency = new AlertFrequency { Period = "event" }, Filter = new AuditAlertFilterDetail()
            };
            await auth.ApplyAuditAlertOptionsAsync(alert, enterprise, options, vault);
            await auth.SaveAuditAlertAsync(alert);
            if (options.Active.HasValue) await auth.SetAuditAlertEnabledAsync(alert.Id, options.Active.Value);
            return alert;
        }

        public static async Task<AuditAlertFilterEntry> EditAuditAlertAsync(this IAuthentication auth,
            EnterpriseData enterprise, string target, AuditAlertDefinitionOptions options, VaultOnline vault = null)
        {
            var alerts = await auth.GetAuditAlertsAsync();
            var alert = ResolveAuditAlert(alerts.Select(x => x.Alert), target);
            await auth.ApplyAuditAlertOptionsAsync(alert, enterprise, options, vault);
            if (alerts.Any(x => x.Alert.Id != alert.Id &&
                string.Equals(x.Alert.Name, alert.Name, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException($"Alert name \"{alert.Name}\" is not unique.");
            await auth.SaveAuditAlertAsync(alert);
            if (options.Active.HasValue) await auth.SetAuditAlertEnabledAsync(alert.Id, options.Active.Value);
            return alert;
        }

        public static async Task ApplyAuditAlertRecipientActionAsync(this IAuthentication auth,
            AuditAlertFilterEntry alert, string action, string recipientTarget,
            AuditAlertRecipientOptions options = null)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (alert == null) throw new ArgumentNullException(nameof(alert));
            action = (action ?? "").ToLowerInvariant();
            if (recipientTarget == "*" && (action == "enable" || action == "disable"))
            {
                alert.SendToOriginator = action == "enable";
                await auth.SaveAuditAlertAsync(alert);
                return;
            }
            var recipients = alert.Recipients?.ToList() ?? new List<AlertRecipient>();
            var matches = recipients.Where(x => x.Id.ToString(CultureInfo.InvariantCulture) == recipientTarget ||
                string.Equals(x.Name, recipientTarget, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (action != "add" && matches.Length != 1)
                throw new ArgumentException(matches.Length == 0 ? "Recipient ID or name was not found." :
                    "Recipient name is ambiguous; use its ID.");
            var recipient = action == "add" ? new AlertRecipient
            {
                Id = Enumerable.Range(1, 1000).FirstOrDefault(id => recipients.All(x => x.Id != id))
            } : matches[0];
            if (action == "add")
            {
                if (recipient.Id == 0) throw new InvalidOperationException("Could not allocate a recipient ID.");
                recipients.Add(recipient);
            }
            switch (action)
            {
                case "add":
                case "edit": ApplyAuditAlertRecipientOptions(recipient, options); break;
                case "delete": recipients.Remove(recipient); break;
                case "enable": recipient.Disabled = false; break;
                case "disable": recipient.Disabled = true; break;
                default: throw new ArgumentException($"Unsupported recipient action: {action}.");
            }
            alert.Recipients = recipients.ToArray();
            await auth.SaveAuditAlertAsync(alert);
        }

        public static async Task<int> DeleteAuditAlertsAsync(this IAuthentication auth,
            IEnumerable<AuditAlertFilterEntry> alerts)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            var count = 0;
            foreach (var alert in alerts ?? Array.Empty<AuditAlertFilterEntry>())
            {
                await auth.DeleteAuditAlertAsync(alert.Id);
                count++;
            }
            return count;
        }

        public static async Task<int> SetAuditAlertsEnabledAsync(this IAuthentication auth,
            IEnumerable<AuditAlertFilterEntry> alerts, bool enabled)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            var count = 0;
            foreach (var alert in alerts ?? Array.Empty<AuditAlertFilterEntry>())
            {
                await auth.SetAuditAlertEnabledAsync(alert.Id, enabled);
                count++;
            }
            return count;
        }

        private static IEnumerable<string> SplitAlertValues(IEnumerable<string> values) =>
            values.SelectMany(value => (value ?? "").Split(','))
                .Select(value => value.Trim()).Where(value => value.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase);

        public static async Task ApplyAuditAlertOptionsAsync(this IAuthentication auth,
            AuditAlertFilterEntry alert, EnterpriseData enterprise, AuditAlertDefinitionOptions options,
            VaultOnline vault = null)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (alert == null) throw new ArgumentNullException(nameof(alert));
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (options == null) throw new ArgumentNullException(nameof(options));
            if (options.Name != null) alert.Name = options.Name;
            if (options.Frequency != null) alert.Frequency = ParseAuditAlertFrequency(options.Frequency);
            alert.Filter ??= new AuditAlertFilterDetail();
            if (options.AuditEvents != null)
            {
                var known = (await auth.GetAvailableEvents()).ToArray();
                alert.Filter.Events = SplitAlertValues(options.AuditEvents).Select(value =>
                {
                    var match = known.FirstOrDefault(x => x.Name.Equals(value, StringComparison.OrdinalIgnoreCase));
                    if (match != null) return match.Id;
                    if (int.TryParse(value, out var id) && known.Any(x => x.Id == id)) return id;
                    throw new ArgumentException($"Audit event {value} not found.");
                }).Distinct().ToArray();
            }
            if (options.Users != null)
                alert.Filter.UserIds = SplitAlertValues(options.Users).Select(email =>
                {
                    if (!enterprise.TryGetUserByEmail(email, out var user))
                        throw new ArgumentException($"Username \"{email}\" is unknown.");
                    return user.Id;
                }).Distinct().ToArray();
            if (options.RecordUids != null)
                alert.Filter.RecordUids = SplitAlertValues(options.RecordUids).Select(uid =>
                {
                    if (vault != null && !vault.TryGetKeeperRecord(uid, out _))
                        throw new ArgumentException($"Record UID \"{uid}\" was not found in the vault.");
                    return new IdSelectedEntry { Id = uid, Selected = true };
                }).ToArray();
            if (options.SharedFolderUids != null)
                alert.Filter.SharedFolderUids = SplitAlertValues(options.SharedFolderUids).Select(uid =>
                {
                    if (vault != null && !vault.TryGetSharedFolder(uid, out _))
                        throw new ArgumentException($"Shared folder UID \"{uid}\" was not found in the vault.");
                    return new IdSelectedEntry { Id = uid, Selected = true };
                }).ToArray();
        }

        public static void ApplyAuditAlertRecipientOptions(AlertRecipient recipient, AuditAlertRecipientOptions options)
        {
            if (recipient == null) throw new ArgumentNullException(nameof(recipient));
            if (options == null) throw new ArgumentNullException(nameof(options));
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
                    if (!Uri.TryCreate(options.Webhook, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                        throw new ArgumentException("Webhook URL must use HTTPS.");
                    recipient.Webhook ??= new AlertWebhookInfo { Token = KeeperSecurity.Utils.CryptoUtils.GenerateUid() };
                    recipient.Webhook.Url = options.Webhook;
                }
            }
            if (options.HttpBody != null)
            {
                if (recipient.Webhook == null) throw new ArgumentException("HTTP body requires a webhook.");
                var path = options.HttpBody.StartsWith("@", StringComparison.Ordinal) ? options.HttpBody.Substring(1) : null;
                recipient.Webhook.Template = path == null ? options.HttpBody : File.ReadAllText(path);
            }
            if (options.CertErrors != null)
            {
                if (recipient.Webhook == null) throw new ArgumentException("Certificate option requires a webhook.");
                recipient.Webhook.AllowUnverifiedCertificate = options.CertErrors.ToLowerInvariant() switch
                {
                    "ignore" => true, "enforce" => false,
                    _ => throw new ArgumentException("Certificate option must be ignore or enforce.")
                };
            }
            if (options.GenerateToken)
            {
                if (recipient.Webhook == null) throw new ArgumentException("Token generation requires a webhook.");
                recipient.Webhook.Token = KeeperSecurity.Utils.CryptoUtils.GenerateUid();
            }
            if (string.IsNullOrWhiteSpace(recipient.Email) && string.IsNullOrWhiteSpace(recipient.Phone) && recipient.Webhook == null)
                throw new ArgumentException("A recipient email, phone, or webhook is required.");
        }

        public static int CreateAuditAlertUid()
        {
            using var random = RandomNumberGenerator.Create();
            var bytes = new byte[4];
            random.GetBytes(bytes);
            var value = BitConverter.ToInt32(bytes, 0) & int.MaxValue;
            return value == 0 ? 1 : value;
        }

        public static AlertFrequency ParseAuditAlertFrequency(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException("Alert frequency is required.", nameof(value));
            var parts = value.Trim().Split(':');
            if (parts.Length > 2) throw new ArgumentException("Invalid alert frequency.", nameof(value));
            var period = parts[parts.Length - 1].ToLowerInvariant() switch
            {
                "e" or "event" => "event",
                "m" or "minute" or "minutes" => "minutes",
                "h" or "hour" or "hours" => "hour",
                "d" or "day" or "days" => "day",
                _ => throw new ArgumentException("Invalid alert frequency. Use event, minute, hour, or day.", nameof(value))
            };
            int? count = null;
            if (parts.Length == 2)
            {
                if (!int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) || parsed <= 0)
                    throw new ArgumentException("Alert frequency count must be a positive integer.", nameof(value));
                count = parsed;
            }
            return new AlertFrequency { Period = period, Count = count ?? (period == "event" ? null : 1) };
        }

        public static string FormatAuditAlertFrequency(AlertFrequency value) => value?.Period switch
        {
            "event" => value.Count.HasValue ? $"{value.Count} of Occurrences Triggered" : "Every Occurrence",
            "day" or "hour" or "minutes" => $"{value.Count ?? 1} {(value.Period == "minutes" ? "Minute" : char.ToUpperInvariant(value.Period[0]) + value.Period.Substring(1))}(s) from First Occurrence",
            _ => "Not supported"
        };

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
