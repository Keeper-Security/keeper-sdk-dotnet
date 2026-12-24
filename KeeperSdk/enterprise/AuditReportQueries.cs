using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;
using KeeperSecurity.Enterprise.AuditLogCommands;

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
            if (options.Limit <= 0) throw new ArgumentOutOfRangeException(nameof(options.Limit));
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
            var rows = await auth.GetAuditReportRowsAsync(command, options.Limit, timezone);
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
