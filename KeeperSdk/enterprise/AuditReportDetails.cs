using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;
using KeeperSecurity.Enterprise.AuditLogCommands;
using KeeperSecurity.Enterprise.ReportingPlugin;
using KeeperSecurity.Utils;
using KeeperSecurity.Vault;

namespace KeeperSecurity.Enterprise
{
    public sealed class AuditReportRequest
    {
        public string ReportType { get; set; } = "raw";
        public string ReportFormat { get; set; } = "message";
        public string Created { get; set; }
        public string Order { get; set; } = "desc";
        public string Timezone { get; set; }
        public int Limit { get; set; } = 50;
        public string[] EventTypes { get; set; }
        public string[] Usernames { get; set; }
        public string[] ToUsernames { get; set; }
        public string[] RecordUids { get; set; }
        public string[] SharedFolderUids { get; set; }
        public string[] NodeNames { get; set; }
        public string[] IpAddresses { get; set; }
        public string[] GeoLocations { get; set; }
        public string[] DeviceTypes { get; set; }
        public string[] Columns { get; set; }
        public bool IncludeRawExtraColumns { get; set; }
        public string[] Aggregate { get; set; }
        public string[] FilterPatterns { get; set; }
        public bool MatchAll { get; set; }
        public bool UseRegex { get; set; }
        public bool MaxRecordDetails { get; set; }
        public bool IncludeCompliance { get; set; }
        public bool IncludeAging { get; set; }
        public bool RebuildCompliance { get; set; }
        public string[] ComplianceUsernames { get; set; }
        public string[] ComplianceTeams { get; set; }
    }

    public sealed class AuditReportSection
    {
        public string Name { get; internal set; }
        public string[] Columns { get; internal set; }
        public IReadOnlyList<object[]> Rows { get; internal set; }
        public int TotalCount { get; internal set; }
    }

    public sealed class AuditReportResultSet
    {
        public IReadOnlyList<AuditReportSection> Sections { get; internal set; }
    }

    public static class AuditReportExtensions
    {
        private static bool IsTitle(string column) =>
            string.Equals(column, "record_name", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(column, "record_title", StringComparison.OrdinalIgnoreCase);

        public static object ParseAuditCreatedFilter(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            value = value.Trim();
            if (new[] { "today", "yesterday", "last_7_days", "last_30_days", "month_to_date",
                "last_month", "year_to_date", "last_year" }.Contains(value.ToLowerInvariant()))
                return value.ToLowerInvariant();
            long Epoch(string text)
            {
                if (long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var epoch))
                    return epoch > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 10 ? epoch / 1000 : epoch;
                if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
                    return date.ToUnixTimeSeconds();
                throw new ArgumentException($"Invalid created date: {text}");
            }
            var comparison = Regex.Match(value, @"^(>=|>|<=|<)\s*(.+)$");
            if (comparison.Success)
            {
                var epoch = Epoch(comparison.Groups[2].Value);
                return comparison.Groups[1].Value.StartsWith(">", StringComparison.Ordinal)
                    ? new CreatedFilter { Min = epoch, ExcludeMin = comparison.Groups[1].Value == ">" }
                    : new CreatedFilter { Max = epoch, ExcludeMax = comparison.Groups[1].Value == "<" };
            }
            var between = Regex.Match(value, @"^between\s+(\S+)\s+and\s+(.+)$", RegexOptions.IgnoreCase);
            if (between.Success)
            {
                var from = Epoch(between.Groups[1].Value);
                var to = Epoch(between.Groups[2].Value);
                if (from > to) throw new ArgumentException("Created date range starts after its end.");
                return new CreatedFilter { Min = from, Max = to, ExcludeMax = true };
            }
            if (Regex.IsMatch(value, @"^\d{4}-\d{2}-\d{2}$"))
            {
                if (!DateTime.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture,
                        DateTimeStyles.None, out var day)) throw new ArgumentException($"Invalid created date: {value}");
                var from = new DateTimeOffset(day, TimeSpan.Zero).ToUnixTimeSeconds();
                return new CreatedFilter { Min = from, Max = from + 86400, ExcludeMax = true };
            }
            var exact = Epoch(value);
            return new CreatedFilter { Min = exact, Max = exact + 1, ExcludeMax = true };
        }

        private static string FormatTime(object value, TimeZoneInfo zone)
        {
            if (value == null) return "";
            if (!long.TryParse(value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var epoch))
                return value.ToString();
            var timestamp = DateTimeOffset.FromUnixTimeSeconds(epoch);
            return (zone == null ? timestamp.ToLocalTime() : TimeZoneInfo.ConvertTime(timestamp, zone))
                .ToString("G", CultureInfo.CurrentCulture);
        }

        private static string Message(string template, IReadOnlyDictionary<string, object> row) =>
            Regex.Replace(template ?? "", @"\$\{(\w+)\}", match =>
                row.TryGetValue(match.Groups[1].Value, out var value) ? value?.ToString() ?? "" : "");

        private static bool MatchesPatterns(IReadOnlyDictionary<string, object> row, string[] patterns,
            bool regex, bool matchAll)
        {
            if (patterns == null || patterns.Length == 0) return true;
            bool Match(string pattern)
            {
                var patternIsRegex = regex;
                var negative = pattern.StartsWith("not:", StringComparison.OrdinalIgnoreCase);
                if (negative) pattern = pattern.Substring(4);
                var exact = pattern.StartsWith("exact:", StringComparison.OrdinalIgnoreCase);
                if (exact) pattern = pattern.Substring(6);
                else if (pattern.StartsWith("regex:", StringComparison.OrdinalIgnoreCase))
                {
                    patternIsRegex = true;
                    pattern = pattern.Substring(6);
                }
                var found = row.Values.Where(value => value != null).Any(value =>
                    patternIsRegex ? Regex.IsMatch(value.ToString(), pattern, RegexOptions.IgnoreCase,
                        TimeSpan.FromSeconds(1)) :
                    exact ? string.Equals(value.ToString(), pattern, StringComparison.OrdinalIgnoreCase) :
                    value.ToString().IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0);
                return negative ? !found : found;
            }
            return matchAll ? patterns.All(Match) : patterns.Any(Match);
        }

        public static async Task<AuditReportResultSet> GenerateAuditReportAsync(this IAuthentication auth,
            AuditReportRequest request, EnterpriseData enterprise = null, VaultOnline vault = null,
            IReportingStorage storage = null, EcPrivateKey enterpriseKey = null,
            EnterpriseLoader loader = null, IRoleData roleData = null)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (request == null) throw new ArgumentNullException(nameof(request));
            if (request.Limit == 0 || request.Limit < -1) throw new ArgumentException("Limit must be positive or -1.");
            var type = (request.ReportType ?? "raw").ToLowerInvariant();
            if (!new[] { "raw", "dim", "span", "hour", "day", "week", "month" }.Contains(type))
                throw new ArgumentException("Unsupported audit report type.");
            if (type == "dim" && (request.Columns == null || request.Columns.Length == 0))
                throw new ArgumentException("Dimension reports require at least one column.");
            if (request.Order != null && request.Order != "asc" && request.Order != "desc")
                throw new ArgumentException("Order must be asc or desc.");
            if (type == "raw" && request.ReportFormat != "message" && request.ReportFormat != "fields")
                throw new ArgumentException("Report format must be message or fields.");
            var unsupportedAggregates = (request.Aggregate ?? Array.Empty<string>())
                .Where(value => !new[] { "occurrences", "first_created", "last_created" }
                    .Contains(value, StringComparer.OrdinalIgnoreCase)).ToArray();
            if (unsupportedAggregates.Length > 0)
                throw new ArgumentException($"Unsupported aggregate columns: {string.Join(", ", unsupportedAggregates)}.");
            var zone = string.IsNullOrWhiteSpace(request.Timezone) ? null : TimeZoneInfo.FindSystemTimeZoneById(request.Timezone);
            if (request.IncludeCompliance || request.IncludeAging || request.RebuildCompliance)
            {
                ComplianceReportExtensions.EnsureComplianceAccess(loader, enterprise, roleData);
                if (enterpriseKey == null)
                    throw new InvalidOperationException("Enterprise EC key is required for compliance reporting.");
            }
            var created = ParseAuditCreatedFilter(request.Created);
            var nodeIds = (request.NodeNames ?? Array.Empty<string>()).Select(name =>
            {
                if (enterprise == null) throw new ArgumentException("Enterprise data is required for node filters.");
                if (long.TryParse(name, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id) &&
                    enterprise.TryGetNode(id, out var nodeById)) return nodeById.Id;
                var matches = enterprise.Nodes.Where(node =>
                    string.Equals(node.DisplayName, name, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (matches.Length != 1)
                    throw new ArgumentException(matches.Length == 0
                        ? $"Node {name} was not found." : $"Node {name} is ambiguous; use its ID.");
                return matches[0].Id;
            }).Distinct().ToArray();
            var filter = new ReportFilter
            {
                Created = created, EventTypes = request.EventTypes, Username = request.Usernames,
                ToUsername = request.ToUsernames, RecordUid = request.RecordUids,
                SharedFolderUid = request.SharedFolderUids, IpAddress = request.IpAddresses,
                NodeId = nodeIds.Length == 0 ? null : nodeIds
            };
            var requestedColumns = request.Columns ?? Array.Empty<string>();
            var apiColumns = requestedColumns.Select(x => IsTitle(x) ? "record_uid" : x)
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var plugin = enterprise == null ? null : new ReportingPlugin.ReportingPlugin(enterprise, storage, enterpriseKey);
            async Task<Dictionary<string, string>> ResolveTitlesAsync(IEnumerable<string> values)
            {
                var result = new Dictionary<string, string>(StringComparer.Ordinal);
                var uids = values.Where(uid => !string.IsNullOrWhiteSpace(uid)).Distinct(StringComparer.Ordinal).ToArray();
                foreach (var uid in uids)
                    if (vault != null && vault.TryGetKeeperRecord(uid, out var record)) result[uid] = record.Title ?? "";
                if (storage != null)
                {
                    var missing = uids.Where(uid => !result.ContainsKey(uid)).ToList();
                    foreach (var item in storage.GetComplianceData(missing) ??
                             new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal))
                        result[item.Key] = item.Value.Title ?? "";
                    missing = uids.Where(uid => !result.ContainsKey(uid)).ToList();
                    if (missing.Count > 0 && (request.MaxRecordDetails || request.IncludeCompliance || request.RebuildCompliance))
                    {
                        ComplianceReportExtensions.EnsureComplianceAccess(loader, enterprise, roleData);
                        if (enterpriseKey == null)
                            throw new InvalidOperationException("Enterprise EC key is required for compliance reporting.");
                        var details = await plugin.GenerateComplianceReportAsync(auth,
                            new ComplianceReportConfig
                            {
                                Rebuild = request.RebuildCompliance || request.MaxRecordDetails,
                                CacheMaxAgeDays = request.RebuildCompliance ? 0 : 1,
                                Usernames = request.ComplianceUsernames?.ToList() ?? new List<string>(),
                                Teams = request.ComplianceTeams?.ToList() ?? new List<string>()
                            }, missing);
                        if (!string.IsNullOrWhiteSpace(details.ErrorMessage)) throw new InvalidOperationException(details.ErrorMessage);
                        foreach (var item in details.Entries.Where(x => !string.IsNullOrWhiteSpace(x.Title)))
                            result[item.RecordUid] = item.Title;
                    }
                }
                return result;
            }
            if (type == "dim")
            {
                var dimensionColumns = apiColumns.Select(column => column switch
                    {
                        "geo_location" => "ip_address", "device_type" => "keeper_version", _ => column
                    }).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                var dimensions = await auth.GetAuditReportDimensionsAsync(dimensionColumns);
                if (dimensions == null) throw new InvalidOperationException("Audit dimensions response is empty.");
                var limit = request.Limit == -1 ? int.MaxValue : request.Limit;
                var sections = new List<AuditReportSection>();
                bool Requested(string column) => requestedColumns.Contains(column, StringComparer.OrdinalIgnoreCase);
                void Add<T>(string name, string[] columns, IEnumerable<T> values, Func<T, object[]> select)
                {
                    var items = values?.ToArray() ?? Array.Empty<T>();
                    if (items.Length > 0) sections.Add(new AuditReportSection
                    {
                        Name = name, Columns = columns, Rows = items.Take(limit).Select(select).ToArray(),
                        TotalCount = items.Length
                    });
                }
                if (Requested("audit_event_type"))
                    Add("Audit Event Types", new[] { "id", "name", "category", "syslog" }, dimensions.AuditEventTypes,
                        x => new object[] { x.Id, x.Name, x.Category, x.SyslogMessage });
                if (Requested("keeper_version"))
                    Add("Keeper Versions", new[] { "version_id", "type_name", "version", "type_category" }, dimensions.KeeperVersions,
                        x => new object[] { x.VersionId, x.TypeName, x.Version, x.TypeCategory });
                if (Requested("device_type"))
                    Add("Device Types", new[] { "type_name", "type_category" },
                        (dimensions.KeeperVersions ?? Array.Empty<KeeperVersionType>())
                            .GroupBy(x => x.TypeId).Select(x => x.First()),
                        x => new object[] { x.TypeName, x.TypeCategory });
                if (Requested("ip_address"))
                    Add("IP Addresses", new[] { "ip_address", "city", "region", "country_code" }, dimensions.IpAddresses,
                        x => new object[] { x.IpAddress, x.City, x.Region, x.CountryCode });
                if (Requested("geo_location"))
                    Add("Geo Location", new[] { "geo_location", "city", "region", "country_code", "ip_count" },
                        (dimensions.IpAddresses ?? Array.Empty<IpAddressType>())
                            .Where(x => !string.IsNullOrWhiteSpace(x.GeoLocation))
                            .GroupBy(x => x.GeoLocation, StringComparer.Ordinal).Select(x => new GeoLocationType
                            {
                                GeoLocation = x.Key, City = x.First().City, Region = x.First().Region,
                                CountryCode = x.First().CountryCode, IpCount = x.Count()
                            }),
                        x => new object[] { x.GeoLocation, x.City, x.Region, x.CountryCode, x.IpCount });
                if (Requested("username")) Add("Usernames", new[] { "username" }, dimensions.Usernames, x => new object[] { x });
                if (Requested("node_id")) Add("Node IDs", new[] { "node_id" }, dimensions.NodeIds, x => new object[] { x });
                if (Requested("to_username")) Add("To Usernames", new[] { "to_username" }, dimensions.ToUsername, x => new object[] { x });
                if (Requested("from_username")) Add("From Usernames", new[] { "from_username" }, dimensions.FromUsername, x => new object[] { x });
                if (Requested("channel")) Add("Channels", new[] { "channel" }, dimensions.Channel, x => new object[] { x });
                if (requestedColumns.Any(IsTitle))
                {
                    var dimensionTitles = await ResolveTitlesAsync(dimensions.RecordUid ?? Array.Empty<string>());
                    Add("Record Names", new[] { "Record Name" }, dimensions.RecordUid,
                        x => new object[] { dimensionTitles.TryGetValue(x, out var title) ? title : "" });
                }
                else if (Requested("record_uid")) Add("Record UIDs", new[] { "record_uid" }, dimensions.RecordUid, x => new object[] { x });
                if (Requested("shared_folder_uid")) Add("Shared Folder UIDs", new[] { "shared_folder_uid" }, dimensions.SharedFolderUid, x => new object[] { x });
                if (Requested("team_uid")) Add("Team UIDs", new[] { "team_uid" }, dimensions.TeamUid, x => new object[] { x });
                return new AuditReportResultSet { Sections = sections };
            }
            if (request.GeoLocations?.Length > 0)
            {
                var dimensions = await auth.GetAuditReportDimensionsAsync("ip_address");
                var selected = new HashSet<string>(request.IpAddresses ?? Array.Empty<string>(), StringComparer.Ordinal);
                foreach (var location in request.GeoLocations)
                {
                    var parts = location.Split(',').Select(x => x.Trim()).ToArray();
                    var country = parts.LastOrDefault();
                    if (string.IsNullOrWhiteSpace(country)) throw new ArgumentException("Geo location requires a country.");
                    var region = parts.Length > 1 ? parts[parts.Length - 2] : null;
                    var city = parts.Length > 2 ? parts[parts.Length - 3] : null;
                    var matches = (dimensions?.IpAddresses ?? Array.Empty<IpAddressType>()).Where(ip =>
                        string.Equals(ip.CountryCode, country, StringComparison.OrdinalIgnoreCase) &&
                        (string.IsNullOrEmpty(region) || string.Equals(ip.Region, region, StringComparison.OrdinalIgnoreCase)) &&
                        (string.IsNullOrEmpty(city) || string.Equals(ip.City, city, StringComparison.OrdinalIgnoreCase))).ToArray();
                    if (matches.Length == 0) throw new ArgumentException($"Geo location {location} has no audit events.");
                    foreach (var ip in matches) selected.Add(ip.IpAddress);
                }
                filter.IpAddress = selected.ToArray();
            }
            if (request.DeviceTypes?.Length > 0)
            {
                var dimensions = await auth.GetAuditReportDimensionsAsync("keeper_version");
                var selected = new HashSet<int>();
                foreach (var device in request.DeviceTypes)
                {
                    var parts = device.Split(',');
                    var name = parts[0].Trim();
                    var version = parts.Length > 1 ? parts[1].Trim() : "";
                    if (version.Length > 0 && !version.Contains(".")) version += ".";
                    if (name.Length == 0 && version.Length == 0) throw new ArgumentException("Device type cannot be empty.");
                    var matches = (dimensions?.KeeperVersions ?? Array.Empty<KeeperVersionType>()).Where(item =>
                        (name.Length == 0 || string.Equals(item.TypeName, name, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(item.TypeCategory, name, StringComparison.OrdinalIgnoreCase)) &&
                        (version.Length == 0 || (item.Version ?? "").StartsWith(version, StringComparison.OrdinalIgnoreCase))).ToArray();
                    if (matches.Length == 0) throw new ArgumentException($"Device type {device} has no audit events.");
                    foreach (var item in matches) selected.Add(item.VersionId);
                }
                filter.KeeperVersion = selected.ToArray();
            }
            var command = new GetAuditEventReportsCommand
            {
                ReportType = type, ReportFormat = type == "raw" ? request.ReportFormat : null,
                Order = request.Order == "asc" ? "ascending" : "descending", Timezone = request.Timezone,
                Filter = filter, Columns = type == "raw" ? null : apiColumns.Length == 0 ? new[] { "username" } : apiColumns,
                Aggregate = type == "raw" ? null : request.Aggregate?.Length > 0 ? request.Aggregate :
                    type == "span" ? new[] { "last_created" } : null
            };
            var limitCount = request.Limit == -1 ? int.MaxValue : request.Limit;
            var rows = await auth.GetAuditReportRowsAsync(command, limitCount, zone);
            if (request.IncludeCompliance && ((request.ComplianceUsernames?.Length ?? 0) > 0 ||
                                              (request.ComplianceTeams?.Length ?? 0) > 0))
            {
                var uids = rows.Where(row => row.TryGetValue("record_uid", out var uid) && uid != null)
                    .Select(row => row["record_uid"].ToString()).Distinct(StringComparer.Ordinal).ToList();
                var scoped = await plugin.GenerateComplianceReportAsync(auth, new ComplianceReportConfig
                {
                    Usernames = request.ComplianceUsernames?.ToList() ?? new List<string>(),
                    Teams = request.ComplianceTeams?.ToList() ?? new List<string>(),
                    Rebuild = request.RebuildCompliance,
                    CacheMaxAgeDays = request.RebuildCompliance ? 0 : 1
                }, uids);
                if (!string.IsNullOrWhiteSpace(scoped.ErrorMessage)) throw new InvalidOperationException(scoped.ErrorMessage);
                var allowed = new HashSet<string>(scoped.Entries.Select(x => x.RecordUid), StringComparer.Ordinal);
                rows = rows.Where(row => row.TryGetValue("record_uid", out var uid) && uid != null &&
                    allowed.Contains(uid.ToString())).ToList();
            }
            else if (request.RebuildCompliance && !requestedColumns.Any(IsTitle))
            {
                var rebuilt = await plugin.GenerateComplianceReportAsync(auth,
                    new ComplianceReportConfig { Rebuild = true, CacheMaxAgeDays = 0 });
                if (!string.IsNullOrWhiteSpace(rebuilt.ErrorMessage)) throw new InvalidOperationException(rebuilt.ErrorMessage);
            }
            var eventTypes = type == "raw" && request.ReportFormat == "message"
                ? (await auth.GetAvailableEvents()).ToDictionary(x => x.Name, x => x.SyslogMessage, StringComparer.Ordinal)
                : new Dictionary<string, string>(StringComparer.Ordinal);
            if (eventTypes.Count > 0)
                foreach (var row in rows)
                    if (row.TryGetValue("audit_event_type", out var eventName) && eventName != null &&
                        eventTypes.TryGetValue(eventName.ToString(), out var template))
                        row["message"] = Message(template, row);
            if (request.IncludeAging)
            {
                var aging = await plugin.GenerateAuditReportAsync(auth, new AuditReportConfig
                {
                    IncludeAging = true, IncludeComplianceContext = request.IncludeCompliance,
                    CacheMaxAgeDays = request.RebuildCompliance ? 0 : 1,
                    CreatedFilter = created, EventTypes = request.EventTypes?.ToList() ?? new List<string>(),
                    Usernames = request.Usernames?.ToList() ?? new List<string>(),
                    RecordUids = request.RecordUids?.ToList() ?? new List<string>(),
                    Limit = limitCount, ReportType = "raw",
                    OwnerUserIds = (request.ComplianceUsernames ?? Array.Empty<string>()).Select(email =>
                    {
                        if (!enterprise.TryGetUserByEmail(email, out var user))
                            throw new ArgumentException($"Compliance username {email} was not found.");
                        return user.Id;
                    }).Concat((request.ComplianceTeams ?? Array.Empty<string>()).SelectMany(name =>
                    {
                        var team = enterprise.Teams.FirstOrDefault(x => x.Name == name || x.Uid == name)
                            ?? throw new ArgumentException($"Compliance team {name} was not found.");
                        return enterprise.GetUsersForTeam(team.Uid);
                    })).Distinct().ToList()
                });
                if (!string.IsNullOrWhiteSpace(aging.ErrorMessage)) throw new InvalidOperationException(aging.ErrorMessage);
            }
            var needsTitles = (requestedColumns.Any(IsTitle) && (type != "raw" || request.IncludeRawExtraColumns)) ||
                              (type == "raw" && request.ReportFormat == "fields" &&
                               rows.Any(row => row.ContainsKey("record_uid")));
            var titles = needsTitles
                ? await ResolveTitlesAsync(rows.Where(row => row.TryGetValue("record_uid", out var uid) && uid != null)
                    .Select(row => row["record_uid"].ToString()))
                : new Dictionary<string, string>(StringComparer.Ordinal);
            var teamTitles = enterprise?.Teams.GroupBy(x => x.Uid, StringComparer.Ordinal)
                .ToDictionary(x => x.Key, x => x.First().Name, StringComparer.Ordinal)
                ?? new Dictionary<string, string>(StringComparer.Ordinal);
            var roleTitles = roleData?.Roles.GroupBy(x => x.Id)
                .ToDictionary(x => x.Key, x => x.First().DisplayName)
                ?? new Dictionary<long, string>();
            string Value(Dictionary<string, object> row, string column) =>
                row.TryGetValue(column, out var value) ? value?.ToString() ?? "" : "";
            object Cell(Dictionary<string, object> row, string column)
            {
                if (IsTitle(column))
                    return titles.TryGetValue(Value(row, "record_uid"), out var title) ? title : "";
                if (column == "record_url")
                    return vault != null && vault.TryGetKeeperRecord(Value(row, "record_uid"), out var record) &&
                           record is PasswordRecord passwordRecord ? passwordRecord.Link ?? "" : "";
                if (column == "shared_folder_title")
                    return vault != null && vault.TryGetSharedFolder(Value(row, "shared_folder_uid"), out var folder)
                        ? folder.Name ?? "" : "";
                if (column == "team_title")
                    return teamTitles.TryGetValue(Value(row, "team_uid"), out var teamTitle) ? teamTitle ?? "" : "";
                if (column == "node_title" && long.TryParse(Value(row, "node"), out var nodeId))
                    return enterprise != null && enterprise.TryGetNode(nodeId, out var node) ? node.DisplayName ?? "" : "";
                if (column == "role_title" && long.TryParse(Value(row, "role_id"), out var roleId))
                    return roleTitles.TryGetValue(roleId, out var roleTitle) ? roleTitle ?? "" : "";
                if (column == "message")
                {
                    var name = Value(row, "audit_event_type");
                    return eventTypes.TryGetValue(name, out var template) ? Message(template, row) : "";
                }
                return column == "created" || column == "first_created" || column == "last_created"
                    ? FormatTime(Value(row, column), zone) : row.TryGetValue(column, out var value) ? value : null;
            }
            var miscFields = new[] { "to_username", "from_username", "record_uid", "shared_folder_uid",
                "node", "role_id", "team_uid", "channel", "status", "recipient", "value" };
            var fieldColumns = miscFields.Where(field => rows.Any(row =>
                    row.TryGetValue(field, out var value) && value != null && value.ToString().Length > 0))
                .SelectMany(field => field switch
                {
                    "record_uid" => new[] { field, "record_title", "record_url" },
                    "shared_folder_uid" => new[] { field, "shared_folder_title" },
                    "node" => new[] { field, "node_title" },
                    "role_id" => new[] { field, "role_title" },
                    "team_uid" => new[] { field, "team_title" },
                    _ => new[] { field }
                });
            var columnKeys = type == "raw"
                ? new[] { "created", "audit_event_type", "username", "ip_address", "keeper_version",
                    "geo_location" }.Concat(request.ReportFormat == "fields" ? fieldColumns : new[] { "message" })
                    .Concat(request.IncludeRawExtraColumns
                        ? requestedColumns.Where(x => IsTitle(x) || x == "record_uid")
                        : Array.Empty<string>()).Distinct().ToArray()
                : (request.Aggregate?.Length > 0 ? request.Aggregate : new[] { "occurrences" })
                    .Concat(type == "span" ? Array.Empty<string>() : new[] { "created" })
                    .Concat(requestedColumns).ToArray();
            var columns = type == "raw" && request.IncludeRawExtraColumns ? columnKeys.Select(key => key switch
            {
                "created" => "Created", "audit_event_type" => "Audit Event Type",
                "username" => "Username", "ip_address" => "IP Address",
                "keeper_version" => "Keeper Version", "geo_location" => "Geo Location",
                "record_uid" => "Record UID", "message" => "Message",
                _ => key
            }).ToArray() : columnKeys;
            var renderedRows = rows.Where(row => type != "raw" ||
                    !string.IsNullOrWhiteSpace(Value(row, "audit_event_type")))
                .Select(row => columnKeys.Select(column => Cell(row, column)).ToArray())
                .Where(values => MatchesPatterns(columnKeys.Select((name, index) => (name, index))
                    .GroupBy(x => x.name, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(x => x.Key, x => values[x.First().index], StringComparer.OrdinalIgnoreCase),
                    request.FilterPatterns, request.UseRegex, request.MatchAll)).ToArray();
            var result = new AuditReportSection
            {
                Name = null, Columns = columns, TotalCount = renderedRows.Length, Rows = renderedRows
            };
            return new AuditReportResultSet { Sections = new[] { result } };
        }
    }
}
