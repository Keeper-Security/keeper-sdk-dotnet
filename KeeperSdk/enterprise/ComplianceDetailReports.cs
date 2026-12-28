using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Enterprise.ReportingPlugin;
using KeeperSecurity.Enterprise.AuditLogCommands;

namespace KeeperSecurity.Enterprise
{
    public static class ComplianceDetailReportExtensions
    {
        public static async Task<ComplianceTabularResult> GenerateComplianceTeamReportAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, ComplianceReportRequestOptions options,
            IReportingStorage storage = null)
        {
            ComplianceReportExtensions.Validate(enterprise, data, options);
            var snapshot = await ComplianceReportExtensions.BuildSnapshotAsync(enterprise, data, options, storage);
            var selectedUsers = ComplianceReportExtensions.SelectOwners(data, snapshot, options);
            var teamLookup = data.Teams.ToDictionary(x => x.Uid, StringComparer.Ordinal);
            var fields = options.ShowTeamUsers
                ? new[] { "team_name", "team_uid", "shared_folder_name", "shared_folder_uid", "permissions", "records", "team_users" }
                : new[] { "team_name", "team_uid", "shared_folder_name", "shared_folder_uid", "permissions", "records" };
            var rows = new List<IReadOnlyDictionary<string, object>>();
            foreach (var folder in snapshot.Folders.Values.OrderBy(x => x.Uid, StringComparer.Ordinal))
            {
                var userMatch = folder.Users.Overlaps(selectedUsers) || folder.Teams.Any(uid =>
                    snapshot.TeamUsers.TryGetValue(uid, out var members) && members.Overlaps(selectedUsers));
                if (!userMatch && (options.Usernames?.Count > 0 || !string.IsNullOrWhiteSpace(options.Node))) continue;
                foreach (var teamUid in folder.Teams.OrderBy(x => x, StringComparer.Ordinal))
                {
                    if (!teamLookup.TryGetValue(teamUid, out var team)) continue;
                    if (options.Teams?.Count > 0 && !options.Teams.Any(x =>
                            string.Equals(x, teamUid, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(x, team.Name, StringComparison.OrdinalIgnoreCase)) &&
                        !options.ResolveTeams) continue;
                    var permissions = new List<string>();
                    if (!team.RestrictSharing) permissions.Add("Can Share");
                    if (!team.RestrictEdit) permissions.Add("Can Edit");
                    var row = new Dictionary<string, object>
                    {
                        ["team_name"] = team.Name,
                        ["team_uid"] = teamUid,
                        ["shared_folder_name"] = "",
                        ["shared_folder_uid"] = folder.Uid,
                        ["permissions"] = permissions.Count > 0 ? string.Join(", ", permissions) : "Read Only",
                        ["records"] = folder.Records.Count
                    };
                    if (options.ShowTeamUsers)
                        row["team_users"] = snapshot.TeamUsers.TryGetValue(teamUid, out var members)
                            ? members.Where(snapshot.Users.ContainsKey).Select(id => snapshot.Users[id].Email)
                                .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray()
                            : Array.Empty<string>();
                    if (ComplianceReportExtensions.MatchesPatterns(row, options)) rows.Add(row);
                }
            }
            return new ComplianceTabularResult { Columns = fields, Rows = rows };
        }

        public static async Task<ComplianceTabularResult> GenerateComplianceSharedFolderReportAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, ComplianceReportRequestOptions options,
            IReportingStorage storage = null)
        {
            ComplianceReportExtensions.Validate(enterprise, data, options);
            var snapshot = await ComplianceReportExtensions.BuildSnapshotAsync(enterprise, data, options, storage);
            var selectedUsers = ComplianceReportExtensions.SelectOwners(data, snapshot, options);
            var teamLookup = data.Teams.ToDictionary(x => x.Uid, x => x.Name, StringComparer.Ordinal);
            var columns = new[] { "shared_folder_uid", "team_uid", "team_name", "record_uid", "email" };
            var rows = new List<IReadOnlyDictionary<string, object>>();
            foreach (var folder in snapshot.Folders.Values.OrderBy(x => x.Uid, StringComparer.Ordinal))
            {
                var teamIds = folder.Teams.Where(uid => options.Teams == null || options.Teams.Count == 0 ||
                    options.Teams.Any(x => string.Equals(x, uid, StringComparison.OrdinalIgnoreCase) ||
                        teamLookup.TryGetValue(uid, out var name) &&
                        string.Equals(x, name, StringComparison.OrdinalIgnoreCase))).ToArray();
                if (options.Teams?.Count > 0 && teamIds.Length == 0 && !options.ResolveTeams) continue;
                var users = folder.Users.Where(id => options.Usernames == null || options.Usernames.Count == 0 ||
                    selectedUsers.Contains(id)).Where(snapshot.Users.ContainsKey)
                    .Select(id => snapshot.Users[id].Email).ToList();
                if (options.ShowTeamUsers)
                    users.AddRange(teamIds.Where(snapshot.TeamUsers.ContainsKey)
                        .SelectMany(uid => snapshot.TeamUsers[uid]).Where(snapshot.Users.ContainsKey)
                        .Select(id => "(TU)" + snapshot.Users[id].Email));
                if (!users.Any() && (options.Usernames?.Count > 0 || !string.IsNullOrWhiteSpace(options.Node)))
                    continue;
                var row = new Dictionary<string, object>
                {
                    ["shared_folder_uid"] = folder.Uid,
                    ["team_uid"] = teamIds,
                    ["team_name"] = teamIds.Select(uid => teamLookup.TryGetValue(uid, out var name) ? name : "").ToArray(),
                    ["record_uid"] = folder.Records.OrderBy(x => x, StringComparer.Ordinal).ToArray(),
                    ["email"] = users.Distinct(StringComparer.OrdinalIgnoreCase)
                        .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray()
                };
                if (ComplianceReportExtensions.MatchesPatterns(row, options)) rows.Add(row);
            }
            return new ComplianceTabularResult { Columns = columns, Rows = rows };
        }

        public static async Task<ComplianceTabularResult> GenerateComplianceRecordAccessReportAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, ComplianceReportRequestOptions options,
            IReportingStorage storage = null)
        {
            ComplianceReportExtensions.Validate(enterprise, data, options);
            if (options.ReportType != "history" && options.ReportType != "vault")
                throw new ArgumentException("ReportType must be history or vault.", nameof(options));
            var snapshot = await ComplianceReportExtensions.BuildSnapshotAsync(enterprise, data, options, storage);
            var allowed = ComplianceReportExtensions.SelectOwners(data, snapshot, options);
            var selected = ResolveEmails(data, options.Emails)
                .Where(x => allowed.Contains(x.Id)).ToArray();
            var columns = options.Aging
                ? new[] { "vault_owner", "record_uid", "record_title", "record_type", "record_url",
                    "has_attachments", "in_trash", "record_owner", "ip_address", "device", "last_access",
                    "created", "last_pw_change", "last_modified", "last_rotation" }
                : new[] { "vault_owner", "record_uid", "record_title", "record_type", "record_url",
                    "has_attachments", "in_trash", "record_owner", "ip_address", "device", "last_access" };
            var rows = new List<IReadOnlyDictionary<string, object>>();
            foreach (var user in selected)
            {
                var accessible = options.ReportType == "vault"
                    ? ComplianceReportExtensions.AccessibleRecords(snapshot, user.Id) : null;
                var filter = new ReportFilter { Username = new[] { user.Email } };
                if (accessible != null)
                {
                    if (accessible.Count == 0) continue;
                    filter.RecordUid = accessible.ToArray();
                }
                var audit = await enterprise.Auth.GenerateAuditReportQueryAsync(new AuditReportQueryRequest
                {
                    ReportType = "span", Aggregate = new[] { "last_created" },
                    Columns = new[] { "record_uid", "ip_address", "keeper_version" },
                    Filter = filter, Limit = -1
                });
                var events = audit.Where(x => x.Fields.TryGetValue("record_uid", out var value) && value != null)
                    .GroupBy(x => Convert.ToString(x.Fields["record_uid"], CultureInfo.InvariantCulture),
                        StringComparer.Ordinal)
                    .ToDictionary(x => x.Key, x => x.OrderByDescending(y => Created(y.Fields)).First().Fields,
                        StringComparer.Ordinal);
                var uids = accessible ?? new HashSet<string>(events.Keys, StringComparer.Ordinal);
                foreach (var uid in uids.OrderBy(x => x, StringComparer.Ordinal))
                {
                    snapshot.Records.TryGetValue(uid, out var record);
                    events.TryGetValue(uid, out var auditRow);
                    var ownerId = record?.Owners.OrderBy(x => x).FirstOrDefault() ?? 0;
                    var ownerName = snapshot.Users.TryGetValue(ownerId, out var owner) ? owner.Email : "";
                    var row = new Dictionary<string, object>
                    {
                        ["vault_owner"] = user.Email, ["record_uid"] = uid,
                        ["record_title"] = record?.Title ?? "", ["record_type"] = record?.RecordType ?? "",
                        ["record_url"] = record?.Url?.TrimEnd('/') ?? "", ["has_attachments"] = record?.HasAttachments,
                        ["in_trash"] = record?.InTrash ?? false, ["record_owner"] = ownerName,
                        ["ip_address"] = Field(auditRow, "ip_address"),
                        ["device"] = Field(auditRow, "keeper_version"),
                        ["last_access"] = Created(auditRow) > 0
                            ? DateTimeOffset.FromUnixTimeSeconds(Created(auditRow)).LocalDateTime : (DateTime?)null
                    };
                    if (options.Aging) ComplianceReportExtensions.AddAging(row, record?.Aging);
                    if (ComplianceReportExtensions.MatchesPatterns(row, options)) rows.Add(row);
                }
            }
            return new ComplianceTabularResult { Columns = columns, Rows = rows };
        }

        private static EnterpriseUser[] ResolveEmails(EnterpriseData data, IReadOnlyCollection<string> emails)
        {
            var values = emails?.Count > 0 ? emails : new[] { "@all" };
            var selected = new Dictionary<long, EnterpriseUser>();
            foreach (var value in values)
            {
                if (string.Equals(value, "@all", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (var user in data.Users.Where(x => x.UserStatus == UserStatus.Active))
                        selected[user.Id] = user;
                }
                else if (long.TryParse(value, out var id) && data.TryGetUserById(id, out var byId))
                    selected[id] = byId;
                else if (data.TryGetUserByEmail(value, out var byEmail))
                    selected[byEmail.Id] = byEmail;
                else throw new ArgumentException($"Enterprise user '{value}' was not found.", nameof(emails));
            }
            return selected.Values.OrderBy(x => x.Email, StringComparer.OrdinalIgnoreCase).ToArray();
        }

        private static string Field(IReadOnlyDictionary<string, object> row, string key) =>
            row != null && row.TryGetValue(key, out var value)
                ? Convert.ToString(value, CultureInfo.InvariantCulture) ?? "" : "";

        private static long Created(IReadOnlyDictionary<string, object> row) =>
            long.TryParse(Field(row, "last_created"), NumberStyles.Integer, CultureInfo.InvariantCulture,
                out var value) ? value : 0;
    }
}
