using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Enterprise;
using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Enterprise.ReportingPlugin;
using KeeperSecurity.Utils;

namespace KeeperSecurity.Enterprise
{
    public sealed class ComplianceReportRequestOptions
    {
        public IRoleData RoleData { get; set; }
        public bool Rebuild { get; set; }
        public bool NoRebuild { get; set; }
        public bool NoCache { get; set; }
        public string Node { get; set; }
        public IReadOnlyCollection<string> Usernames { get; set; }
        public IReadOnlyCollection<string> Teams { get; set; }
        public IReadOnlyCollection<string> Patterns { get; set; }
        public bool Regex { get; set; }
        public bool PatternMatchAll { get; set; }
        public IReadOnlyCollection<string> JobTitles { get; set; }
        public IReadOnlyCollection<string> Records { get; set; }
        public IReadOnlyCollection<string> Urls { get; set; }
        public bool Shared { get; set; }
        public bool DeletedItems { get; set; }
        public bool ActiveItems { get; set; }
        public bool Aging { get; set; }
        public bool ShowTeamUsers { get; set; }
        public bool ResolveTeams { get; set; }
        public IReadOnlyCollection<string> Emails { get; set; }
        public string ReportType { get; set; } = "history";
    }

    public sealed class ComplianceTabularResult
    {
        public IReadOnlyList<string> Columns { get; internal set; }
        public IReadOnlyList<IReadOnlyDictionary<string, object>> Rows { get; internal set; }
    }

    internal sealed class ComplianceUserSnapshot
    {
        public long Id { get; set; }
        public string Email { get; set; }
        public string Name { get; set; }
        public string JobTitle { get; set; }
        public long NodeId { get; set; }
    }

    internal sealed class ComplianceRecordSnapshot
    {
        public string Uid { get; set; }
        public string Title { get; set; }
        public string RecordType { get; set; }
        public string Url { get; set; }
        public bool Shared { get; set; }
        public bool InTrash { get; set; }
        public bool HasAttachments { get; set; }
        public string Permissions { get; set; }
        public int PermissionBits { get; set; }
        public HashSet<long> Owners { get; } = new HashSet<long>();
        public Dictionary<long, int> UserPermissions { get; } = new Dictionary<long, int>();
        public HashSet<string> FolderUids { get; } = new HashSet<string>(StringComparer.Ordinal);
        public RecordAgingInfo Aging { get; set; }
    }

    internal sealed class ComplianceFolderSnapshot
    {
        public string Uid { get; set; }
        public HashSet<long> Users { get; } = new HashSet<long>();
        public HashSet<string> Teams { get; } = new HashSet<string>(StringComparer.Ordinal);
        public HashSet<string> Records { get; } = new HashSet<string>(StringComparer.Ordinal);
    }

    internal sealed class ComplianceSnapshot
    {
        public Dictionary<long, ComplianceUserSnapshot> Users { get; } = new Dictionary<long, ComplianceUserSnapshot>();
        public Dictionary<string, ComplianceRecordSnapshot> Records { get; } =
            new Dictionary<string, ComplianceRecordSnapshot>(StringComparer.Ordinal);
        public Dictionary<string, ComplianceFolderSnapshot> Folders { get; } =
            new Dictionary<string, ComplianceFolderSnapshot>(StringComparer.Ordinal);
        public Dictionary<string, HashSet<long>> TeamUsers { get; } =
            new Dictionary<string, HashSet<long>>(StringComparer.Ordinal);
        public Dictionary<long, HashSet<string>> AccessByUser { get; } =
            new Dictionary<long, HashSet<string>>();
    }

    public static class ComplianceReportExtensions
    {
        private static readonly string[] BaseColumns =
            { "record_uid", "title", "type", "username", "permissions", "url", "in_trash", "shared_folder_uid" };
        private static readonly string[] AgingColumns =
            { "created", "last_pw_change", "last_modified", "last_rotation" };

        public static async Task<ComplianceTabularResult> GenerateComplianceReportRowsAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, ComplianceReportRequestOptions options,
            IReportingStorage storage = null)
        {
            Validate(enterprise, data, options);
            if (options.DeletedItems && options.ActiveItems)
                throw new ArgumentException("DeletedItems and ActiveItems are mutually exclusive.", nameof(options));
            var snapshot = await BuildSnapshotAsync(enterprise, data, options, storage);
            var owners = SelectOwners(data, snapshot, options);
            var columns = options.Aging ? BaseColumns.Concat(AgingColumns).ToArray() : BaseColumns;
            var recordRefs = options.Records?.Where(x => !string.IsNullOrWhiteSpace(x)).ToArray();
            var urls = options.Urls?.Where(x => !string.IsNullOrWhiteSpace(x)).ToArray();
            var rows = new List<IReadOnlyDictionary<string, object>>();
            foreach (var record in snapshot.Records.Values.OrderBy(x => x.Uid, StringComparer.Ordinal))
            {
                if (options.Shared && !record.Shared || options.DeletedItems && !record.InTrash ||
                    options.ActiveItems && record.InTrash) continue;
                if (recordRefs?.Length > 0 && !recordRefs.Any(x => MatchesRecord(record, x))) continue;
                if (urls?.Length > 0 && !urls.Any(x => (record.Url ?? "").IndexOf(x,
                        StringComparison.OrdinalIgnoreCase) >= 0)) continue;
                foreach (var ownerId in record.Owners.OrderBy(x => x))
                {
                    if (!owners.Contains(ownerId) || !snapshot.Users.TryGetValue(ownerId, out var owner)) continue;
                    var row = new Dictionary<string, object>
                    {
                        ["record_uid"] = record.Uid, ["title"] = record.Title,
                        ["type"] = record.RecordType, ["username"] = owner.Email,
                        ["permissions"] = record.Permissions ?? (record.Shared ? "Shared" : "Owner"),
                        ["url"] = record.Url, ["in_trash"] = record.InTrash,
                        ["shared_folder_uid"] = record.FolderUids.OrderBy(x => x).ToArray()
                    };
                    if (options.Aging) AddAging(row, record.Aging);
                    if (MatchesPatterns(row, options)) rows.Add(row);
                }
            }
            return new ComplianceTabularResult { Columns = columns, Rows = rows };
        }

        public static async Task<ComplianceTabularResult> GenerateComplianceSummaryReportAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, ComplianceReportRequestOptions options,
            IReportingStorage storage = null)
        {
            Validate(enterprise, data, options);
            var snapshot = await BuildSnapshotAsync(enterprise, data, options, storage);
            var owners = SelectOwners(data, snapshot, options);
            var columns = new[] { "email", "total_items", "total_owned", "active_owned", "deleted_owned" };
            var rows = new List<IReadOnlyDictionary<string, object>>();
            var ownedByUser = snapshot.Records.Values.SelectMany(record => record.Owners.Select(owner =>
                    new { owner, record }))
                .GroupBy(x => x.owner).ToDictionary(x => x.Key, x => x.Select(y => y.record).ToArray());
            foreach (var userId in owners.OrderBy(id => snapshot.Users[id].Email, StringComparer.OrdinalIgnoreCase))
            {
                var owned = ownedByUser.TryGetValue(userId, out var ownerRecords)
                    ? ownerRecords : Array.Empty<ComplianceRecordSnapshot>();
                var accessible = AccessibleRecords(snapshot, userId);
                var row = new Dictionary<string, object>
                {
                    ["email"] = snapshot.Users[userId].Email,
                    ["total_items"] = accessible.Count,
                    ["total_owned"] = owned.Length,
                    ["active_owned"] = owned.Count(x => !x.InTrash),
                    ["deleted_owned"] = owned.Count(x => x.InTrash)
                };
                if (MatchesPatterns(row, options)) rows.Add(row);
            }
            return new ComplianceTabularResult { Columns = columns, Rows = rows };
        }

        internal static void Validate(EnterpriseLoader enterprise, EnterpriseData data,
            ComplianceReportRequestOptions options)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (data == null) throw new ArgumentNullException(nameof(data));
            if (options == null) throw new ArgumentNullException(nameof(options));
            if (options.Rebuild && options.NoRebuild)
                throw new ArgumentException("Rebuild and NoRebuild are mutually exclusive.", nameof(options));
            if (enterprise.EcPrivateKey == null || enterprise.EcPrivateKey.Length == 0)
                throw new InvalidOperationException("Enterprise EC key is required for compliance reporting.");
            EnsureComplianceAccess(enterprise, data, options.RoleData);
        }

        internal static void EnsureComplianceAccess(EnterpriseLoader enterprise, EnterpriseData data,
            IRoleData roleData)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (data == null) throw new ArgumentNullException(nameof(data));
            if (data.EnterpriseLicense?.AddOns?.Any(addon =>
                    string.Equals(addon.Name, "compliance_report", StringComparison.OrdinalIgnoreCase) &&
                    (addon.Enabled || addon.IncludedInProduct)) != true)
                throw new InvalidOperationException("The compliance_report add-on is required.");
            if (roleData == null || !roleData.HasPrivilege(data, enterprise.Auth.Username,
                    "RUN_COMPLIANCE_REPORTS"))
                throw new InvalidOperationException("RUN_COMPLIANCE_REPORTS privilege is required.");
        }

        internal static async Task<ComplianceSnapshot> BuildSnapshotAsync(EnterpriseLoader enterprise,
            EnterpriseData data, ComplianceReportRequestOptions options, IReportingStorage storage)
        {
            var key = CryptoUtils.LoadEcPrivateKey(enterprise.EcPrivateKey);
            var plugin = new ReportingPlugin.ReportingPlugin(data, options.NoCache ? null : storage, key);
            var report = await plugin.GenerateComplianceReportAsync(enterprise.Auth,
                new ComplianceReportConfig { Rebuild = options.Rebuild, NoRebuild = options.NoRebuild,
                    IncludeAging = options.Aging });
            if (!string.IsNullOrWhiteSpace(report.ErrorMessage))
                throw new InvalidOperationException(report.ErrorMessage);
            var snapshot = new ComplianceSnapshot();
            var usersByEmail = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (var user in data.Users)
            {
                snapshot.Users[user.Id] = new ComplianceUserSnapshot
                {
                    Id = user.Id, Email = user.Email, Name = user.DisplayName,
                    NodeId = user.ParentNodeId
                };
                if (!string.IsNullOrWhiteSpace(user.Email)) usersByEmail[user.Email] = user.Id;
            }
            foreach (var entry in report.Entries)
            {
                if (string.IsNullOrWhiteSpace(entry.RecordUid)) continue;
                if (!snapshot.Records.TryGetValue(entry.RecordUid, out var record))
                {
                    record = new ComplianceRecordSnapshot
                    {
                        Uid = entry.RecordUid, Title = entry.Title, RecordType = entry.RecordType,
                        Url = entry.Url, Shared = entry.Shared, InTrash = entry.InTrash,
                        Permissions = entry.Permissions, PermissionBits = entry.PermissionBits
                    };
                    if (report.AgingData.TryGetValue(entry.RecordUid, out var aging)) record.Aging = aging;
                    snapshot.Records[entry.RecordUid] = record;
                }
                if (usersByEmail.TryGetValue(entry.Owner ?? "", out var ownerId)) record.Owners.Add(ownerId);
                foreach (var folderUid in entry.SharedFolderUids ?? new List<string>())
                    if (!string.IsNullOrWhiteSpace(folderUid)) record.FolderUids.Add(folderUid);
            }
            var recordUids = snapshot.Records.Keys.ToArray();
            for (var offset = 0; offset < recordUids.Length; offset += 1000)
            {
                var batch = recordUids.Skip(offset).Take(1000).ToArray();
                var owners = batch.SelectMany(uid => snapshot.Records[uid].Owners).Distinct().ToArray();
                if (owners.Length == 0) continue;
                for (var userOffset = 0; userOffset < owners.Length; userOffset += 5000)
                {
                    var run = new ComplianceReportRun
                    {
                        ReportCriteriaAndFilter = new ComplianceReportCriteriaAndFilter
                        {
                            NodeId = data.RootNode.Id,
                            Criteria = new ComplianceReportCriteria { IncludeNonShared = true }
                        }
                    };
                    run.Users.AddRange(owners.Skip(userOffset).Take(5000));
                    run.Records.AddRange(batch.Select(uid => ByteString.CopyFrom(CryptoUtils.Base64UrlDecode(uid))));
                    var response = await enterprise.Auth.ExecuteAuthRest<ComplianceReportRequest, ComplianceReportResponse>(
                        "enterprise/run_compliance_report", new ComplianceReportRequest
                        {
                            ReportName = "Compliance Report", SaveReport = false, ComplianceReportRun = run
                        });
                    if (response == null)
                        throw new InvalidOperationException("Compliance API returned an empty response.");
                    MergeResponse(snapshot, response);
                }
            }
            foreach (var team in data.Teams)
            {
                if (!snapshot.TeamUsers.TryGetValue(team.Uid, out var members))
                    snapshot.TeamUsers[team.Uid] = members = new HashSet<long>();
                members.UnionWith(data.GetUsersForTeam(team.Uid));
            }
            foreach (var record in snapshot.Records.Values)
            {
                foreach (var userId in record.Owners.Concat(record.UserPermissions.Keys).Distinct())
                    AddAccess(snapshot, userId, record.Uid);
            }
            foreach (var folder in snapshot.Folders.Values)
            {
                var users = folder.Users.Concat(folder.Teams.Where(snapshot.TeamUsers.ContainsKey)
                    .SelectMany(uid => snapshot.TeamUsers[uid])).Distinct();
                foreach (var userId in users)
                    foreach (var recordUid in folder.Records)
                        AddAccess(snapshot, userId, recordUid);
            }
            return snapshot;
        }

        private static void AddAccess(ComplianceSnapshot snapshot, long userId, string recordUid)
        {
            if (!snapshot.AccessByUser.TryGetValue(userId, out var records))
                snapshot.AccessByUser[userId] = records = new HashSet<string>(StringComparer.Ordinal);
            records.Add(recordUid);
        }

        private static void MergeResponse(ComplianceSnapshot snapshot, ComplianceReportResponse response)
        {
            foreach (var profile in response.UserProfiles)
            {
                if (snapshot.Users.TryGetValue(profile.EnterpriseUserId, out var existing))
                {
                    if (!string.IsNullOrWhiteSpace(profile.JobTitle)) existing.JobTitle = profile.JobTitle;
                    continue;
                }
                snapshot.Users[profile.EnterpriseUserId] = new ComplianceUserSnapshot
                    {
                        Id = profile.EnterpriseUserId, Email = profile.Email,
                        Name = profile.FullName, JobTitle = profile.JobTitle
                    };
            }
            foreach (var audit in response.AuditRecords)
            {
                var uid = CryptoUtils.Base64UrlEncode(audit.RecordUid.ToByteArray());
                if (snapshot.Records.TryGetValue(uid, out var record))
                {
                    record.InTrash = audit.InTrash;
                    record.HasAttachments = audit.HasAttachments;
                }
            }
            foreach (var userRecord in response.UserRecords)
                foreach (var permission in userRecord.RecordPermissions)
                {
                    var uid = CryptoUtils.Base64UrlEncode(permission.RecordUid.ToByteArray());
                    if (snapshot.Records.TryGetValue(uid, out var record))
                        record.UserPermissions[userRecord.EnterpriseUserId] = permission.PermissionBits;
                }
            foreach (var folderRecord in response.SharedFolderRecords)
            {
                var folder = GetFolder(snapshot, CryptoUtils.Base64UrlEncode(folderRecord.SharedFolderUid.ToByteArray()));
                foreach (var permission in folderRecord.RecordPermissions)
                {
                    var uid = CryptoUtils.Base64UrlEncode(permission.RecordUid.ToByteArray());
                    folder.Records.Add(uid);
                    if (snapshot.Records.TryGetValue(uid, out var record)) record.FolderUids.Add(folder.Uid);
                }
            }
            foreach (var folderUser in response.SharedFolderUsers)
            {
                var folder = GetFolder(snapshot, CryptoUtils.Base64UrlEncode(folderUser.SharedFolderUid.ToByteArray()));
                foreach (var userId in folderUser.EnterpriseUserIds) folder.Users.Add(userId);
            }
            foreach (var folderTeam in response.SharedFolderTeams)
            {
                var folder = GetFolder(snapshot, CryptoUtils.Base64UrlEncode(folderTeam.SharedFolderUid.ToByteArray()));
                foreach (var teamUid in folderTeam.TeamUids)
                    folder.Teams.Add(CryptoUtils.Base64UrlEncode(teamUid.ToByteArray()));
            }
            foreach (var team in response.AuditTeamUsers)
            {
                var uid = CryptoUtils.Base64UrlEncode(team.TeamUid.ToByteArray());
                if (!snapshot.TeamUsers.TryGetValue(uid, out var members))
                    snapshot.TeamUsers[uid] = members = new HashSet<long>();
                foreach (var userId in team.EnterpriseUserIds) members.Add(userId);
            }
        }

        private static ComplianceFolderSnapshot GetFolder(ComplianceSnapshot snapshot, string uid)
        {
            if (!snapshot.Folders.TryGetValue(uid, out var folder))
                snapshot.Folders[uid] = folder = new ComplianceFolderSnapshot { Uid = uid };
            return folder;
        }

        internal static HashSet<long> SelectOwners(EnterpriseData data, ComplianceSnapshot snapshot,
            ComplianceReportRequestOptions options)
        {
            var selected = new HashSet<long>(data.Users.Select(x => x.Id));
            if (options.Usernames?.Count > 0)
            {
                var names = new HashSet<string>(options.Usernames, StringComparer.OrdinalIgnoreCase);
                selected.IntersectWith(data.Users.Where(x => names.Contains(x.Email)).Select(x => x.Id));
            }
            if (options.Teams?.Count > 0)
            {
                var teamRefs = new HashSet<string>(options.Teams, StringComparer.OrdinalIgnoreCase);
                var teamIds = data.Teams.Where(x => teamRefs.Contains(x.Uid) || teamRefs.Contains(x.Name))
                    .Select(x => x.Uid).ToArray();
                var members = new HashSet<long>(teamIds.SelectMany(uid =>
                    snapshot.TeamUsers.TryGetValue(uid, out var ids) ? ids : Enumerable.Empty<long>()));
                selected.IntersectWith(members);
            }
            if (options.JobTitles?.Count > 0)
            {
                var titles = new HashSet<string>(options.JobTitles, StringComparer.OrdinalIgnoreCase);
                selected.IntersectWith(snapshot.Users.Values.Where(x => titles.Contains(x.JobTitle))
                    .Select(x => x.Id));
            }
            if (!string.IsNullOrWhiteSpace(options.Node))
            {
                var matches = long.TryParse(options.Node, out var nodeId)
                    ? data.Nodes.Where(x => x.Id == nodeId).ToArray()
                    : data.Nodes.Where(x => string.Equals(x.DisplayName, options.Node,
                        StringComparison.OrdinalIgnoreCase)).ToArray();
                if (matches.Length != 1)
                    throw new ArgumentException(matches.Length == 0 ? $"Node '{options.Node}' was not found."
                        : $"Node '{options.Node}' is ambiguous; use its ID.", nameof(options));
                var node = matches[0];
                var nodeIds = new HashSet<long> { node.Id };
                bool added;
                do
                {
                    var previous = nodeIds.Count;
                    foreach (var child in data.Nodes.Where(x => nodeIds.Contains(x.ParentNodeId))) nodeIds.Add(child.Id);
                    added = nodeIds.Count > previous;
                } while (added);
                selected.IntersectWith(data.Users.Where(x => nodeIds.Contains(x.ParentNodeId)).Select(x => x.Id));
            }
            return selected;
        }

        internal static HashSet<string> AccessibleRecords(ComplianceSnapshot snapshot, long userId)
        {
            return snapshot.AccessByUser.TryGetValue(userId, out var records)
                ? records : new HashSet<string>(StringComparer.Ordinal);
        }

        internal static bool MatchesPatterns(IReadOnlyDictionary<string, object> row,
            ComplianceReportRequestOptions options)
        {
            var patterns = options.Patterns?.Where(x => !string.IsNullOrWhiteSpace(x)).ToArray();
            if (patterns == null || patterns.Length == 0) return true;
            var values = row.Values.Select(x => x is IEnumerable<string> list
                ? string.Join(" ", list) : Convert.ToString(x, CultureInfo.InvariantCulture) ?? "").ToArray();
            bool Match(string input)
            {
                var negated = input.StartsWith("not:", StringComparison.OrdinalIgnoreCase);
                if (negated) input = input.Substring(4);
                var regex = input.StartsWith("regex:", StringComparison.OrdinalIgnoreCase);
                if (regex) input = input.Substring(6);
                var exact = input.StartsWith("exact:", StringComparison.OrdinalIgnoreCase);
                if (exact) input = input.Substring(6);
                bool found;
                if (regex || options.Regex && !exact)
                    found = Regex.IsMatch(string.Join(" ", values), input, RegexOptions.IgnoreCase,
                        TimeSpan.FromSeconds(2));
                else if (exact)
                    found = values.Any(x => string.Equals(x, input, StringComparison.OrdinalIgnoreCase));
                else
                    found = values.Any(x => x.IndexOf(input, StringComparison.OrdinalIgnoreCase) >= 0);
                return negated ? !found : found;
            }
            return options.PatternMatchAll ? patterns.All(Match) : patterns.Any(Match);
        }

        internal static void AddAging(Dictionary<string, object> row, RecordAgingInfo aging)
        {
            row["created"] = aging?.CreatedDate;
            row["last_pw_change"] = aging?.LastPasswordChangeDate;
            row["last_modified"] = aging?.LastModifiedDate;
            row["last_rotation"] = aging?.LastRotationDate;
        }

        private static bool MatchesRecord(ComplianceRecordSnapshot record, string value)
        {
            if (string.Equals(record.Uid, value, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(record.Title, value, StringComparison.OrdinalIgnoreCase)) return true;
            if (!value.Contains("*")) return false;
            var regex = "^" + Regex.Escape(value).Replace("\\*", ".*") + "$";
            return Regex.IsMatch(record.Title ?? "", regex, RegexOptions.IgnoreCase,
                TimeSpan.FromSeconds(2));
        }
    }
}
