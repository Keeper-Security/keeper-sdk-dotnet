using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Enterprise;
using KeeperSecurity.Enterprise.AuditLogCommands;
using KeeperSecurity.Enterprise.ReportingPlugin;
using KeeperSecurity.Utils;
using ComplianceReportRequest = Enterprise.ComplianceReportRequest;
using ComplianceReportResponse = Enterprise.ComplianceReportResponse;
using ComplianceReportRun = Enterprise.ComplianceReportRun;
using ComplianceReportCriteriaAndFilter = Enterprise.ComplianceReportCriteriaAndFilter;
using ComplianceReportCriteria = Enterprise.ComplianceReportCriteria;
using Google.Protobuf;

namespace KeeperSecurity.Vault
{
    /// <summary>Selection for the current user's shared-record report.</summary>
    public sealed class SharedRecordsReportOptions
    {
        public bool AllRecords { get; set; }
        public bool ShowTeamUsers { get; set; }
        public IReadOnlyCollection<string> Folders { get; set; }
    }

    /// <summary>One recipient and permission for a shared record.</summary>
    public sealed class SharedRecordsReportRow
    {
        public string Owner { get; set; }
        public string RecordUid { get; set; }
        public string Title { get; set; }
        public string ShareType { get; set; }
        public string SharedTo { get; set; }
        public string Permissions { get; set; }
        public string FolderPath { get; set; }
        public bool AwaitingApproval { get; set; }
        public string SharedFolderUid { get; set; }
    }

    /// <summary>Shared-record rows and ordered data columns.</summary>
    public sealed class SharedRecordsReportResult
    {
        public IReadOnlyList<SharedRecordsReportRow> Rows { get; internal set; }
        public IReadOnlyList<string> Columns { get; internal set; }
        public IReadOnlyList<string> MissingFolders { get; internal set; }
    }

    /// <summary>View requested from the share report.</summary>
    public enum ShareReportView { Summary, RecordDetail, UserRecords, UserFolders, Owner, Folders }

    /// <summary>Options for shared-record and shared-folder reporting.</summary>
    public sealed class ShareReportOptions
    {
        public ShareReportView View { get; set; }
        public IReadOnlyCollection<string> Records { get; set; }
        public IReadOnlyCollection<string> Emails { get; set; }
        public IReadOnlyCollection<string> Containers { get; set; }
        public bool ShowTeamUsers { get; set; }
        public bool Detailed { get; set; }
        public bool IncludeShareDate { get; set; }
    }

    /// <summary>One share report row. The result's Columns select the fields for a view.</summary>
    public sealed class ShareReportRow
    {
        public string SharedTo { get; set; }
        public int? Records { get; set; }
        public int? SharedFolders { get; set; }
        public string Username { get; set; }
        public string RecordOwner { get; set; }
        public string RecordUid { get; set; }
        public string RecordTitle { get; set; }
        public string FolderUid { get; set; }
        public string FolderName { get; set; }
        public string FolderPath { get; set; }
        public string ShareType { get; set; }
        public string Permissions { get; set; }
        public DateTimeOffset? ShareDate { get; set; }
        public string ShareDateText { get; set; }
        public string SharedWith { get; set; }
    }

    /// <summary>Ordered share report data and unresolved record names.</summary>
    public sealed class ShareReportResult
    {
        public ShareReportView View { get; internal set; }
        public string Title { get; internal set; }
        public IReadOnlyList<string> Columns { get; internal set; }
        public IReadOnlyList<ShareReportRow> Rows { get; internal set; }
        public IReadOnlyList<string> MissingRecords { get; internal set; }
        public IReadOnlyList<string> MissingContainers { get; internal set; }
        public IReadOnlyList<string> Warnings { get; internal set; }
    }

    /// <summary>Read-only reports of shares in the current vault.</summary>
    public static class ShareReportExtensions
    {
        /// <summary>Summarizes direct and shared-folder access in the current vault.</summary>
        public static async Task<ShareReportResult> GenerateShareReportAsync(this VaultOnline vault,
            ShareReportOptions options = null, EnterpriseData enterprise = null)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));
            options ??= new ShareReportOptions();
            var missingContainers = new List<string>();
            var selectedFolders = ResolveFolders(vault, options.Containers, missingContainers);
            var selectedFolderUids = selectedFolders == null ? null : new HashSet<string>(
                selectedFolders.Select(x => x.FolderUid), StringComparer.Ordinal);
            var emailFilter = new HashSet<string>(options.Emails ?? Array.Empty<string>(),
                StringComparer.OrdinalIgnoreCase);
            if ((options.View == ShareReportView.UserRecords || options.View == ShareReportView.UserFolders) &&
                emailFilter.Count == 0)
                throw new ArgumentException("At least one email is required for a user view.", nameof(options));
            var records = vault.KeeperRecords.ToArray();
            var recordsByUid = records.GroupBy(x => x.Uid, StringComparer.Ordinal)
                .ToDictionary(x => x.Key, x => x.First(), StringComparer.Ordinal);
            var recordsByTitle = records.Where(x => !string.IsNullOrEmpty(x.Title))
                .GroupBy(x => x.Title, StringComparer.Ordinal)
                .ToDictionary(x => x.Key, x => x.First(), StringComparer.Ordinal);
            var matchingRecords = (options.Records ?? Array.Empty<string>()).Select(name => new
            {
                Name = name,
                Record = name != null && recordsByUid.TryGetValue(name, out var byUid) ? byUid
                    : name != null && recordsByTitle.TryGetValue(name, out var byTitle) ? byTitle : null
            }).ToArray();
            var missing = matchingRecords.Where(x => x.Record == null).Select(x => x.Name).ToArray();
            var recordFilter = new HashSet<string>(matchingRecords.Where(x => x.Record != null)
                .Select(x => x.Record.Uid), StringComparer.Ordinal);
            var rows = new List<ShareReportRow>();
            var view = options.View;
            var title = "Share Report Summary";
            string[] columns;
            if (view == ShareReportView.Folders || view == ShareReportView.UserFolders)
            {
                title = view == ShareReportView.Folders ? "Shared Folders" : "Shared Folders by User";
                columns = view == ShareReportView.Folders
                    ? new[] { "folder_uid", "folder_name", "shared_to", "permissions", "folder_path" }
                    : new[] { "username", "folder_uid", "folder_name" };
                foreach (var folder in vault.SharedFolders)
                {
                    if (selectedFolderUids != null && !selectedFolderUids.Contains(folder.Uid)) continue;
                    var path = GetFolderPath(vault, folder.Uid) ?? folder.Name;
                    foreach (var recipient in folder.UsersPermissions)
                    {
                        var names = ExpandRecipient(recipient, options.ShowTeamUsers, enterprise);
                        foreach (var name in names)
                        {
                            if (view == ShareReportView.UserFolders && !emailFilter.Contains(name)) continue;
                            rows.Add(new ShareReportRow
                            {
                                Username = name, FolderUid = folder.Uid, FolderName = folder.Name,
                                SharedTo = recipient.UserType == UserType.Team && view == ShareReportView.Folders
                                    ? $"(Team) {name}" : name,
                                Permissions = FolderPermissions(recipient), FolderPath = path
                            });
                        }
                    }
                }
            }
            else
            {
                var shared = await vault.GenerateSharedRecordsReportAsync(
                    new SharedRecordsReportOptions { AllRecords = true, ShowTeamUsers = options.ShowTeamUsers,
                        Folders = options.Containers }, enterprise);
                var selected = shared.Rows.Where(row => options.Records == null || options.Records.Count == 0 ||
                    recordFilter.Contains(row.RecordUid))
                    .ToArray();
                switch (view)
                {
                    case ShareReportView.RecordDetail:
                        title = "Record Share Details";
                        columns = new[] { "record_uid", "record_title", "shared_to", "share_type", "permissions", "folder_path" };
                        rows.AddRange(selected.Select(row => ToShareRow(row)));
                        break;
                    case ShareReportView.UserRecords:
                        title = "Shared Records by User";
                        columns = new[] { "username", "record_owner", "record_uid", "record_title" };
                        rows.AddRange(selected.Where(row => emailFilter.Contains(row.SharedTo))
                            .GroupBy(row => (row.SharedTo, row.RecordUid))
                            .Select(group => ToShareRow(group.First())));
                        break;
                    case ShareReportView.Owner:
                        title = "Record Share Report (Owner)";
                        columns = new[] { "record_owner", "record_uid", "record_title", "shared_with", "folder_path" }
                            .Concat(options.IncludeShareDate ? new[] { "share_date" } : Array.Empty<string>()).ToArray();
                        var ownerRows = selected.Where(row => emailFilter.Count == 0 || emailFilter.Contains(row.SharedTo));
                        var ownerGroups = ownerRows.GroupBy(row => row.RecordUid).ToArray();
                        var shareDates = options.IncludeShareDate
                            ? await GetRecordShareDatesAsync(vault, ownerGroups.Select(group => group.Key).ToArray())
                            : new Dictionary<string, DateTimeOffset?>();
                        foreach (var group in ownerGroups)
                        {
                            var first = group.First();
                            var row = ToShareRow(first);
                            row.SharedWith = options.Detailed
                                ? string.Join("\n", group.Select(share => $"{share.SharedTo} => {share.Permissions}"))
                                : group.Count().ToString();
                            if (options.IncludeShareDate)
                            {
                                row.ShareDate = shareDates.TryGetValue(group.Key, out var shareDate) ? shareDate : null;
                                row.ShareDateText = row.ShareDate?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'") ?? "";
                            }
                            rows.Add(row);
                        }
                        break;
                    default:
                        columns = new[] { "shared_to", "records", "shared_folders" };
                        var recordGroups = selected.Where(row => !string.Equals(row.SharedTo, vault.Auth.Username,
                            StringComparison.OrdinalIgnoreCase))
                            .GroupBy(row => row.SharedTo, StringComparer.OrdinalIgnoreCase)
                            .ToDictionary(group => group.Key, group => group.Select(row => row.RecordUid)
                                .Distinct(StringComparer.Ordinal).Count(), StringComparer.OrdinalIgnoreCase);
                        var folderGroups = vault.SharedFolders.SelectMany(folder => folder.UsersPermissions
                                .SelectMany(recipient => ExpandRecipient(recipient, options.ShowTeamUsers, enterprise)
                                    .Select(name => (Name: name, FolderUid: folder.Uid))))
                            .Where(x => !string.Equals(x.Name, vault.Auth.Username, StringComparison.OrdinalIgnoreCase))
                            .GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
                            .ToDictionary(group => group.Key,
                                group => group.Select(x => x.FolderUid).Distinct(StringComparer.Ordinal).Count(),
                                StringComparer.OrdinalIgnoreCase);
                        foreach (var target in recordGroups.Keys.Union(folderGroups.Keys,
                            StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                            if (emailFilter.Count == 0 || emailFilter.Contains(target))
                                rows.Add(new ShareReportRow
                                {
                                    SharedTo = target,
                                    Records = recordGroups.TryGetValue(target, out var count) ? count : (int?)null,
                                    SharedFolders = folderGroups.TryGetValue(target, out var folderCount)
                                        ? folderCount : (int?)null
                                });
                        break;
                }
            }
            return new ShareReportResult
            {
                View = view, Title = title, Columns = columns, Rows = rows,
                MissingRecords = missing, MissingContainers = missingContainers, Warnings = Array.Empty<string>()
            };
        }

        private static async Task<Dictionary<string, DateTimeOffset?>> GetRecordShareDatesAsync(
            VaultOnline vault, IReadOnlyList<string> recordUids)
        {
            var latest = new Dictionary<(string RecordUid, string Target), (string Type, long Created)>();
            for (var offset = 0; offset < recordUids.Count; offset += 1000)
            {
                var report = await vault.Auth.GetAuditReportRowsAsync(new GetAuditEventReportsCommand
                {
                    ReportType = "raw", Order = "descending",
                    Filter = new ReportFilter
                    {
                        EventTypes = new[] { "share", "record_share_outside_user", "remove_share",
                            "folder_add_team", "folder_remove_team", "folder_add_record", "folder_remove_record" },
                        RecordUid = recordUids.Skip(offset).Take(1000).ToArray()
                    }
                }, int.MaxValue, TimeZoneInfo.Utc);
                foreach (var item in report)
                {
                    var recordUid = item.TryGetValue("record_uid", out var uid) ? uid?.ToString() : null;
                    var type = item.TryGetValue("audit_event_type", out var t) ? t?.ToString() : null;
                    var target = item.TryGetValue("to_username", out var toUser) && toUser != null
                        ? "user:" + toUser : item.TryGetValue("shared_folder_uid", out var folder) && folder != null
                            ? "folder:" + folder : null;
                    if (string.IsNullOrEmpty(recordUid) || target == null ||
                        !item.TryGetValue("created", out var timestamp) ||
                        !long.TryParse(timestamp?.ToString(), out var created)) continue;
                    var key = (recordUid, target);
                    if (!latest.TryGetValue(key, out var current) || created > current.Created)
                        latest[key] = (type, created);
                }
            }
            return latest.Where(pair => pair.Value.Type == "share" ||
                    pair.Value.Type == "record_share_outside_user" || pair.Value.Type == "folder_add_record")
                .Where(pair => pair.Value.Created >= 946684800)
                .GroupBy(pair => pair.Key.RecordUid, StringComparer.Ordinal)
                .ToDictionary(group => group.Key,
                    group => (DateTimeOffset?)DateTimeOffset.FromUnixTimeSeconds(group.Min(pair => pair.Value.Created)),
                    StringComparer.Ordinal);
        }

        private static ShareReportRow ToShareRow(SharedRecordsReportRow row) => new ShareReportRow
        {
            Username = row.SharedTo, RecordOwner = row.Owner, RecordUid = row.RecordUid,
            RecordTitle = row.Title, SharedTo = row.AwaitingApproval ? row.SharedTo + " (pending)" : row.SharedTo,
            ShareType = row.ShareType, Permissions = row.Permissions, FolderPath = row.FolderPath
        };

        private static IEnumerable<string> ExpandRecipient(SharedFolderPermission recipient,
            bool showTeamUsers, EnterpriseData enterprise)
        {
            if (!showTeamUsers || recipient.UserType != UserType.Team || enterprise == null)
                return new[] { recipient.Name };
            var users = enterprise.GetUsersForTeam(recipient.Uid)
                .Select(id => enterprise.TryGetUserById(id, out var user) ? user.Email : null)
                .Where(email => !string.IsNullOrWhiteSpace(email)).ToArray();
            return users.Length > 0 ? users : new[] { recipient.Name };
        }

        private static string FolderPermissions(SharedFolderPermission recipient)
        {
            if (recipient.ManageUsers && recipient.ManageRecords) return "Can Manage Users & Manage Records";
            if (recipient.ManageUsers) return "Can Manage Users";
            if (recipient.ManageRecords) return "Can Manage Records";
            return "No User Permissions";
        }
        /// <summary>Returns the direct and shared-folder recipients of owned shared records.</summary>
        public static async Task<SharedRecordsReportResult> GenerateSharedRecordsReportAsync(
            this VaultOnline vault, SharedRecordsReportOptions options = null, EnterpriseData enterprise = null)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));
            options ??= new SharedRecordsReportOptions();
            var allowedVersions = options.AllRecords ? new HashSet<int> { 0, 1, 2, 3, 5, 6 } : new HashSet<int> { 2, 3 };
            var missingFolders = new List<string>();
            var selectedFolders = ResolveFolders(vault, options.Folders, missingFolders);
            var columns = (options.AllRecords ? new[] { "owner" } : Array.Empty<string>())
                .Concat(new[] { "record_uid", "title", "share_type", "shared_to", "permissions", "folder_path" }).ToArray();
            var folderRecordUids = selectedFolders == null ? null : new HashSet<string>(
                selectedFolders.SelectMany(x => x.Records), StringComparer.Ordinal);
            var records = vault.KeeperRecords.Where(record => record.Shared && allowedVersions.Contains(record.Version) &&
                (options.AllRecords || record.Owner) &&
                (folderRecordUids == null || folderRecordUids.Contains(record.Uid)))
                .GroupBy(record => record.Uid, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.First(), StringComparer.Ordinal);
            if (records.Count == 0) return new SharedRecordsReportResult
            {
                Rows = Array.Empty<SharedRecordsReportRow>(), Columns = columns, MissingFolders = missingFolders
            };

            var shares = new Dictionary<string, RecordSharePermissions>(StringComparer.Ordinal);
            var recordUids = records.Keys.ToArray();
            for (var offset = 0; offset < recordUids.Length; offset += 1000)
                foreach (var share in await vault.GetSharesForRecords(recordUids.Skip(offset).Take(1000)))
                    shares[share.RecordUid] = share;

            var paths = BuildRecordPaths(vault, selectedFolders);
            var rows = new List<SharedRecordsReportRow>();
            var currentUser = vault.Auth.Username;
            foreach (var record in records.Values)
            {
                if (!shares.TryGetValue(record.Uid, out var share)) continue;
                var owner = share.UserPermissions?.FirstOrDefault(x => x.Owner)?.Username ??
                    (record.Owner ? currentUser : null);
                var path = paths.TryGetValue(record.Uid, out var folderPaths)
                    ? string.Join("\n", folderPaths) : "";
                void Add(string type, string target, bool canEdit, bool canShare, string folderPath,
                    bool awaitingApproval = false, string sharedFolderUid = null)
                {
                    rows.Add(new SharedRecordsReportRow
                    {
                        Owner = owner, RecordUid = record.Uid, Title = record.Title,
                        ShareType = type, SharedTo = target,
                        Permissions = Permissions(canEdit, canShare), FolderPath = folderPath,
                        AwaitingApproval = awaitingApproval, SharedFolderUid = sharedFolderUid
                    });
                }
                foreach (var permission in share.UserPermissions ?? Array.Empty<UserRecordPermissions>())
                {
                    if (permission.Owner || (!options.AllRecords &&
                        string.Equals(permission.Username, currentUser, StringComparison.OrdinalIgnoreCase))) continue;
                    Add("Direct Share", permission.Username, permission.CanEdit, permission.CanShare,
                        path, permission.AwaitingApproval);
                }
                foreach (var permission in share.SharedFolderPermissions ?? Array.Empty<SharedFolderRecordPermissions>())
                {
                    if (!vault.TryGetSharedFolder(permission.SharedFolderUid, out var folder))
                    {
                        Add("Share Folder", "***", permission.CanEdit, permission.CanShare,
                            permission.SharedFolderUid, sharedFolderUid: permission.SharedFolderUid);
                        continue;
                    }
                    var folderPath = GetFolderPath(vault, folder.Uid) ?? folder.Name;
                    foreach (var recipient in folder.UsersPermissions)
                    {
                        var team = recipient.UserType == UserType.Team;
                        if (!team && !options.AllRecords &&
                            string.Equals(recipient.Name, currentUser, StringComparison.OrdinalIgnoreCase)) continue;
                        if (team && options.ShowTeamUsers && enterprise != null)
                        {
                            var members = enterprise.GetUsersForTeam(recipient.Uid)
                                .Select(id => enterprise.TryGetUserById(id, out var user) ? user.Email : null)
                                .Where(email => !string.IsNullOrWhiteSpace(email)).ToArray();
                            if (members.Length > 0)
                            {
                                foreach (var member in members)
                                    Add("Share Team Folder", $"({recipient.Name}) {member}",
                                        permission.CanEdit, permission.CanShare, folderPath,
                                        sharedFolderUid: permission.SharedFolderUid);
                                continue;
                            }
                        }
                        Add(team ? "Share Team Folder" : "Share Folder", recipient.Name,
                            permission.CanEdit, permission.CanShare, folderPath,
                            sharedFolderUid: permission.SharedFolderUid);
                    }
                }
            }
            return new SharedRecordsReportResult { Rows = rows, Columns = columns, MissingFolders = missingFolders };
        }

        private static HashSet<FolderNode> ResolveFolders(VaultOnline vault,
            IReadOnlyCollection<string> requested, List<string> missing)
        {
            if (requested == null || requested.Count == 0) return null;
            var result = new HashSet<FolderNode>();
            foreach (var input in requested)
            {
                var matched = vault.Folders.Where(folder =>
                    string.Equals(folder.FolderUid, input, StringComparison.Ordinal) ||
                    string.Equals(folder.Name, input, StringComparison.Ordinal) ||
                    string.Equals(GetFolderPath(vault, folder.FolderUid), input, StringComparison.Ordinal)).ToArray();
                foreach (var folder in matched) result.Add(folder);
                if (matched.Length == 0) missing.Add(input);
            }
            return result;
        }

        private static Dictionary<string, List<string>> BuildRecordPaths(VaultOnline vault, HashSet<FolderNode> selected)
        {
            var paths = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            foreach (var folder in selected != null ? (IEnumerable<FolderNode>)selected : vault.Folders)
                foreach (var uid in folder.Records)
                {
                    if (!paths.TryGetValue(uid, out var list)) paths[uid] = list = new List<string>();
                    var path = GetFolderPath(vault, folder.FolderUid);
                    if (!string.IsNullOrEmpty(path) && !list.Contains(path)) list.Add(path);
                }
            return paths;
        }

        private static string GetFolderPath(VaultOnline vault, string uid)
        {
            var names = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            while (!string.IsNullOrEmpty(uid) && seen.Add(uid) && vault.TryGetFolder(uid, out var folder))
            {
                if (!string.IsNullOrEmpty(folder.Name)) names.Add(folder.Name);
                uid = folder.ParentUid;
            }
            names.Reverse();
            return string.Join("\\", names);
        }

        private static string Permissions(bool canEdit, bool canShare)
        {
            if (canEdit && canShare) return "Can Share & Edit";
            if (canEdit) return "Can Edit";
            if (canShare) return "Can Share";
            return "Read Only";
        }
    }
}

namespace KeeperSecurity.Vault
{
    public sealed class ExternalSharesReportOptions
    {
        public IRoleData RoleData { get; set; }
        public string ShareType { get; set; } = "all";
        public bool RefreshData { get; set; }
    }

    public sealed class ExternalSharesReportRow
    {
        public string Uid { get; set; }
        public string Name { get; set; }
        public string Type { get; set; }
        public string SharedTo { get; set; }
        public string Permissions { get; set; }
    }

    public sealed class ExternalSharesRemovalResult
    {
        public int Removed { get; internal set; }
        public int Failed { get; internal set; }
        public IReadOnlyList<string> Errors { get; internal set; }
    }

    public static class ExternalSharesReportExtensions
    {
        public static async Task<IReadOnlyList<ExternalSharesReportRow>> GenerateExternalSharesReportAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, ExternalSharesReportOptions options = null)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (data == null) throw new ArgumentNullException(nameof(data));
            options ??= new ExternalSharesReportOptions();
            if (options.ShareType != "all" && options.ShareType != "direct" &&
                options.ShareType != "shared-folder")
                throw new ArgumentException("ShareType must be direct, shared-folder, or all.", nameof(options));
            ComplianceReportExtensions.EnsureComplianceAccess(enterprise, data, options.RoleData);
            if (enterprise.EcPrivateKey == null || enterprise.EcPrivateKey.Length == 0)
                throw new InvalidOperationException("The enterprise EC key is required for external shares reporting.");
            var key = CryptoUtils.LoadEcPrivateKey(enterprise.EcPrivateKey);
            var plugin = new ReportingPlugin(data, null, key);
            var baseReport = await plugin.GenerateComplianceReportAsync(enterprise.Auth,
                new ComplianceReportConfig { SharedRecordsOnly = true, Rebuild = options.RefreshData });
            if (!string.IsNullOrWhiteSpace(baseReport.ErrorMessage))
                throw new InvalidOperationException(baseReport.ErrorMessage);
            var records = baseReport.Entries.Where(x => x.Shared && !string.IsNullOrEmpty(x.RecordUid))
                .GroupBy(x => x.RecordUid, StringComparer.Ordinal)
                .ToDictionary(x => x.Key, x => x.ToArray(), StringComparer.Ordinal);
            if (records.Count == 0) return Array.Empty<ExternalSharesReportRow>();
            var userIdsByEmail = data.Users.Where(x => !string.IsNullOrWhiteSpace(x.Email))
                .ToDictionary(x => x.Email, x => x.Id, StringComparer.OrdinalIgnoreCase);
            var rows = new Dictionary<string, ExternalSharesReportRow>(StringComparer.OrdinalIgnoreCase);
            var recordUids = records.Keys.ToArray();
            for (var recordOffset = 0; recordOffset < recordUids.Length; recordOffset += 1000)
            {
                var batch = recordUids.Skip(recordOffset).Take(1000).ToArray();
                var owners = batch.SelectMany(uid => records[uid]).Select(x => x.Owner)
                    .Where(userIdsByEmail.ContainsKey).Select(email => userIdsByEmail[email])
                    .Distinct().ToArray();
                for (var ownerOffset = 0; ownerOffset < owners.Length; ownerOffset += 5000)
                {
                    var request = new ComplianceReportRequest
                    {
                        SaveReport = false,
                        ReportName = "External Shares Report",
                        ComplianceReportRun = new ComplianceReportRun
                        {
                            ReportCriteriaAndFilter = new ComplianceReportCriteriaAndFilter
                            {
                                NodeId = data.RootNode.Id,
                                Criteria = new ComplianceReportCriteria { IncludeNonShared = false }
                            }
                        }
                    };
                    request.ComplianceReportRun.Users.AddRange(owners.Skip(ownerOffset).Take(5000));
                    request.ComplianceReportRun.Records.AddRange(batch.Select(uid =>
                        ByteString.CopyFrom(CryptoUtils.Base64UrlDecode(uid))));
                    var response = await enterprise.Auth.ExecuteAuthRest<ComplianceReportRequest, ComplianceReportResponse>(
                        "enterprise/run_compliance_report", request);
                    if (response == null)
                        throw new InvalidOperationException("External shares API returned an empty response.");
                    var externalUsers = response.UserProfiles
                        .Where(x => (x.EnterpriseUserId >> 32) == 0 && !string.IsNullOrWhiteSpace(x.Email))
                        .GroupBy(x => x.EnterpriseUserId)
                        .ToDictionary(x => x.Key, x => x.First().Email);
                    if (options.ShareType != "shared-folder")
                    {
                        foreach (var userRecord in response.UserRecords)
                        {
                            if (!externalUsers.TryGetValue(userRecord.EnterpriseUserId, out var email)) continue;
                            foreach (var permission in userRecord.RecordPermissions)
                            {
                                var uid = CryptoUtils.Base64UrlEncode(permission.RecordUid.ToByteArray());
                                if (!records.TryGetValue(uid, out var record)) continue;
                                var row = new ExternalSharesReportRow
                                {
                                    Uid = uid, Name = record[0].Title, Type = "Direct", SharedTo = email,
                                    Permissions = PermissionText(permission.PermissionBits)
                                };
                                rows[$"direct:{uid}:{email}"] = row;
                            }
                        }
                    }
                    if (options.ShareType != "direct")
                    {
                        foreach (var folder in response.SharedFolderUsers)
                        {
                            var uid = CryptoUtils.Base64UrlEncode(folder.SharedFolderUid.ToByteArray());
                            foreach (var userId in folder.EnterpriseUserIds)
                            {
                                if (!externalUsers.TryGetValue(userId, out var email)) continue;
                                rows[$"shared-folder:{uid}:{email}"] = new ExternalSharesReportRow
                                {
                                    Uid = uid, Name = "", Type = "Shared Folder", SharedTo = email,
                                    Permissions = ""
                                };
                            }
                        }
                    }
                }
            }
            return rows.Values.OrderBy(x => x.Type, StringComparer.Ordinal)
                .ThenBy(x => x.Uid, StringComparer.Ordinal)
                .ThenBy(x => x.SharedTo, StringComparer.OrdinalIgnoreCase).ToArray();
        }

        public static async Task<ExternalSharesRemovalResult> RemoveExternalSharesAsync(this VaultOnline vault,
            IEnumerable<ExternalSharesReportRow> shares)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));
            if (shares == null) throw new ArgumentNullException(nameof(shares));
            var errors = new List<string>();
            var removed = 0;
            foreach (var share in shares)
            {
                try
                {
                    if (share.Type == "Direct") await vault.RevokeShareFromUser(share.Uid, share.SharedTo);
                    else if (share.Type == "Shared Folder")
                        await vault.RemoveUserFromSharedFolder(share.Uid, share.SharedTo, UserType.User);
                    else throw new ArgumentException("Unknown external share type.", nameof(shares));
                    removed++;
                }
                catch (VaultException ex)
                {
                    errors.Add($"{share.Type}:{share.Uid}->{share.SharedTo}: {ex.Message}");
                }
                catch (KeeperApiException ex)
                {
                    errors.Add($"{share.Type}:{share.Uid}->{share.SharedTo}: {ex.Message}");
                }
            }
            return new ExternalSharesRemovalResult
            {
                Removed = removed, Failed = errors.Count, Errors = errors
            };
        }

        private static string PermissionText(int bits)
        {
            var parts = new List<string>();
            if ((bits & 1) != 0) parts.Add("owner");
            if ((bits & 2) != 0) parts.Add("mask");
            if ((bits & 4) != 0) parts.Add("edit");
            if ((bits & 8) != 0) parts.Add("share");
            if ((bits & 16) != 0) parts.Add("share_admin");
            return parts.Count == 0 ? "read-only" : string.Join(",", parts);
        }
    }
}
