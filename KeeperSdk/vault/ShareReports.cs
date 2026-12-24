using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Enterprise;
using KeeperSecurity.Enterprise.AuditLogCommands;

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
            var emailFilter = new HashSet<string>(options.Emails ?? Array.Empty<string>(),
                StringComparer.OrdinalIgnoreCase);
            if ((options.View == ShareReportView.UserRecords || options.View == ShareReportView.UserFolders) &&
                emailFilter.Count == 0)
                throw new ArgumentException("At least one email is required for a user view.", nameof(options));
            var matchingRecords = (options.Records ?? Array.Empty<string>()).Select(name => new
            {
                Name = name,
                Record = vault.KeeperRecords.FirstOrDefault(record =>
                    string.Equals(record.Uid, name, StringComparison.Ordinal) ||
                    string.Equals(record.Title, name, StringComparison.Ordinal))
            }).ToArray();
            var missing = matchingRecords.Where(x => x.Record == null).Select(x => x.Name).ToArray();
            var recordFilter = new HashSet<string>(matchingRecords.Where(x => x.Record != null)
                .Select(x => x.Record.Uid), StringComparer.Ordinal);
            var rows = new List<ShareReportRow>();
            var warnings = new List<string>();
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
                    new SharedRecordsReportOptions { AllRecords = true, ShowTeamUsers = options.ShowTeamUsers }, enterprise);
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
                        foreach (var group in ownerRows.GroupBy(row => row.RecordUid))
                        {
                            var first = group.First();
                            var row = ToShareRow(first);
                            row.SharedWith = options.Detailed
                                ? string.Join("\n", group.Select(share => $"{share.SharedTo} => {share.Permissions}"))
                                : group.Count().ToString();
                            if (options.IncludeShareDate)
                            {
                                try
                                {
                                    row.ShareDate = await GetRecordShareDateAsync(vault, group.Key);
                                    row.ShareDateText = row.ShareDate?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'") ?? "";
                                }
                                catch (Exception error) when (error is KeeperSecurity.Authentication.KeeperApiException)
                                {
                                    warnings.Add($"Share activity dates are unavailable: {error.Message}");
                                }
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
                MissingRecords = missing, Warnings = warnings
            };
        }

        private static async Task<DateTimeOffset?> GetRecordShareDateAsync(VaultOnline vault, string recordUid)
        {
            var report = await vault.Auth.GetAuditReportRowsAsync(new GetAuditEventReportsCommand
            {
                ReportType = "raw", Order = "descending", Limit = 1000,
                Filter = new ReportFilter
                {
                    EventTypes = new[] { "share", "record_share_outside_user", "remove_share",
                        "folder_add_team", "folder_remove_team", "folder_add_record", "folder_remove_record" },
                    RecordUid = new[] { recordUid }
                }
            }, 1000, TimeZoneInfo.Utc);
            var latest = new Dictionary<string, (string Type, long Created)>(StringComparer.Ordinal);
            foreach (var item in report)
            {
                var type = item.TryGetValue("audit_event_type", out var t) ? t?.ToString() : null;
                var target = item.TryGetValue("to_username", out var toUser) && toUser != null
                    ? "user:" + toUser : item.TryGetValue("shared_folder_uid", out var folder) && folder != null
                        ? "folder:" + folder : null;
                if (target == null || !item.TryGetValue("created", out var timestamp) ||
                    !long.TryParse(timestamp?.ToString(), out var created)) continue;
                if (!latest.TryGetValue(target, out var current) || created > current.Created)
                    latest[target] = (type, created);
            }
            var active = latest.Values.Where(value => value.Type == "share" ||
                value.Type == "record_share_outside_user" || value.Type == "folder_add_record")
                .Select(value => value.Created).Where(value => value >= 946684800).ToArray();
            return active.Length == 0 ? (DateTimeOffset?)null : DateTimeOffset.FromUnixTimeSeconds(active.Min());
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
