using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Utils;
using FolderProto = Folder;

namespace KeeperSecurity.Vault
{
    /// <summary>Display and folder-reference helpers for Classic folder conversion clients.</summary>
    public static class KeeperNSFFolderConversionHelpers
    {
        public static string SanitizeForDisplay(string value)
        {
            if (value == null) return string.Empty;
            var output = new StringBuilder(value.Length);
            foreach (var character in value)
            {
                var category = char.GetUnicodeCategory(character);
                if (char.IsControl(character) || category == UnicodeCategory.Format ||
                    category == UnicodeCategory.LineSeparator || category == UnicodeCategory.ParagraphSeparator)
                    output.Append("\\u").Append(((int)character).ToString("X4"));
                else output.Append(character);
            }
            return output.ToString();
        }

        public static string GetKeeperNSFFolderPath(VaultOnline vault, string folderUid,
            IReadOnlyDictionary<string, FolderNode> folderMap = null)
        {
            if (string.IsNullOrEmpty(folderUid)) return "/";
            folderMap ??= vault.KeeperNSFFolderNodes.Where(x => x?.FolderUid != null)
                .ToDictionary(x => x.FolderUid, StringComparer.Ordinal);
            if (!folderMap.TryGetValue(folderUid, out var folder)) return null;
            var names = new List<string>();
            var visited = new HashSet<string>(StringComparer.Ordinal);
            while (folder != null && visited.Add(folder.FolderUid))
            {
                if (!string.IsNullOrEmpty(folder.Name)) names.Add(folder.Name);
                folder = !string.IsNullOrEmpty(folder.ParentUid) && folderMap.TryGetValue(folder.ParentUid, out var parent)
                    ? parent : null;
            }
            names.Reverse();
            return "/" + string.Join("/", names);
        }

        public static FolderNode ResolveClassicFolderReference(VaultOnline vault, string reference,
            string currentFolderUid = null)
        {
            if (string.IsNullOrWhiteSpace(reference))
                throw new ArgumentException("A Classic source folder is required.", nameof(reference));
            if (vault.TryGetFolder(reference, out var byUid) && !string.IsNullOrEmpty(byUid.FolderUid))
                return byUid;
            var folders = vault.Folders.ToArray();
            if (reference.IndexOfAny(new[] { '/', '\\' }) < 0)
            {
                var matches = folders.Where(x => string.Equals(x.Name, reference,
                    StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
                if (matches.Length == 1) return matches[0];
                if (matches.Length > 1)
                    throw new ArgumentException($"Classic folder '{SanitizeForDisplay(reference)}' is ambiguous. Specify its UID or full path.");
                throw new ArgumentException($"Classic folder '{SanitizeForDisplay(reference)}' was not found.");
            }
            var current = reference[0] == '/' || reference[0] == '\\' ||
                string.IsNullOrEmpty(currentFolderUid) || !vault.TryGetFolder(currentFolderUid, out var start)
                ? vault.RootFolder : start;
            foreach (var part in reference.Split(new[] { '/', '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (part == ".") continue;
                if (part == "..")
                {
                    current = !string.IsNullOrEmpty(current.ParentUid) && vault.TryGetFolder(current.ParentUid, out var parent)
                        ? parent : vault.RootFolder;
                    continue;
                }
                var matches = current.Subfolders.Select(uid => vault.TryGetFolder(uid, out var child) ? child : null)
                    .Where(x => x != null && string.Equals(x.Name, part, StringComparison.OrdinalIgnoreCase))
                    .Take(2).ToArray();
                if (matches.Length != 1)
                    throw new ArgumentException($"Classic folder '{SanitizeForDisplay(reference)}' was not found or is ambiguous.");
                current = matches[0];
            }
            if (string.IsNullOrEmpty(current.FolderUid))
                throw new ArgumentException("Select a Classic folder, not the vault root.", nameof(reference));
            return current;
        }
    }

    /// <summary>Optional Classic folder to NSF conversion capability.</summary>
    public interface IKeeperNSFFolderConversion
    {
        Task<KeeperNSFFolderConversionPlan> PlanClassicFolderToKeeperNSF(
            string sourceUid, string destinationUid = null, bool retry = false);
        Task<KeeperNSFFolderConversionPlan> ConvertClassicFolderToKeeperNSF(KeeperNSFFolderConversionPlan plan);
        Task<KeeperNSFFolderConversionPlan> DeleteClassicFolderAfterKeeperNSFConversion(KeeperNSFFolderConversionPlan plan);
    }

    /// <summary>A Classic folder and its proposed NSF placement.</summary>
    public sealed class KeeperNSFFolderConversionEntry
    {
        public string SourceUid { get; internal set; }
        public string Name { get; internal set; }
        public string SourceParentUid { get; internal set; }
        public string TargetParentSourceUid { get; internal set; }
        public int SourceDepth { get; internal set; }
        public int TargetDepth { get; internal set; }
        public IReadOnlyList<string> RecordUids { get; internal set; }
        /// <summary>Populated by the caller to reuse a candidate during retry.</summary>
        public string ReuseFolderUid { get; set; }
        /// <summary>Readable NSF folder UIDs available for interactive retry selection by SDK clients.</summary>
        public IReadOnlyList<string> CandidateFolderUids { get; internal set; }
        public string TargetUid { get; internal set; }
    }

    /// <summary>Preview and outcome for a Classic folder tree conversion. Dispose unused previews to clear captured application keys.</summary>
    public sealed class KeeperNSFFolderConversionPlan : IDisposable
    {
        private volatile int _stage;
        private volatile int _convertedRecords;
        private volatile bool _complete;
        private readonly List<string> _issues = new List<string>();
        /// <summary>Current conversion stage, from 1 (preview) through 6 (verification).</summary>
        public int Stage { get => _stage; internal set => _stage = value; }
        public string SourceUid { get; internal set; }
        public string DestinationUid { get; internal set; }
        public IReadOnlyList<KeeperNSFFolderConversionEntry> Folders { get; internal set; }
        public IReadOnlyList<string> RecordUids { get; internal set; }
        public IReadOnlyList<string> SkippedPamRecordUids { get; internal set; }
        /// <summary>Whether this plan permits the caller to select previously created NSF folders.</summary>
        public bool Retry { get; internal set; }
        public bool Complete { get => _complete; internal set => _complete = value; }
        public bool SourceDeleted { get; internal set; }
        public int ConvertedRecords { get => _convertedRecords; internal set => _convertedRecords = value; }
        public int ReusedFolders { get; internal set; }
        public bool StatusVerified { get; internal set; }
        public int ConfirmedRecords { get; internal set; }
        public int RecordsStillInClassic { get; internal set; }
        public IReadOnlyList<string> ConfirmedRecordUids { get; internal set; } = Array.Empty<string>();
        public IReadOnlyList<string> ClassicRecordUids { get; internal set; } = Array.Empty<string>();
        public IReadOnlyList<string> UnconfirmedRecordUids { get; internal set; } = Array.Empty<string>();
        public IReadOnlyList<KeeperNSFConversionDestinationAccess> DestinationAccess { get; internal set; } =
            Array.Empty<KeeperNSFConversionDestinationAccess>();
        /// <summary>Access changes that do not stop conversion.</summary>
        public List<string> Warnings { get; internal set; } = new List<string>();
        public IReadOnlyList<string> Issues
        {
            get { lock (_issues) return _issues.ToArray(); }
        }
        internal void AddIssue(string issue)
        {
            lock (_issues) _issues.Add(KeeperNSFFolderConversionHelpers.SanitizeForDisplay(issue));
        }
        internal void ClearApplicationKeys()
        {
            if (ApplicationKeys == null) return;
            foreach (var key in ApplicationKeys.Values)
                if (key != null) Array.Clear(key, 0, key.Length);
            ApplicationKeys.Clear();
        }
        public void Dispose() => ClearApplicationKeys();
        internal Dictionary<string, List<string>> Placements { get; set; }
        internal Dictionary<string, KeeperNSFFolderConversionEntry> EntryBySourceUid { get; set; }
        internal Dictionary<string, string> ScopeBySourceUid { get; set; }
        internal List<KeeperNSFFolderAccessGrantRequest> Grants { get; set; }
        internal List<(string AppUid, string SourceUid, bool Editable)> AppShares { get; set; }
        internal Dictionary<string, byte[]> ApplicationKeys { get; set; }
        internal List<KeeperNSFConversionRecordGrant> RecordGrants { get; set; }
        internal HashSet<string> SuccessfulConversionUids { get; } = new HashSet<string>(StringComparer.Ordinal);
    }

    /// <summary>Access to the existing NSF destination that may be inherited by converted items.</summary>
    public sealed class KeeperNSFConversionDestinationAccess
    {
        public string Accessor { get; internal set; }
        public string Type { get; internal set; }
        public string Role { get; internal set; }
        public bool Inherited { get; internal set; }
    }

    internal sealed class KeeperNSFConversionRecordGrant
    {
        internal string RecordUid;
        internal string AccessorUid;
        internal string Email;
        internal bool AsTeam;
        internal string Role;
        internal DateTimeOffset? Expiration;
    }

    public partial class VaultOnline : IKeeperNSFFolderConversion
    {
        private const string NavigatorRole = "navigator";
        private const string RequestorRole = "requestor";
        private const string ViewerRole = "viewer";
        private const string ShareManagerRole = "share-manager";
        private const string ContentManagerRole = "content-manager";
        private const string ContentShareManagerRole = "content-share-manager";
        private const string FullManagerRole = "full-manager";
        private const string UnresolvedRole = "unresolved";

        /// <summary>Builds a read-only conversion preview. No Classic or NSF object is changed.</summary>
        public async Task<KeeperNSFFolderConversionPlan> PlanClassicFolderToKeeperNSF(
            string sourceUid, string destinationUid = null, bool retry = false)
        {
            if (string.IsNullOrWhiteSpace(sourceUid))
                throw new ArgumentException("A Classic source folder UID is required.", nameof(sourceUid));
            await SyncDown().ConfigureAwait(false);
            if (!TryGetFolder(sourceUid, out var source) || string.IsNullOrEmpty(source.FolderUid))
                throw new ArgumentException("Select a Classic folder by UID.", nameof(sourceUid));
            if (source.FolderType != FolderType.UserFolder && source.FolderType != FolderType.SharedFolder &&
                source.FolderType != FolderType.SharedFolderFolder)
                throw new ArgumentException("The source is not a supported Classic folder.", nameof(sourceUid));
            if (destinationUid == KeeperNSFConstants.KeeperDriveRootFolderUid) destinationUid = null;
            FolderNode destination = null;
            if (!string.IsNullOrEmpty(destinationUid) && !TryGetKeeperNSFFolder(destinationUid, out destination))
                throw new ArgumentException("Destination is not an NSF folder.", nameof(destinationUid));
            if (destination != null && (destination.FolderKey == null || destination.FolderKey.Length != 32))
                throw new InvalidOperationException("The destination NSF folder key is unavailable.");
            IReadOnlyList<FolderProto.FolderAccessData> destinationAccess = Array.Empty<FolderProto.FolderAccessData>();
            IReadOnlyList<KeeperNSFConversionDestinationAccess> destinationAccessPreview =
                Array.Empty<KeeperNSFConversionDestinationAccess>();
            if (destination != null)
            {
                var accessErrors = new Dictionary<string, string>(StringComparer.Ordinal);
                destinationAccess = await KeeperNSFAccessHelpers.FetchFolderAccessDataAsync(this, new[] { destinationUid },
                    errorsByFolderUid: accessErrors).ConfigureAwait(false);
                if (accessErrors.TryGetValue(destinationUid, out var accessError))
                    throw new InvalidOperationException($"Destination access could not be read: {accessError}");
                var usernames = await GetShareObjectUsernamesAsync().ConfigureAwait(false) ??
                    new Dictionary<string, string>(StringComparer.Ordinal);
                destinationAccessPreview = destinationAccess.Where(x => x != null && !x.DeniedAccess &&
                        x.AccessTypeUid != null && !x.AccessTypeUid.IsEmpty)
                    .Select(x =>
                    {
                        var uid = x.AccessTypeUid.ToByteArray().Base64UrlEncode();
                        var type = x.AccessType == FolderProto.AccessType.AtTeam ? "team" :
                            x.AccessType == FolderProto.AccessType.AtApplication ? "application" :
                            x.AccessType == FolderProto.AccessType.AtOwner ? "owner" : "user";
                        var name = string.Empty;
                        if (type == "user" || type == "owner")
                        {
                            if (!usernames.TryGetValue(uid, out name) && !TryGetUsername(uid, out name))
                                name = string.Empty;
                        }
                        return new KeeperNSFConversionDestinationAccess
                        {
                            Accessor = string.IsNullOrEmpty(name) ? uid : name,
                            Type = type, Role = RoleFromAccessType((int)x.AccessRoleType), Inherited = x.Inherited
                        };
                    }).ToArray();
            }

            var destinationDepth = 0;
            var ancestors = new HashSet<string>(StringComparer.Ordinal);
            for (var current = destination; current != null && ancestors.Add(current.FolderUid);)
            {
                destinationDepth++;
                current = !string.IsNullOrEmpty(current.ParentUid) && TryGetKeeperNSFFolder(current.ParentUid, out var parent)
                    ? parent : null;
            }
            if (destinationDepth >= KeeperNSFConstants.MaxNestedShareFolderDepth)
                throw new InvalidOperationException("No NSF folder depth remains under the destination.");
            var availableDepth = KeeperNSFConstants.MaxNestedShareFolderDepth - destinationDepth;

            var entries = new List<KeeperNSFFolderConversionEntry>();
            var entryBySourceUid = new Dictionary<string, KeeperNSFFolderConversionEntry>(StringComparer.Ordinal);
            var visited = new HashSet<string>(StringComparer.Ordinal);
            var queue = new Queue<(FolderNode Node, int Depth)>();
            queue.Enqueue((source, 1));
            while (queue.Count > 0)
            {
                var item = queue.Dequeue();
                var node = item.Node;
                if (!visited.Add(node.FolderUid))
                    throw new InvalidOperationException($"Classic source contains a cycle or duplicate folder reference at {node.FolderUid}.");
                if (string.IsNullOrEmpty(node.Name))
                    throw new InvalidOperationException($"Classic folder {node.FolderUid} has no name.");
                var targetDepth = Math.Min(item.Depth, availableDepth);
                string targetParent = null;
                if (targetDepth > 1)
                {
                    entryBySourceUid.TryGetValue(node.ParentUid, out var predecessor);
                    targetParent = predecessor != null && predecessor.SourceDepth < availableDepth
                        ? predecessor.SourceUid : predecessor?.TargetParentSourceUid;
                }
                var entry = new KeeperNSFFolderConversionEntry
                {
                    SourceUid = node.FolderUid, Name = node.Name, SourceParentUid = node.ParentUid,
                    SourceDepth = item.Depth, TargetDepth = destinationDepth + targetDepth,
                    TargetParentSourceUid = targetParent, RecordUids = node.Records.Distinct(StringComparer.Ordinal).ToArray(),
                    CandidateFolderUids = Array.Empty<string>()
                };
                entries.Add(entry);
                entryBySourceUid.Add(entry.SourceUid, entry);
                foreach (var childUid in node.Subfolders)
                {
                    if (!TryGetFolder(childUid, out var child))
                        throw new InvalidOperationException($"Classic child folder {childUid} is missing from the vault cache.");
                    queue.Enqueue((child, item.Depth + 1));
                }
            }

            var placements = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            var skippedPam = new HashSet<string>(StringComparer.Ordinal);
            foreach (var entry in entries)
            foreach (var uid in entry.RecordUids)
            {
                var alreadyNsf = TryGetKeeperNSFRecord(uid, out _);
                if (!TryGetKeeperRecord(uid, out var record) && !alreadyNsf)
                    throw new InvalidOperationException($"Record {uid} is unavailable; conversion was not started.");
                if (alreadyNsf && !retry)
                    throw new InvalidOperationException($"Record {uid} is already NSF; use retry to reconcile the tree.");
                if (record is TypedRecord typed && typed.TypeName != null &&
                    typed.TypeName.StartsWith("pam", StringComparison.OrdinalIgnoreCase))
                {
                    skippedPam.Add(uid);
                    continue;
                }
                if (!alreadyNsf && (!record.Owner || record.RecordKey == null || record.RecordKey.Length != 32))
                    throw new InvalidOperationException($"Record {uid} is not owned or its key is unavailable; conversion was not started.");
                if (!placements.TryGetValue(uid, out var locations)) placements[uid] = locations = new List<string>();
                locations.Add(entry.SourceUid);
            }
            var sourceFolderUids = new HashSet<string>(entries.Select(x => x.SourceUid), StringComparer.Ordinal);
            foreach (var folder in Folders.Concat(new[] { RootFolder }))
            {
                if (sourceFolderUids.Contains(folder.FolderUid)) continue;
                var outside = folder.Records.FirstOrDefault(placements.ContainsKey);
                if (outside != null)
                    throw new InvalidOperationException($"Record {outside} is also in Classic folder {folder.FolderUid} outside the selected tree.");
            }

            var scopeBySourceUid = entries.ToDictionary(x => x.SourceUid,
                x => GetClassicShareScopeUid(this.GetFolder(x.SourceUid)), StringComparer.Ordinal);
            var warnings = new List<string>();
            var recordGrants = BuildClassicRecordAccessPlan(placements, scopeBySourceUid, destinationAccess, warnings);
            var grants = new List<KeeperNSFFolderAccessGrantRequest>();
            foreach (var entry in entries)
            {
                var scope = scopeBySourceUid[entry.SourceUid];
                if (string.IsNullOrEmpty(scope)) continue;
                var parentScope = entry.TargetParentSourceUid == null ? null :
                    scopeBySourceUid[entry.TargetParentSourceUid];
                if (scope == parentScope) continue;
                if (!TryGetSharedFolder(scope, out var shared))
                    throw new InvalidOperationException($"Shared folder {scope} access is unavailable.");
                foreach (var permission in shared.UsersPermissions)
                {
                    if (permission.Owner || permission.Expiration <= DateTimeOffset.UtcNow) continue;
                    var accessor = permission.UserType == UserType.Team ? permission.Uid : permission.Name;
                    if (string.IsNullOrEmpty(accessor))
                        throw new InvalidOperationException($"A member of shared folder {scope} cannot be resolved.");
                    var role = RoleFromCapabilities(permission.ManageRecords, permission.ManageUsers);
                    grants.Add(new KeeperNSFFolderAccessGrantRequest
                    {
                        FolderUid = entry.SourceUid, Accessor = accessor, Role = role,
                        AsTeam = permission.UserType == UserType.Team,
                        Options = permission.Expiration.HasValue ? new SharedFolderUserOptions { Expiration = permission.Expiration } : null
                    });
                }
                var ownerUid = Storage.SharedFolders.GetEntity(scope)?.OwnerAccountUid;
                var currentAccountUid = Auth.AuthContext?.AccountUid?.Base64UrlEncode();
                if (!string.IsNullOrEmpty(ownerUid) && ownerUid != currentAccountUid)
                {
                    var ownerMember = shared.UsersPermissions.FirstOrDefault(x => x.UserType == UserType.User && x.Uid == ownerUid);
                    var ownerEmail = ownerMember?.Name;
                    if (string.IsNullOrEmpty(ownerEmail))
                    {
                        var usernames = await GetShareObjectUsernamesAsync().ConfigureAwait(false);
                        usernames.TryGetValue(ownerUid, out ownerEmail);
                    }
                    if (string.IsNullOrEmpty(ownerEmail))
                        throw new InvalidOperationException($"Classic shared folder owner {ownerUid} cannot be resolved; conversion was not started.");
                    var existingOwnerGrant = grants.FirstOrDefault(x => x.FolderUid == entry.SourceUid &&
                        string.Equals(x.Accessor, ownerEmail, StringComparison.OrdinalIgnoreCase));
                    if (existingOwnerGrant == null)
                        grants.Add(new KeeperNSFFolderAccessGrantRequest
                        {
                            FolderUid = entry.SourceUid, Accessor = ownerEmail, Role = FullManagerRole, AsTeam = false
                        });
                    else
                    {
                        existingOwnerGrant.Role = FullManagerRole;
                        existingOwnerGrant.Options = null;
                    }
                }
            }

            var (appShares, applicationKeys) = await CollectConversionApplicationSharesAsync(placements,
                scopeBySourceUid).ConfigureAwait(false);
            var plan = new KeeperNSFFolderConversionPlan
            {
                SourceUid = sourceUid, DestinationUid = destinationUid, Folders = entries,
                RecordUids = placements.Keys.ToArray(), SkippedPamRecordUids = skippedPam.ToArray(),
                Retry = retry, Placements = placements, EntryBySourceUid = entryBySourceUid,
                ScopeBySourceUid = scopeBySourceUid, Grants = grants, RecordGrants = recordGrants, AppShares = appShares,
                ApplicationKeys = applicationKeys, Stage = 1, DestinationAccess = destinationAccessPreview,
                Warnings = warnings
            };
            try
            {
                if (retry)
                {
                    foreach (var entry in entries)
                        GetClassicFolderRetryCandidates(plan, entry.SourceUid);
                }
                return plan;
            }
            catch
            {
                plan.Dispose();
                throw;
            }
        }

        private async Task<(List<(string AppUid, string SourceUid, bool Editable)> Shares,
            Dictionary<string, byte[]> Keys)> CollectConversionApplicationSharesAsync(
            IReadOnlyDictionary<string, List<string>> placements, IReadOnlyDictionary<string, string> scopeBySourceUid)
        {
            var shares = new List<(string AppUid, string SourceUid, bool Editable)>();
            var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            var scopeUids = new HashSet<string>(scopeBySourceUid.Values.Where(x => !string.IsNullOrEmpty(x)),
                StringComparer.Ordinal);
            var applications = await GetSecretManagerApplicationsBatch(
                KeeperRecords.OfType<ApplicationRecord>().ToArray()).ConfigureAwait(false);
            foreach (var app in applications.Values)
                foreach (var share in app.Shares ?? Array.Empty<SecretManagerShare>())
                    if ((share.SecretType == SecretManagerSecretType.Record && placements.ContainsKey(share.SecretUid)) ||
                        (share.SecretType == SecretManagerSecretType.Folder && scopeUids.Contains(share.SecretUid)))
                        shares.Add((app.Uid, share.SecretUid, share.Editable));
            var linkedApps = shares.Select(x => x.AppUid).Distinct(StringComparer.Ordinal).ToArray();
            foreach (var appUid in linkedApps)
                if (!applications.TryGetValue(appUid, out var app) || app.RecordKey?.Length != 32)
                    throw new InvalidOperationException($"Application key for {appUid} is unavailable.");
            foreach (var appUid in linkedApps)
                keys[appUid] = (byte[])applications[appUid].RecordKey.Clone();
            return (shares, keys);
        }

        /// <summary>Finds same-name NSF folders under the selected target parent with a readable key.</summary>
        public IReadOnlyList<string> GetClassicFolderRetryCandidates(KeeperNSFFolderConversionPlan plan, string sourceUid)
        {
            if (plan == null || !plan.Retry) throw new ArgumentException("A retry plan is required.", nameof(plan));
            if (string.IsNullOrWhiteSpace(sourceUid))
                throw new ArgumentException("A source folder UID is required.", nameof(sourceUid));
            plan.EntryBySourceUid.TryGetValue(sourceUid, out var entry);
            if (entry == null) throw new ArgumentException("Source folder is not in the plan.", nameof(sourceUid));
            KeeperNSFFolderConversionEntry parent = null;
            if (entry.TargetParentSourceUid != null &&
                !plan.EntryBySourceUid.TryGetValue(entry.TargetParentSourceUid, out parent))
                throw new InvalidOperationException($"Parent folder {entry.TargetParentSourceUid} is missing from the plan.");
            if (parent != null && parent.ReuseFolderUid == null)
                return entry.CandidateFolderUids = Array.Empty<string>();
            var parentUid = parent == null ? plan.DestinationUid : parent.ReuseFolderUid;
            var selectedElsewhere = new HashSet<string>(plan.Folders
                .Where(x => x.SourceUid != sourceUid && x.ReuseFolderUid != null)
                .Select(x => x.ReuseFolderUid), StringComparer.Ordinal);
            return entry.CandidateFolderUids = KeeperNSFFolderNodes
                .Where(x => HasConversionParent(x, parentUid)
                    && string.Equals(x.Name, entry.Name, StringComparison.Ordinal)
                    && x.FolderKey?.Length == 32 && !selectedElsewhere.Contains(x.FolderUid))
                .Select(x => x.FolderUid).ToArray();
        }

        private bool HasConversionParent(FolderNode folder, string expectedParentUid)
        {
            if (!string.IsNullOrEmpty(expectedParentUid))
                return string.Equals(folder.ParentUid, expectedParentUid, StringComparison.Ordinal);
            // The server may represent the NSF root with a synthetic parent UID.
            return string.IsNullOrEmpty(folder.ParentUid) || !TryGetKeeperNSFFolder(folder.ParentUid, out _);
        }

        private List<KeeperNSFConversionRecordGrant> BuildClassicRecordAccessPlan(
            Dictionary<string, List<string>> placements,
            Dictionary<string, string> scopeBySourceUid,
            IReadOnlyList<FolderProto.FolderAccessData> destinationAccess,
            List<string> warnings)
        {
            var now = DateTimeOffset.UtcNow;
            var currentUid = Auth.AuthContext?.AccountUid?.Base64UrlEncode();
            var destination = new Dictionary<(bool Team, string Uid), List<FolderProto.FolderAccessData>>();
            foreach (var row in destinationAccess.Where(x => !x.DeniedAccess &&
                (x.AccessType == FolderProto.AccessType.AtUser || x.AccessType == FolderProto.AccessType.AtTeam)))
            {
                var key = (row.AccessType == FolderProto.AccessType.AtTeam,
                    row.AccessTypeUid.ToByteArray().Base64UrlEncode());
                if (!destination.TryGetValue(key, out var list)) destination[key] = list = new List<FolderProto.FolderAccessData>();
                list.Add(row);
            }
            var grants = new List<KeeperNSFConversionRecordGrant>();
            var permissionsByScope = new Dictionary<string, Dictionary<string, SharedFolderRecord>>(StringComparer.Ordinal);
            foreach (var placement in placements)
            {
                var contributions = new Dictionary<(bool Team, string Uid),
                    List<(string RecordRole, string FolderRole, DateTimeOffset? Expiration, string Email)>>();
                var seenScopes = new HashSet<string>(StringComparer.Ordinal);
                foreach (var sourceUid in placement.Value)
                {
                    var scopeUid = scopeBySourceUid[sourceUid];
                    if (string.IsNullOrEmpty(scopeUid) || !seenScopes.Add(scopeUid)) continue;
                    if (!TryGetSharedFolder(scopeUid, out var shared))
                        throw new InvalidOperationException($"Classic shared folder {scopeUid} access is unavailable.");
                    if (!permissionsByScope.TryGetValue(scopeUid, out var permissionsByRecord))
                    {
                        permissionsByRecord = shared.RecordPermissions.Where(x => x?.RecordUid != null)
                            .GroupBy(x => x.RecordUid, StringComparer.Ordinal)
                            .ToDictionary(x => x.Key, x => x.First(), StringComparer.Ordinal);
                        permissionsByScope.Add(scopeUid, permissionsByRecord);
                    }
                    permissionsByRecord.TryGetValue(placement.Key, out var record);
                    var recordRole = RoleFromCapabilities(record?.CanEdit ?? shared.DefaultCanEdit,
                        record?.CanShare ?? shared.DefaultCanShare);
                    var ownerUid = Storage.SharedFolders.GetEntity(scopeUid)?.OwnerAccountUid;
                    foreach (var member in shared.UsersPermissions)
                    {
                        if (member.Owner || member.Expiration <= now ||
                            (member.UserType == UserType.User && (member.Uid == currentUid || member.Uid == ownerUid)))
                            continue;
                        if (string.IsNullOrEmpty(member.Uid) ||
                            (member.UserType == UserType.User && string.IsNullOrEmpty(member.Name)))
                            throw new InvalidOperationException($"Classic member identity in shared folder {scopeUid} is unavailable.");
                        var key = (member.UserType == UserType.Team, member.Uid);
                        if (!contributions.TryGetValue(key, out var list))
                            contributions[key] = list = new List<(string, string, DateTimeOffset?, string)>();
                        list.Add((recordRole, RoleFromCapabilities(member.ManageRecords, member.ManageUsers),
                            member.Expiration, member.UserType == UserType.Team ? null : member.Name));
                    }
                }
                foreach (var contribution in contributions)
                {
                    var key = contribution.Key;
                    var values = contribution.Value;
                    destination.TryGetValue(key, out var destinationRows);
                    var destinationRoles = destinationRows?.Select(x => RoleFromAccessType((int)x.AccessRoleType))
                        .Where(role => role != UnresolvedRole) ??
                        Enumerable.Empty<string>();
                    var classicRole = MergeRecordRoles(values.Select(x => x.RecordRole));
                    var desired = MergeRecordRoles(values.Select(x => x.RecordRole).Concat(destinationRoles));
                    var inherited = MergeRecordRoles(values.Select(x => x.FolderRole).Concat(destinationRoles));
                    if (desired == inherited) continue;
                    var currentRole = classicRole;
                    foreach (var expiry in values.Where(x => x.Expiration.HasValue).Select(x => x.Expiration.Value).Distinct().OrderBy(x => x))
                    {
                        var remaining = values.Where(x => !x.Expiration.HasValue || x.Expiration > expiry).ToArray();
                        if (remaining.Length == 0) break;
                        var nextRole = MergeRecordRoles(remaining.Select(x => x.RecordRole));
                        if (nextRole != currentRole)
                            warnings.Add($"Classic record {placement.Key} access for {key.Uid} changes role before all access expires. Align the Classic share expirations and retry.");
                        currentRole = nextRole;
                    }
                    if (desired != classicRole && destinationRows?.Any(x =>
                        x.TlaProperties?.Expiration > now.ToUnixTimeMilliseconds()) == true)
                        warnings.Add($"Expiring destination access for {key.Uid} on record {placement.Key} cannot be preserved. Remove the destination expiration or convert at NSF root.");
                    grants.Add(new KeeperNSFConversionRecordGrant
                    {
                        RecordUid = placement.Key, AccessorUid = key.Uid, AsTeam = key.Team,
                        Email = values.FirstOrDefault(x => !string.IsNullOrEmpty(x.Email)).Email,
                        Role = desired,
                        Expiration = values.Any(x => !x.Expiration.HasValue) ? null : values.Max(x => x.Expiration)
                    });
                }
            }
            return grants;
        }

        private static string RoleFromCapabilities(bool content, bool share) =>
            share ? (content ? ContentShareManagerRole : ShareManagerRole) :
                (content ? ContentManagerRole : ViewerRole);

        internal static string RoleFromAccessType(int role) => role switch
        {
            0 => NavigatorRole, 1 => RequestorRole, 2 => ViewerRole, 3 => ShareManagerRole,
            4 => ContentManagerRole, 5 => ContentShareManagerRole, 6 => FullManagerRole, 7 => UnresolvedRole,
            _ => throw new InvalidOperationException($"Unknown NSF access role {role}.")
        };

        internal static string MergeRecordRoles(IEnumerable<string> roles)
        {
            var content = false;
            var share = false;
            var full = false;
            foreach (var role in roles)
            {
                full |= role == FullManagerRole;
                content |= role == ContentManagerRole || role == ContentShareManagerRole;
                share |= role == ShareManagerRole || role == ContentShareManagerRole;
            }
            return full ? FullManagerRole : RoleFromCapabilities(content, share);
        }

        /// <summary>Executes a reviewed plan. The Classic source is deleted only after complete verification.</summary>
        public async Task<KeeperNSFFolderConversionPlan> ConvertClassicFolderToKeeperNSF(
            KeeperNSFFolderConversionPlan plan)
        {
            try
            {
                return await ConvertClassicFolderToKeeperNSFCore(plan).ConfigureAwait(false);
            }
            catch (Exception ex) when (plan?.Stage >= 2)
            {
                TraceConversionIssue(plan, "Conversion interrupted", ex);
                try { CaptureConversionStatus(plan); }
                catch (Exception statusError)
                {
                    TraceConversionIssue(plan, "Conversion status could not be read", statusError);
                }
                return plan;
            }
            finally
            {
                plan?.ClearApplicationKeys();
            }
        }

        private async Task<KeeperNSFFolderConversionPlan> ConvertClassicFolderToKeeperNSFCore(
            KeeperNSFFolderConversionPlan plan)
        {
            if (plan?.Folders == null || plan.Folders.Count == 0 || plan.Placements == null)
                throw new ArgumentException("A conversion plan is required.", nameof(plan));
            if (plan.Stage != 1)
                throw new InvalidOperationException("This conversion plan was already started; create a new plan to retry.");
            if (!plan.Retry && plan.Folders.Any(x => x.ReuseFolderUid != null))
                throw new InvalidOperationException("An NSF folder can be reused only with a retry plan.");
            await SyncDown().ConfigureAwait(false);
            if (plan.Retry)
            {
                foreach (var entry in plan.Folders)
                {
                    var candidates = new HashSet<string>(GetClassicFolderRetryCandidates(plan, entry.SourceUid),
                        StringComparer.Ordinal);
                    if (entry.ReuseFolderUid != null && !candidates.Contains(entry.ReuseFolderUid))
                        throw new InvalidOperationException($"Retry folder {entry.ReuseFolderUid} is not a matching candidate.");
                }
            }
            var plannedFolders = new HashSet<string>(plan.Folders.Select(x => x.SourceUid), StringComparer.Ordinal);
            foreach (var entry in plan.Folders)
            {
                var plannedChildren = plan.Folders.Where(x => x.SourceParentUid == entry.SourceUid)
                    .Select(x => x.SourceUid).ToArray();
                if (!TryGetFolder(entry.SourceUid, out var current) ||
                    current.ParentUid != entry.SourceParentUid ||
                    !new HashSet<string>(current.Records, StringComparer.Ordinal).SetEquals(entry.RecordUids) ||
                    current.Subfolders.Count != plannedChildren.Length ||
                    !new HashSet<string>(current.Subfolders, StringComparer.Ordinal).SetEquals(plannedChildren))
                    throw new InvalidOperationException($"Classic folder {entry.SourceUid} changed after planning; review a new plan.");
            }
            foreach (var outside in Folders.Concat(new[] { RootFolder }))
                if (!plannedFolders.Contains(outside.FolderUid) && outside.Records.Any(plan.Placements.ContainsKey))
                    throw new InvalidOperationException($"A record gained an external Classic placement in folder {outside.FolderUid}; conversion was not started.");
            if (plan.Retry)
            {
                foreach (var entry in plan.Folders.Where(x => x.RecordUids.Count == 0 && x.ReuseFolderUid == null))
                {
                    if (GetClassicFolderRetryCandidates(plan, entry.SourceUid)
                        .Any(uid => TryGetKeeperNSFFolder(uid, out var candidate) && candidate.Records?.Count > 0))
                        throw new InvalidOperationException(
                            $"Classic folder {entry.SourceUid} no longer lists records, but a matching NSF folder contains records. " +
                            "Select and inspect that folder; a new empty retry target cannot be verified.");
                }
            }
            plan.Stage = 2;
            var targetUids = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var entry in plan.Folders)
            {
                try
                {
                    var parentUid = entry.TargetParentSourceUid == null ? plan.DestinationUid : targetUids[entry.TargetParentSourceUid];
                    if (entry.ReuseFolderUid != null)
                    {
                        if (!TryGetKeeperNSFFolder(entry.ReuseFolderUid, out var existing) ||
                            existing.FolderKey?.Length != 32 || !HasConversionParent(existing, parentUid) || existing.Name != entry.Name)
                            throw new InvalidOperationException($"Retry folder {entry.ReuseFolderUid} changed; conversion stopped.");
                        targetUids[entry.SourceUid] = entry.TargetUid = existing.FolderUid;
                        plan.ReusedFolders++;
                    }
                    else
                    {
                        var created = await CreateKeeperNSFFolder(entry.Name, parentUid, null,
                            !string.IsNullOrEmpty(parentUid)).ConfigureAwait(false);
                        targetUids[entry.SourceUid] = entry.TargetUid = created;
                    }
                }
                catch (Exception ex) when (IsConversionFailure(ex))
                {
                    TraceConversionIssue(plan, $"Folder {entry.SourceUid}", ex);
                    CaptureConversionStatus(plan);
                    return plan;
                }
            }
            plan.Stage = 3;
            KeeperNSFSharePermissions folderPermissions;
            try
            {
                folderPermissions = await GetKeeperNSFSharePermissionsAsync(
                    targetUids.Values.Distinct(StringComparer.Ordinal).ToArray(), Array.Empty<string>()).ConfigureAwait(false);
                if (folderPermissions == null)
                    throw new InvalidOperationException("Folder access lookup returned no permissions.");
            }
            catch (Exception ex) when (IsConversionFailure(ex))
            {
                TraceConversionIssue(plan, "Folder access lookup", ex);
                CaptureConversionStatus(plan);
                return plan;
            }
            foreach (var grant in plan.Grants)
            {
                try
                {
                    if (grant.Options?.Expiration <= DateTimeOffset.UtcNow) continue;
                    var targetUid = targetUids[grant.FolderUid];
                    var role = MergeInheritedFolderRole(folderPermissions, targetUid, grant);
                    if (role == null) continue;
                    await this.GrantKeeperNSFFolderAccessInternal(targetUid, grant.Accessor, role, grant.Options,
                            grant.AsTeam, materializeInherited: true)
                        .ConfigureAwait(false);
                }
                catch (Exception ex) when (IsConversionFailure(ex))
                { TraceConversionIssue(plan, $"Folder access {grant.FolderUid}/{grant.Accessor}", ex); }
            }
            foreach (var share in plan.AppShares.Where(x => !plan.Placements.ContainsKey(x.SourceUid)))
            {
                var targets = GetConvertedApplicationFolderTargets(plan, share.SourceUid);
                if (targets.Length == 0)
                {
                    plan.AddIssue($"Application folder share {share.AppUid}/{share.SourceUid} has no target folder.");
                    continue;
                }
                foreach (var target in targets)
                {
                    try { await this.GrantKeeperNSFFolderToApplicationInternal(target.TargetUid, share.AppUid, share.Editable).ConfigureAwait(false); }
                    catch (Exception ex) when (IsConversionFailure(ex))
                    { TraceConversionIssue(plan, $"Application folder share {share.AppUid}/{target.TargetUid}", ex); }
                }
            }
            plan.Stage = 4;
            foreach (var entry in plan.Folders)
                if (!targetUids.ContainsKey(entry.SourceUid))
                {
                    plan.AddIssue($"Folder {entry.SourceUid} has no NSF target.");
                    CaptureConversionStatus(plan);
                    return plan;
                }
            await ConvertRecordBatchesAsync(plan, targetUids).ConfigureAwait(false);
            try { await SyncDown().ConfigureAwait(false); }
            catch (Exception ex) when (IsConversionFailure(ex))
            { TraceConversionIssue(plan, "Record batch refresh", ex); CaptureConversionStatus(plan); return plan; }
            plan.Stage = 5;
            await LinkAdditionalPlacementsAsync(plan, targetUids).ConfigureAwait(false);
            await ApplyConvertedRecordAccessAndSharesAsync(plan).ConfigureAwait(false);
            plan.Stage = 6;
            try { await SyncDown().ConfigureAwait(false); }
            catch (Exception ex) when (IsConversionFailure(ex))
            {
                TraceConversionIssue(plan, "Final vault refresh failed", ex);
                CaptureConversionStatus(plan);
                return plan;
            }
            plan.StatusVerified = true;
            CaptureConversionStatus(plan);
            foreach (var entry in plan.Folders)
                if (string.IsNullOrEmpty(entry.TargetUid) || !TryGetKeeperNSFFolder(entry.TargetUid, out _))
                    plan.AddIssue($"Folder {entry.SourceUid} target was not found after sync.");
            if (plan.Retry)
            {
                foreach (var entry in plan.Folders.Where(x => x.ReuseFolderUid != null))
                {
                    var expectedRecords = new HashSet<string>(entry.RecordUids, StringComparer.Ordinal);
                    if (TryGetKeeperNSFFolder(entry.TargetUid, out var reused) &&
                        reused.Records.Any(uid => !expectedRecords.Contains(uid)))
                        plan.AddIssue($"Retry folder {entry.TargetUid} contains NSF records no longer listed by Classic folder {entry.SourceUid}; verify them manually before deleting the Classic source.");
                }
            }
            foreach (var placement in plan.Placements)
            {
                if (!TryGetKeeperNSFRecord(placement.Key, out _))
                {
                    plan.AddIssue($"Record {placement.Key} was not converted.");
                    continue;
                }
                var actualFolders = GetKeeperNSFFoldersForRecord(placement.Key);
                foreach (var sourceFolderUid in placement.Value)
                    if (!targetUids.TryGetValue(sourceFolderUid, out var targetUid) ||
                        actualFolders == null || !actualFolders.Contains(targetUid))
                        plan.AddIssue($"Record {placement.Key} is missing from folder {targetUid ?? sourceFolderUid}.");
            }
            await VerifyConvertedAccessAsync(plan).ConfigureAwait(false);
            plan.Complete = plan.Issues.Count == 0;
            return plan;
        }

        private async Task LinkAdditionalPlacementsAsync(KeeperNSFFolderConversionPlan plan,
            IReadOnlyDictionary<string, string> targetUids)
        {
            var extraLinks = plan.Placements.SelectMany(placement => placement.Value.Select(sourceUid =>
                    new KeeperNSFFolderRecordLinkRequest { RecordUid = placement.Key, FolderUid = targetUids[sourceUid] }))
                .Where(link => TryGetKeeperNSFRecord(link.RecordUid, out _) &&
                    GetKeeperNSFFoldersForRecord(link.RecordUid)?.Contains(link.FolderUid) != true)
                .GroupBy(link => link.FolderUid, StringComparer.Ordinal);
            foreach (var group in extraLinks)
            {
                var links = group.ToArray();
                for (var offset = 0; offset < links.Length; offset += 100)
                {
                    var batch = links.Skip(offset).Take(100).ToArray();
                    try
                    {
                        var results = await LinkKeeperNSFRecordsToFolders(batch).ConfigureAwait(false);
                        if (results == null)
                            throw new InvalidOperationException("Record placement returned no results.");
                        var byUid = results.Where(x => x != null && x.RecordUid != null)
                            .GroupBy(x => x.RecordUid, StringComparer.Ordinal)
                            .ToDictionary(x => x.Key, x => x.ToArray(), StringComparer.Ordinal);
                        foreach (var result in results.Where(x => x != null &&
                            !batch.Any(y => y.RecordUid == x.RecordUid && y.FolderUid == x.FolderUid)))
                            plan.AddIssue($"Record placement returned unrequested UID/folder {result.RecordUid}/{result.FolderUid}.");
                        foreach (var link in batch)
                            if (!byUid.TryGetValue(link.RecordUid, out var matches) || matches.Length != 1 ||
                                matches[0].FolderUid != link.FolderUid || !matches[0].Success)
                                plan.AddIssue($"Record placement {link.RecordUid}/{link.FolderUid}: " +
                                    (matches?.FirstOrDefault()?.Message ?? "missing or duplicate result"));
                    }
                    catch (Exception ex) when (IsConversionFailure(ex))
                    { TraceConversionIssue(plan, $"Record placement batch {group.Key}", ex); }
                }
            }
        }

        private async Task ApplyConvertedRecordAccessAndSharesAsync(KeeperNSFFolderConversionPlan plan)
        {
            var readyRecordGrants = plan.RecordGrants.Where(x => TryGetKeeperNSFRecord(x.RecordUid, out _)).ToArray();
            if (readyRecordGrants.Length != 0)
            {
                try
                {
                    foreach (var issue in await this.ApplyConversionRecordAccessesAsync(readyRecordGrants)
                        .ConfigureAwait(false))
                        plan.AddIssue(issue);
                }
                catch (Exception ex) when (IsConversionFailure(ex))
                { TraceConversionIssue(plan, "Record access migration", ex); }
            }
            var recordAppShares = plan.AppShares.Where(x => plan.Placements.ContainsKey(x.SourceUid) &&
                TryGetKeeperNSFRecord(x.SourceUid, out _)).ToArray();
            if (recordAppShares.Length != 0)
            {
                try
                {
                    var appRecords = recordAppShares.Select(x => x.AppUid).Distinct(StringComparer.Ordinal)
                        .Select(uid => TryGetKeeperRecord(uid, out var record) ? record as ApplicationRecord : null)
                        .Where(x => x != null).ToArray();
                    var appDetails = await GetSecretManagerApplicationsBatch(appRecords).ConfigureAwait(false);
                    if (appDetails == null)
                        throw new InvalidOperationException("Application share details are unavailable.");
                    var current = new Dictionary<string, Dictionary<string, bool>>(StringComparer.Ordinal);
                    foreach (var app in appDetails)
                    {
                        if (app.Value?.Shares == null)
                        {
                            plan.AddIssue($"Application {app.Key} share details are unavailable.");
                            continue;
                        }
                        current[app.Key] = app.Value.Shares.Where(x => x != null && x.SecretType == SecretManagerSecretType.Record &&
                                !string.IsNullOrEmpty(x.SecretUid))
                            .GroupBy(x => x.SecretUid, StringComparer.Ordinal)
                            .ToDictionary(x => x.Key, x => x.First().Editable, StringComparer.Ordinal);
                    }
                    foreach (var share in recordAppShares)
                    {
                        try
                        {
                            if (!current.TryGetValue(share.AppUid, out var shares))
                                throw new InvalidOperationException($"Application {share.AppUid} details are unavailable.");
                            if (!plan.ApplicationKeys.TryGetValue(share.AppUid, out var applicationKey))
                                throw new InvalidOperationException($"Application {share.AppUid} key is unavailable.");
                            if (shares.TryGetValue(share.SourceUid, out var editable) && editable == share.Editable)
                                continue;
                            if (editable != share.Editable && shares.ContainsKey(share.SourceUid))
                                await this.UpdateKeeperNSFRecordApplicationAccessInternal(share.SourceUid, share.AppUid,
                                    share.Editable, applicationKey).ConfigureAwait(false);
                            else
                                await this.GrantKeeperNSFRecordToApplicationInternal(share.SourceUid, share.AppUid,
                                    share.Editable, applicationKey).ConfigureAwait(false);
                            shares[share.SourceUid] = share.Editable;
                        }
                        catch (Exception ex) when (IsConversionFailure(ex))
                        { TraceConversionIssue(plan, $"Application record share {share.AppUid}/{share.SourceUid}", ex); }
                    }
                }
                catch (Exception ex) when (IsConversionFailure(ex))
                { TraceConversionIssue(plan, "Application record share lookup", ex); }
            }
        }

        private async Task ConvertRecordBatchesAsync(KeeperNSFFolderConversionPlan plan,
            IReadOnlyDictionary<string, string> targetUids)
        {
            // A record is converted once; remaining folder placements are linked and verified in later stages.
            foreach (var group in plan.RecordUids.Where(uid => !TryGetKeeperNSFRecord(uid, out _))
                .GroupBy(uid => targetUids[plan.Placements[uid][0]], StringComparer.Ordinal))
            {
                var uids = group.ToArray();
                for (var offset = 0; offset < uids.Length; offset += 100)
                {
                    var batch = uids.Skip(offset).Take(100).ToArray();
                    try
                    {
                        var outcomes = await ConvertClassicRecordsToKeeperNSF(batch, group.Key).ConfigureAwait(false);
                        if (outcomes == null)
                            throw new InvalidOperationException("Record conversion returned no results.");
                        var requested = new HashSet<string>(batch, StringComparer.Ordinal);
                        var byUid = outcomes.Where(x => x != null && x.RecordUid != null)
                            .GroupBy(x => x.RecordUid, StringComparer.Ordinal)
                            .ToDictionary(x => x.Key, x => x.ToArray(), StringComparer.Ordinal);
                        foreach (var unexpected in byUid.Keys.Where(uid => !requested.Contains(uid)))
                            plan.AddIssue($"Record conversion returned unrequested UID {unexpected}.");
                        foreach (var uid in batch)
                        {
                            if (!byUid.TryGetValue(uid, out var matches) || matches.Length != 1)
                                plan.AddIssue($"Record {uid}: conversion returned {(matches?.Length ?? 0)} results.");
                            else if (!matches[0].Success)
                                plan.AddIssue($"Record {uid}: {matches[0].Message ?? matches[0].Status ?? "conversion failed"}");
                            else
                            {
                                plan.ConvertedRecords++;
                                plan.SuccessfulConversionUids.Add(uid);
                            }
                        }
                    }
                    catch (Exception ex) when (IsConversionFailure(ex))
                    { TraceConversionIssue(plan, $"Record batch {string.Join(",", batch)}", ex); }
                }
            }
        }

        private async Task VerifyConvertedAccessAsync(KeeperNSFFolderConversionPlan plan)
        {
            var liveGrants = plan.RecordGrants.Where(x => !x.Expiration.HasValue ||
                x.Expiration > DateTimeOffset.UtcNow).ToArray();
            if (liveGrants.Length != 0)
            {
                try
                {
                    var access = await KeeperNSFAccessHelpers.FetchRecordAccessDetailsAsync(this,
                        liveGrants.Select(x => x.RecordUid)).ConfigureAwait(false);
                    var rows = access.RecordAccesses.Where(x => x?.Data != null).Select(x => x.Data).ToArray();
                    foreach (var grant in liveGrants)
                    {
                        var matching = rows.Where(x => !x.Inherited && !x.DeniedAccess &&
                            x.RecordUid.ToByteArray().Base64UrlEncode() == grant.RecordUid &&
                            x.AccessTypeUid.ToByteArray().Base64UrlEncode() == grant.AccessorUid &&
                            x.AccessType == (grant.AsTeam ? FolderProto.AccessType.AtTeam : FolderProto.AccessType.AtUser)).ToArray();
                        if (matching.Length != 1 ||
                            RoleFromAccessType((int)matching[0].AccessRoleType) == UnresolvedRole ||
                            MergeRecordRoles(new[] { RoleFromAccessType((int)matching[0].AccessRoleType), grant.Role }) !=
                            RoleFromAccessType((int)matching[0].AccessRoleType) ||
                            !ConversionExpirationMatches(matching[0].TlaProperties?.Expiration ?? 0,
                                grant.Expiration))
                            plan.AddIssue($"Record access {grant.RecordUid}/{grant.AccessorUid} was not verified.");
                    }
                }
                catch (Exception ex)
                { TraceConversionIssue(plan, "Record access verification", ex); }
            }
            if (plan.AppShares.Count != 0)
            {
                try
                {
                    var appRecords = plan.AppShares.Select(x => x.AppUid).Distinct(StringComparer.Ordinal)
                        .Select(uid => TryGetKeeperRecord(uid, out var record) ? record as ApplicationRecord : null)
                        .Where(x => x != null).ToArray();
                    var appDetails = await GetSecretManagerApplicationsBatch(appRecords).ConfigureAwait(false);
                    foreach (var appUid in plan.AppShares.Select(x => x.AppUid).Distinct(StringComparer.Ordinal))
                    {
                        if (!appDetails.TryGetValue(appUid, out var app) || app.Shares == null)
                        {
                            plan.AddIssue($"Application {appUid} shares could not be verified.");
                            continue;
                        }
                        foreach (var share in plan.AppShares.Where(x => x.AppUid == appUid))
                        {
                            var isRecord = plan.Placements.ContainsKey(share.SourceUid);
                            var expectedUids = isRecord ? new[] { share.SourceUid } :
                                GetConvertedApplicationFolderTargets(plan, share.SourceUid).Select(x => x.TargetUid);
                            foreach (var expectedUid in expectedUids)
                                if (!app.Shares.Any(x => x.SecretUid == expectedUid && x.Editable == share.Editable &&
                                    x.SecretType == (isRecord ? SecretManagerSecretType.Record : SecretManagerSecretType.Folder)))
                                    plan.AddIssue($"Application share {appUid}/{expectedUid} was not verified.");
                        }
                    }
                }
                catch (Exception ex)
                { TraceConversionIssue(plan, "Application share verification", ex); }
            }
        }

        private string MergeInheritedFolderRole(KeeperNSFSharePermissions permissions,
            string targetUid, KeeperNSFFolderAccessGrantRequest grant)
        {
            var source = this.GetFolder(grant.FolderUid);
            var scopeUid = GetClassicShareScopeUid(source);
            string accessorUid = null;
            if (!string.IsNullOrEmpty(scopeUid) && TryGetSharedFolder(scopeUid, out var shared))
                accessorUid = shared.UsersPermissions.FirstOrDefault(x =>
                    string.Equals(x.Name, grant.Accessor, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(x.Uid, grant.Accessor, StringComparison.Ordinal))?.Uid;
            if (!permissions.FolderPermissions.TryGetValue(targetUid, out var rows)) return grant.Role;
            var existing = rows.Where(x => !x.DeniedAccess &&
                ((!string.IsNullOrEmpty(accessorUid) && string.Equals(x.AccessTypeUid, accessorUid, StringComparison.Ordinal)) ||
                 string.Equals(x.AccessTypeUid, grant.Accessor, StringComparison.Ordinal) ||
                 string.Equals(x.AccessorName, grant.Accessor, StringComparison.OrdinalIgnoreCase)))
                .ToArray();
            if (existing.Any(x => x.Owner)) return null;
            if (existing.Length == 0) return grant.Role;
            var inheritedShare = existing.Any(x => x.AccessRoleType == (int)FolderProto.AccessRoleType.SharedManager ||
                x.AccessRoleType == (int)FolderProto.AccessRoleType.ContentShareManager ||
                x.AccessRoleType == (int)FolderProto.AccessRoleType.Manager);
            var inheritedContent = existing.Any(x => x.AccessRoleType == (int)FolderProto.AccessRoleType.ContentManager ||
                x.AccessRoleType == (int)FolderProto.AccessRoleType.ContentShareManager ||
                x.AccessRoleType == (int)FolderProto.AccessRoleType.Manager);
            if (existing.Any(x => x.AccessRoleType == (int)FolderProto.AccessRoleType.Manager)) return null;
            if (grant.Role == FullManagerRole) return grant.Role;
            var classicShare = grant.Role == ShareManagerRole || grant.Role == ContentShareManagerRole;
            var classicContent = grant.Role == ContentManagerRole || grant.Role == ContentShareManagerRole;
            if ((!classicShare || inheritedShare) && (!classicContent || inheritedContent)) return null;
            var share = inheritedShare || classicShare;
            var content = inheritedContent || classicContent;
            return share ? (content ? ContentShareManagerRole : ShareManagerRole) :
                (content ? ContentManagerRole : ViewerRole);
        }

        private static string GetClassicShareScopeUid(FolderNode folder)
        {
            if (folder == null) return null;
            return folder.FolderType == FolderType.SharedFolder ? folder.FolderUid :
                folder.FolderType == FolderType.SharedFolderFolder ? folder.SharedFolderUid : null;
        }

        private static void TraceConversionIssue(KeeperNSFFolderConversionPlan plan, string context, Exception exception)
        {
            Trace.TraceError($"Classic folder conversion failed ({exception.GetType().Name}).");
            plan.AddIssue($"{context}: {exception.Message}");
        }

        private void CaptureConversionStatus(KeeperNSFFolderConversionPlan plan)
        {
            var planned = new HashSet<string>(plan.RecordUids, StringComparer.Ordinal);
            var confirmed = plan.RecordUids.Where(uid => TryGetKeeperNSFRecord(uid, out _)).ToArray();
            var confirmedSet = new HashSet<string>(confirmed, StringComparer.Ordinal);
            var classic = plan.Folders.Select(entry => TryGetFolder(entry.SourceUid, out var folder) ? folder : null)
                .Where(folder => folder != null)
                .SelectMany(folder => (IEnumerable<string>)folder.Records ?? Enumerable.Empty<string>())
                .Where(planned.Contains)
                .Distinct(StringComparer.Ordinal).ToArray();
            var classicSet = new HashSet<string>(classic, StringComparer.Ordinal);
            plan.ConfirmedRecordUids = confirmed;
            plan.ClassicRecordUids = classic;
            plan.UnconfirmedRecordUids = plan.RecordUids.Where(uid =>
                (plan.SuccessfulConversionUids.Contains(uid) && !confirmedSet.Contains(uid)) ||
                (!confirmedSet.Contains(uid) && !classicSet.Contains(uid))).ToArray();
            plan.ConfirmedRecords = confirmed.Length;
            plan.RecordsStillInClassic = classic.Count(uid => !confirmedSet.Contains(uid));
        }

        private static bool IsConversionFailure(Exception exception) =>
            exception is KeeperApiException || exception is VaultException || exception is InvalidOperationException ||
            exception is KeyNotFoundException || exception is ArgumentException;

        internal static bool ConversionExpirationMatches(long actualMilliseconds, DateTimeOffset? expected) =>
            expected.HasValue
                ? Math.Abs(actualMilliseconds - expected.Value.ToUnixTimeMilliseconds()) <= 1000
                : actualMilliseconds <= 0;

        private KeeperNSFFolderConversionEntry[] GetConvertedApplicationFolderTargets(
            KeeperNSFFolderConversionPlan plan, string sourceScopeUid)
        {
            return plan.Folders.Where(entry => plan.ScopeBySourceUid.TryGetValue(entry.SourceUid, out var scopeUid) &&
                scopeUid == sourceScopeUid).ToArray();
        }

        /// <summary>Deletes the Classic source after a completed conversion and a fresh verification.</summary>
        public async Task<KeeperNSFFolderConversionPlan> DeleteClassicFolderAfterKeeperNSFConversion(KeeperNSFFolderConversionPlan plan)
        {
            if (plan == null || !plan.Complete || plan.SkippedPamRecordUids.Count != 0)
                throw new InvalidOperationException("The conversion must be complete with no skipped PAM records before deletion.");
            await SyncDown().ConfigureAwait(false);
            if (!TryGetFolder(plan.SourceUid, out var source))
            {
                plan.SourceDeleted = true;
                return plan;
            }
            var plannedFolderUids = new HashSet<string>(plan.Folders.Select(x => x.SourceUid), StringComparer.Ordinal);
            var currentFolderUids = new HashSet<string>(StringComparer.Ordinal);
            var pending = new Queue<FolderNode>();
            pending.Enqueue(source);
            while (pending.Count != 0)
            {
                var current = pending.Dequeue();
                if (!currentFolderUids.Add(current.FolderUid)) continue;
                if (!plannedFolderUids.Contains(current.FolderUid))
                    throw new InvalidOperationException($"Classic folder {current.FolderUid} was added after planning; source retained.");
                foreach (var childUid in current.Subfolders)
                {
                    if (!TryGetFolder(childUid, out var child))
                        throw new InvalidOperationException($"Classic child folder {childUid} is unavailable; source retained.");
                    pending.Enqueue(child);
                }
            }
            if (!currentFolderUids.SetEquals(plannedFolderUids))
                throw new InvalidOperationException("Classic source tree changed after conversion; source retained.");
            foreach (var entry in plan.Folders)
            {
                var current = this.GetFolder(entry.SourceUid);
                if (current.ParentUid != entry.SourceParentUid ||
                    !new HashSet<string>(current.Subfolders, StringComparer.Ordinal).SetEquals(
                        plan.Folders.Where(x => x.SourceParentUid == entry.SourceUid).Select(x => x.SourceUid)))
                    throw new InvalidOperationException($"Classic folder {entry.SourceUid} changed after conversion; source retained.");
            }
            foreach (var entry in plan.Folders)
                if (!TryGetKeeperNSFFolder(entry.TargetUid, out _))
                    throw new InvalidOperationException($"Target NSF folder {entry.TargetUid} is missing; Classic source retained.");
            foreach (var placement in plan.Placements)
            {
                if (!TryGetKeeperNSFRecord(placement.Key, out _))
                    throw new InvalidOperationException($"Record {placement.Key} is not NSF; Classic source retained.");
                var actualFolders = new HashSet<string>(GetKeeperNSFFoldersForRecord(placement.Key) ??
                    Array.Empty<string>(), StringComparer.Ordinal);
                foreach (var sourceFolderUid in placement.Value)
                    if (!actualFolders.Contains(plan.EntryBySourceUid[sourceFolderUid].TargetUid))
                        throw new InvalidOperationException($"Record placement {placement.Key}/{sourceFolderUid} is missing; Classic source retained.");
            }
            var remaining = currentFolderUids.SelectMany(x => this.GetFolder(x).Records)
                .Distinct(StringComparer.Ordinal).Where(x => !plan.Placements.ContainsKey(x) || !TryGetKeeperNSFRecord(x, out _)).ToArray();
            if (remaining.Length != 0)
                throw new InvalidOperationException("Classic source still contains unconverted records; source retained.");
            var issueCount = plan.Issues.Count;
            await VerifyConvertedAccessAsync(plan).ConfigureAwait(false);
            if (plan.Issues.Count != issueCount)
            {
                plan.Complete = false;
                throw new InvalidOperationException("NSF record or application access changed after conversion; Classic source retained.");
            }
            await this.DeleteVaultObjects(new[] { new RecordPath { FolderUid = plan.SourceUid } }, true).ConfigureAwait(false);
            await SyncDown().ConfigureAwait(false);
            plan.SourceDeleted = !TryGetFolder(plan.SourceUid, out _);
            if (!plan.SourceDeleted) plan.AddIssue("Classic source still appears after deletion.");
            return plan;
        }

        /// <summary>Windows PowerShell 5.1 bridge for the folder conversion task.</summary>
        [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
        public KeeperNSFFolderConversionPlan PlanClassicFolderToKeeperNSFForPowerCommander(string sourceUid, string destinationUid = null, bool retry = false)
            => Task.Run(() => PlanClassicFolderToKeeperNSF(sourceUid, destinationUid, retry)).GetAwaiter().GetResult();

        /// <summary>Starts conversion on a worker thread so PowerCommander can report stages.</summary>
        [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
        public Task<KeeperNSFFolderConversionPlan> BeginClassicFolderToKeeperNSFForPowerCommander(KeeperNSFFolderConversionPlan plan)
            => Task.Run(() => ConvertClassicFolderToKeeperNSF(plan));

        /// <summary>Windows PowerShell 5.1 bridge for confirmed Classic source deletion.</summary>
        [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
        public KeeperNSFFolderConversionPlan DeleteClassicFolderAfterKeeperNSFConversionForPowerCommander(KeeperNSFFolderConversionPlan plan)
            => Task.Run(() => DeleteClassicFolderAfterKeeperNSFConversion(plan)).GetAwaiter().GetResult();
    }
}
