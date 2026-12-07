using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Utils;
using FolderProto = Folder;

namespace KeeperSecurity.Vault
{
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
        public IReadOnlyList<string> CandidateFolderUids { get; internal set; }
        public string TargetUid { get; internal set; }
    }

    /// <summary>Preview and outcome for a Classic folder tree conversion.</summary>
    public sealed class KeeperNSFFolderConversionPlan
    {
        private volatile int _stage;
        /// <summary>Current conversion stage, from 1 (preview) through 6 (source cleanup).</summary>
        public int Stage { get => _stage; internal set => _stage = value; }
        public string SourceUid { get; internal set; }
        public string DestinationUid { get; internal set; }
        public IReadOnlyList<KeeperNSFFolderConversionEntry> Folders { get; internal set; }
        public IReadOnlyList<string> RecordUids { get; internal set; }
        public IReadOnlyList<string> SkippedPamRecordUids { get; internal set; }
        public bool Retry { get; internal set; }
        public bool Complete { get; internal set; }
        public bool SourceDeleted { get; internal set; }
        public int ConvertedRecords { get; internal set; }
        public int ReusedFolders { get; internal set; }
        public bool StatusVerified { get; internal set; }
        public int ConfirmedRecords { get; internal set; }
        public int RecordsStillInClassic { get; internal set; }
        public List<string> Issues { get; } = new List<string>();
        internal Dictionary<string, List<string>> Placements { get; set; }
        internal List<KeeperNSFFolderAccessGrantRequest> Grants { get; set; }
        internal List<(string AppUid, string SourceUid, bool Editable)> AppShares { get; set; }
    }

    public partial class VaultOnline
    {
        /// <summary>Builds a read-only conversion preview. No Classic or NSF object is changed.</summary>
        public async Task<KeeperNSFFolderConversionPlan> PlanClassicFolderToKeeperNSF(
            string sourceUid, string destinationUid = null, bool retry = false)
        {
            await SyncDown().ConfigureAwait(false);
            if (!TryGetFolder(sourceUid, out var source) || string.IsNullOrEmpty(source.FolderUid))
                throw new ArgumentException("Select a Classic folder by UID.", nameof(sourceUid));
            if (destinationUid == KeeperNSFConstants.KeeperDriveRootFolderUid) destinationUid = null;
            FolderNode destination = null;
            if (!string.IsNullOrEmpty(destinationUid) && !TryGetKeeperNSFFolder(destinationUid, out destination))
                throw new ArgumentException("Destination is not an NSF folder.", nameof(destinationUid));
            if (destination != null && (destination.FolderKey == null || destination.FolderKey.Length != 32))
                throw new InvalidOperationException("The destination NSF folder key is unavailable.");
            if (destination != null)
            {
                var accessErrors = new Dictionary<string, string>(StringComparer.Ordinal);
                await KeeperNSFAccessHelpers.FetchFolderAccessDataAsync(this, new[] { destinationUid },
                    errorsByFolderUid: accessErrors).ConfigureAwait(false);
                if (accessErrors.TryGetValue(destinationUid, out var accessError))
                    throw new InvalidOperationException($"Destination access could not be read: {accessError}");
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
                    var predecessor = entries.LastOrDefault(x => x.SourceUid == node.ParentUid);
                    targetParent = predecessor != null && predecessor.SourceDepth < availableDepth
                        ? predecessor.SourceUid : predecessor?.TargetParentSourceUid;
                }
                entries.Add(new KeeperNSFFolderConversionEntry
                {
                    SourceUid = node.FolderUid, Name = node.Name, SourceParentUid = node.ParentUid,
                    SourceDepth = item.Depth, TargetDepth = destinationDepth + targetDepth,
                    TargetParentSourceUid = targetParent, RecordUids = node.Records.Distinct(StringComparer.Ordinal).ToArray(),
                    CandidateFolderUids = Array.Empty<string>()
                });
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

            var grants = new List<KeeperNSFFolderAccessGrantRequest>();
            foreach (var entry in entries)
            {
                var node = this.GetFolder(entry.SourceUid);
                var scope = GetClassicShareScopeUid(node);
                if (string.IsNullOrEmpty(scope)) continue;
                var parent = entry.TargetParentSourceUid == null ? null : entries.First(x => x.SourceUid == entry.TargetParentSourceUid);
                var parentNode = parent == null ? null : this.GetFolder(parent.SourceUid);
                var parentScope = GetClassicShareScopeUid(parentNode);
                if (scope == parentScope) continue;
                if (!TryGetSharedFolder(scope, out var shared))
                    throw new InvalidOperationException($"Shared folder {scope} access is unavailable.");
                foreach (var permission in shared.UsersPermissions)
                {
                    if (permission.Owner || permission.Expiration <= DateTimeOffset.UtcNow) continue;
                    var accessor = permission.UserType == UserType.Team ? permission.Uid : permission.Name;
                    if (string.IsNullOrEmpty(accessor))
                        throw new InvalidOperationException($"A member of shared folder {scope} cannot be resolved.");
                    var role = permission.ManageUsers ? (permission.ManageRecords ? "content-share-manager" : "share-manager")
                        : (permission.ManageRecords ? "content-manager" : "viewer");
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
                            FolderUid = entry.SourceUid, Accessor = ownerEmail, Role = "full-manager", AsTeam = false
                        });
                    else
                    {
                        existingOwnerGrant.Role = "full-manager";
                        existingOwnerGrant.Options = null;
                    }
                }
            }

            var appShares = new List<(string AppUid, string SourceUid, bool Editable)>();
            var scopeUids = new HashSet<string>(entries.Select(e => {
                var n = this.GetFolder(e.SourceUid);
                return GetClassicShareScopeUid(n);
            }).Where(x => !string.IsNullOrEmpty(x)), StringComparer.Ordinal);
            foreach (var app in KeeperRecords.OfType<ApplicationRecord>())
            {
                var details = await GetSecretManagerApplication(app.Uid, true).ConfigureAwait(false);
                if (details?.Shares == null)
                    throw new InvalidOperationException($"Application details for {app.Uid} are unavailable; conversion was not started.");
                foreach (var share in details.Shares)
                    if ((share.SecretType == SecretManagerSecretType.Record && placements.ContainsKey(share.SecretUid)) ||
                        (share.SecretType == SecretManagerSecretType.Folder && scopeUids.Contains(share.SecretUid)))
                        appShares.Add((app.Uid, share.SecretUid, share.Editable));
                if (appShares.Any(x => x.AppUid == app.Uid) && (app.RecordKey == null || app.RecordKey.Length != 32))
                    throw new InvalidOperationException($"Application key for {app.Uid} is unavailable.");
            }
            var plan = new KeeperNSFFolderConversionPlan
            {
                SourceUid = sourceUid, DestinationUid = destinationUid, Folders = entries,
                RecordUids = placements.Keys.ToArray(), SkippedPamRecordUids = skippedPam.ToArray(),
                Retry = retry, Placements = placements, Grants = grants, AppShares = appShares, Stage = 1
            };
            if (!retry && entries[0].RecordUids.Count == 0 && KeeperNSFFolderNodes.Any(x =>
                    HasConversionParent(x, destinationUid) &&
                    string.Equals(x.Name, entries[0].Name, StringComparison.Ordinal) &&
                    x.Records.Count > 0))
                throw new InvalidOperationException(
                    $"Classic folder {sourceUid} no longer lists records, but a same-name NSF folder contains records. " +
                    "Inspect the existing NSF folder before starting another conversion.");
            if (retry)
            {
                foreach (var entry in entries)
                    GetClassicFolderRetryCandidates(plan, entry.SourceUid);
            }
            return plan;
        }

        /// <summary>Finds same-name NSF folders under the selected target parent with a readable key.</summary>
        public IReadOnlyList<string> GetClassicFolderRetryCandidates(KeeperNSFFolderConversionPlan plan, string sourceUid)
        {
            if (plan == null || !plan.Retry) throw new ArgumentException("A retry plan is required.", nameof(plan));
            var entry = plan.Folders.FirstOrDefault(x => x.SourceUid == sourceUid);
            if (entry == null) throw new ArgumentException("Source folder is not in the plan.", nameof(sourceUid));
            var parent = entry.TargetParentSourceUid == null ? null :
                plan.Folders.First(x => x.SourceUid == entry.TargetParentSourceUid);
            if (parent != null && parent.ReuseFolderUid == null)
                return entry.CandidateFolderUids = Array.Empty<string>();
            var parentUid = parent == null ? plan.DestinationUid : parent.ReuseFolderUid;
            return entry.CandidateFolderUids = KeeperNSFFolderNodes
                .Where(x => HasConversionParent(x, parentUid)
                    && string.Equals(x.Name, entry.Name, StringComparison.Ordinal)
                    && x.FolderKey?.Length == 32)
                .Select(x => x.FolderUid).ToArray();
        }

        private bool HasConversionParent(FolderNode folder, string expectedParentUid)
        {
            if (!string.IsNullOrEmpty(expectedParentUid))
                return string.Equals(folder.ParentUid, expectedParentUid, StringComparison.Ordinal);
            // The server may represent the NSF root with a synthetic parent UID.
            return string.IsNullOrEmpty(folder.ParentUid) || !TryGetKeeperNSFFolder(folder.ParentUid, out _);
        }

        /// <summary>Executes a reviewed plan. The Classic source is deleted only after complete verification.</summary>
        public async Task<KeeperNSFFolderConversionPlan> ConvertClassicFolderToKeeperNSF(
            KeeperNSFFolderConversionPlan plan, bool deleteSource = false)
        {
            if (plan?.Folders == null || plan.Folders.Count == 0 || plan.Placements == null)
                throw new ArgumentException("A conversion plan is required.", nameof(plan));
            if (plan.Stage != 1)
                throw new InvalidOperationException("This conversion plan was already started; create a new plan to retry.");
            if (plan.Retry && plan.Folders.Any(x => x.ReuseFolderUid != null && !x.CandidateFolderUids.Contains(x.ReuseFolderUid)))
                throw new InvalidOperationException("A selected retry folder is not a matching candidate.");
            if (plan.Folders.Where(x => x.ReuseFolderUid != null).GroupBy(x => x.ReuseFolderUid, StringComparer.Ordinal).Any(x => x.Count() > 1))
                throw new InvalidOperationException("The same NSF folder cannot be reused for multiple Classic folders.");
            await SyncDown().ConfigureAwait(false);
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
                        .Any(uid => TryGetKeeperNSFFolder(uid, out var candidate) && candidate.Records.Count > 0))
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
                        var created = await CreateKeeperNSFFolder(entry.Name, parentUid).ConfigureAwait(false);
                        targetUids[entry.SourceUid] = entry.TargetUid = created;
                    }
                }
                catch (Exception ex)
                {
                    plan.Issues.Add($"Folder {entry.SourceUid}: {ex.Message}");
                    return plan;
                }
            }
            plan.Stage = 3;
            foreach (var grant in plan.Grants)
            {
                try
                {
                    var targetUid = targetUids[grant.FolderUid];
                    var role = await MergeInheritedFolderRole(targetUid, grant).ConfigureAwait(false);
                    if (role == null) continue;
                    await this.GrantKeeperNSFFolderAccessInternal(targetUid, grant.Accessor, role, grant.Options, grant.AsTeam)
                        .ConfigureAwait(false);
                }
                catch (Exception ex) { plan.Issues.Add($"Folder access {grant.FolderUid}/{grant.Accessor}: {ex.Message}"); }
            }
            foreach (var share in plan.AppShares.Where(x => !plan.Placements.ContainsKey(x.SourceUid)))
            {
                var targets = GetConvertedApplicationFolderTargets(plan, share.SourceUid);
                if (targets.Length == 0)
                {
                    plan.Issues.Add($"Application folder share {share.AppUid}/{share.SourceUid} has no target folder.");
                    continue;
                }
                foreach (var target in targets)
                {
                    try { await ApplyConvertedApplicationShare(share.AppUid, target.TargetUid, share.Editable, true).ConfigureAwait(false); }
                    catch (Exception ex) { plan.Issues.Add($"Application folder share {share.AppUid}/{target.TargetUid}: {ex.Message}"); }
                }
            }
            plan.Stage = 4;
            foreach (var recordUid in plan.RecordUids)
            {
                var locations = plan.Placements[recordUid];
                var primary = targetUids[locations[0]];
                try
                {
                    if (!TryGetKeeperNSFRecord(recordUid, out _))
                    {
                        var outcome = await ConvertClassicRecordsToKeeperNSF(new[] { recordUid }, primary).ConfigureAwait(false);
                        if (outcome.Count != 1 || !outcome[0].Success)
                        {
                            plan.Issues.Add($"Record {recordUid}: {outcome.FirstOrDefault()?.Message ?? "no result"}");
                            continue;
                        }
                        plan.ConvertedRecords++;
                    }
                    await SyncDown().ConfigureAwait(false);
                    foreach (var sourceFolderUid in locations)
                    {
                        var targetUid = targetUids[sourceFolderUid];
                        if (GetKeeperNSFFoldersForRecord(recordUid).Contains(targetUid)) continue;
                        var links = await LinkKeeperNSFRecordsToFolders(new[] {
                            new KeeperNSFFolderRecordLinkRequest { FolderUid = targetUid, RecordUid = recordUid }
                        }).ConfigureAwait(false);
                        if (links.Count != 1 || !links[0].Success)
                            plan.Issues.Add($"Record placement {recordUid}/{targetUid}: {links.FirstOrDefault()?.Message ?? "no result"}");
                    }
                }
                catch (Exception ex) { plan.Issues.Add($"Record {recordUid}: {ex.Message}"); }
            }
            foreach (var share in plan.AppShares.Where(x => plan.Placements.ContainsKey(x.SourceUid)))
            {
                if (!TryGetKeeperNSFRecord(share.SourceUid, out _)) continue;
                try { await ApplyConvertedApplicationShare(share.AppUid, share.SourceUid, share.Editable, false).ConfigureAwait(false); }
                catch (Exception ex) { plan.Issues.Add($"Application record share {share.AppUid}/{share.SourceUid}: {ex.Message}"); }
            }
            plan.Stage = 5;
            try { await SyncDown().ConfigureAwait(false); }
            catch (Exception ex)
            {
                plan.Issues.Add($"Final vault refresh failed: {ex.Message}");
                return plan;
            }
            plan.StatusVerified = true;
            plan.ConfirmedRecords = plan.RecordUids.Count(uid => TryGetKeeperNSFRecord(uid, out _));
            var plannedRecordUids = new HashSet<string>(plan.RecordUids, StringComparer.Ordinal);
            plan.RecordsStillInClassic = plan.Folders.Where(x => TryGetFolder(x.SourceUid, out _))
                .SelectMany(x => this.GetFolder(x.SourceUid).Records)
                .Where(plannedRecordUids.Contains).Distinct(StringComparer.Ordinal).Count();
            foreach (var entry in plan.Folders)
                if (!TryGetKeeperNSFFolder(entry.TargetUid, out _)) plan.Issues.Add($"Folder {entry.TargetUid} was not found after sync.");
            if (plan.Retry)
            {
                foreach (var entry in plan.Folders.Where(x => x.ReuseFolderUid != null))
                {
                    if (TryGetKeeperNSFFolder(entry.TargetUid, out var reused) &&
                        reused.Records.Any(uid => !entry.RecordUids.Contains(uid)))
                        plan.Issues.Add($"Retry folder {entry.TargetUid} contains NSF records no longer listed by Classic folder {entry.SourceUid}; verify them manually before deleting the Classic source.");
                }
            }
            foreach (var placement in plan.Placements)
            {
                if (!TryGetKeeperNSFRecord(placement.Key, out _)) plan.Issues.Add($"Record {placement.Key} was not converted.");
                foreach (var sourceFolderUid in placement.Value)
                    if (!GetKeeperNSFFoldersForRecord(placement.Key).Contains(targetUids[sourceFolderUid]))
                        plan.Issues.Add($"Record {placement.Key} is missing from folder {targetUids[sourceFolderUid]}.");
            }
            foreach (var appUid in plan.AppShares.Select(x => x.AppUid).Distinct(StringComparer.Ordinal))
            {
                try
                {
                    var actualShares = (await GetSecretManagerApplication(appUid, true).ConfigureAwait(false))?.Shares;
                    if (actualShares == null)
                    {
                        plan.Issues.Add($"Application {appUid} shares could not be verified.");
                        continue;
                    }
                    foreach (var share in plan.AppShares.Where(x => x.AppUid == appUid))
                    {
                        var isRecord = plan.Placements.ContainsKey(share.SourceUid);
                        var expectedUids = isRecord ? new[] { share.SourceUid } :
                            GetConvertedApplicationFolderTargets(plan, share.SourceUid).Select(x => x.TargetUid);
                        foreach (var expectedUid in expectedUids)
                            if (!actualShares.Any(x => x.SecretUid == expectedUid && x.Editable == share.Editable &&
                                x.SecretType == (isRecord ? SecretManagerSecretType.Record : SecretManagerSecretType.Folder)))
                                plan.Issues.Add($"Application share {appUid}/{expectedUid} was not verified.");
                    }
                }
                catch (Exception ex) { plan.Issues.Add($"Application {appUid} share verification: {ex.Message}"); }
            }
            plan.Complete = plan.Issues.Count == 0;
            if (deleteSource && plan.Complete && plan.SkippedPamRecordUids.Count == 0)
                await DeleteClassicFolderAfterKeeperNSFConversion(plan).ConfigureAwait(false);
            return plan;
        }

        private async Task<string> MergeInheritedFolderRole(string targetUid, KeeperNSFFolderAccessGrantRequest grant)
        {
            var source = this.GetFolder(grant.FolderUid);
            var scopeUid = GetClassicShareScopeUid(source);
            string accessorUid = null;
            if (!string.IsNullOrEmpty(scopeUid) && TryGetSharedFolder(scopeUid, out var shared))
                accessorUid = shared.UsersPermissions.FirstOrDefault(x =>
                    string.Equals(x.Name, grant.Accessor, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(x.Uid, grant.Accessor, StringComparison.Ordinal))?.Uid;
            var permissions = await GetKeeperNSFSharePermissionsAsync(new[] { targetUid }, Array.Empty<string>())
                .ConfigureAwait(false);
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
            if (grant.Role == "full-manager") return grant.Role;
            var classicShare = grant.Role == "share-manager" || grant.Role == "content-share-manager";
            var classicContent = grant.Role == "content-manager" || grant.Role == "content-share-manager";
            if ((!classicShare || inheritedShare) && (!classicContent || inheritedContent)) return null;
            var share = inheritedShare || classicShare;
            var content = inheritedContent || classicContent;
            return share ? (content ? "content-share-manager" : "share-manager") :
                (content ? "content-manager" : "viewer");
        }

        private static string GetClassicShareScopeUid(FolderNode folder)
        {
            if (folder == null) return null;
            return folder.FolderType == FolderType.SharedFolder ? folder.FolderUid :
                folder.FolderType == FolderType.SharedFolderFolder ? folder.SharedFolderUid : null;
        }

        private KeeperNSFFolderConversionEntry[] GetConvertedApplicationFolderTargets(
            KeeperNSFFolderConversionPlan plan, string sourceScopeUid)
        {
            return plan.Folders.Where(entry =>
            {
                if (GetClassicShareScopeUid(this.GetFolder(entry.SourceUid)) != sourceScopeUid) return false;
                if (entry.TargetParentSourceUid == null) return true;
                return GetClassicShareScopeUid(this.GetFolder(entry.TargetParentSourceUid)) != sourceScopeUid;
            }).ToArray();
        }

        private async Task ApplyConvertedApplicationShare(string appUid, string secretUid, bool editable, bool isFolder)
        {
            if (isFolder)
            {
                await this.GrantKeeperNSFFolderToApplicationInternal(secretUid, appUid, editable).ConfigureAwait(false);
                return;
            }

            // Record conversion retains the UID and record key, so a Classic KSM
            // record share remains valid. Check the application before attempting
            // a new NSF share; the v3 record-share API rejects AT_APPLICATION.
            var application = await GetSecretManagerApplication(appUid, true).ConfigureAwait(false);
            var existing = application?.Shares?.FirstOrDefault(x =>
                x.SecretType == SecretManagerSecretType.Record &&
                string.Equals(x.SecretUid, secretUid, StringComparison.Ordinal));
            if (existing != null)
            {
                if (existing.Editable != editable)
                    throw new InvalidOperationException(
                        $"Application record share {appUid}/{secretUid} changed its editable setting during conversion.");
                return;
            }

            throw new InvalidOperationException(
                $"Application record share {appUid}/{secretUid} was not retained after conversion.");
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
                foreach (var sourceFolderUid in placement.Value)
                    if (!GetKeeperNSFFoldersForRecord(placement.Key).Contains(plan.Folders.First(x => x.SourceUid == sourceFolderUid).TargetUid))
                        throw new InvalidOperationException($"Record placement {placement.Key}/{sourceFolderUid} is missing; Classic source retained.");
            }
            var remaining = currentFolderUids.SelectMany(x => this.GetFolder(x).Records)
                .Distinct(StringComparer.Ordinal).Where(x => !plan.Placements.ContainsKey(x) || !TryGetKeeperNSFRecord(x, out _)).ToArray();
            if (remaining.Length != 0)
                throw new InvalidOperationException("Classic source still contains unconverted records; source retained.");
            await this.DeleteVaultObjects(new[] { new RecordPath { FolderUid = plan.SourceUid } }, true).ConfigureAwait(false);
            await SyncDown().ConfigureAwait(false);
            plan.SourceDeleted = !TryGetFolder(plan.SourceUid, out _);
            if (!plan.SourceDeleted) plan.Issues.Add("Classic source still appears after deletion.");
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
