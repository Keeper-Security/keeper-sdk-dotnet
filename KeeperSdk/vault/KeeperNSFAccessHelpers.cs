using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Utils;
using FolderProto = Folder;
using RecordDetailsProto = Record.V3.Details;

namespace KeeperSecurity.Vault
{
    internal sealed class KeeperNSFAccessorInfo
    {
        public string AccessTypeUid { get; set; }
        public int AccessType { get; set; } 
        public bool Owner { get; set; }
        public bool Inherited { get; set; }
        public bool DeniedAccess { get; set; }
        public string Username { get; set; }
        public Dictionary<string, bool> Permissions { get; set; }
        public bool CanUpdateAccess { get; set; }
        public bool CanChangeOwnership { get; set; }
        public bool CanDelete { get; set; }
    }

    /// <summary>
    /// Shared NSF folder/record access loading, permission blobs, and client-side permission gates.
    /// </summary>
    internal static class KeeperNSFAccessHelpers
    {
        private static readonly IReadOnlyDictionary<string, string> PermissionKeyAliases = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["can_update_access"] = "canUpdateAccess",
            ["can_update_setting"] = "canUpdateSetting",
            ["can_delete"] = "canDelete",
            ["can_change_ownership"] = "canChangeOwnership",
            ["can_edit"] = "canEdit",
            ["can_view"] = "canView",
            ["can_list_access"] = "canListAccess",
            ["can_add"] = "canAdd",
            ["can_remove"] = "canRemove",
            ["can_edit_records"] = "canEditRecords",
            ["can_view_records"] = "canViewRecords",
            ["can_approve_access"] = "canApproveAccess",
            ["can_request_access"] = "canRequestAccess",
            ["can_list_records"] = "canListRecords",
            ["can_list_folders"] = "canListFolders",
        };

        internal static string SerializeFolderPermissions(FolderProto.FolderPermissions permissions)
        {
            if (permissions == null)
            {
                return string.Empty;
            }

            var payload = FolderPermissionsToCamelCaseDictionary(permissions);
            return Encoding.UTF8.GetString(JsonUtils.DumpJson(payload, indent: false));
        }

        /// <summary>
        /// Fetch folder accessors for a single folder UID. This calls the batch overload.
        /// </summary>
        internal static Task<IReadOnlyList<FolderProto.FolderAccessData>> FetchFolderAccessDataAsync(
            VaultOnline vault,
            string folderUid)
        {
            return FetchFolderAccessDataAsync(vault, new[] { folderUid }, pageSize: 100);
        }

        // Loads who has access to the given NSF folders (up to 20 UIDs per request).
        // Used by folder-access batch prepare and permission checks.
        // If a row is missing its folder UID, we copy it from the parent result so callers can group by folder.
        // Optional errorsByFolderUid gets per-folder fetch failures — don't treat those as an empty ACL.
        internal static async Task<IReadOnlyList<FolderProto.FolderAccessData>> FetchFolderAccessDataAsync(
            VaultOnline vault,
            IEnumerable<string> folderUids,
            int pageSize = 100,
            IDictionary<string, string> errorsByFolderUid = null)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));
            if (folderUids == null) throw new ArgumentNullException(nameof(folderUids));

            var allAccessors = new List<FolderProto.FolderAccessData>();

            if (pageSize <= 0) pageSize = 100;
            if (pageSize > 1000) pageSize = 1000;

            var foldersList = folderUids.Where(f => !string.IsNullOrEmpty(f)).ToList();
            // Larger ACL requests can omit accessors even when the server returns a folder result.
            for (int i = 0; i < foldersList.Count; i += MaxFolderAccessUidsPerRequest)
            {
                var batch = foldersList.Skip(i).Take(MaxFolderAccessUidsPerRequest).ToList();
                var returnedFolderUids = new HashSet<string>(StringComparer.Ordinal);
                FolderProto.V3.ContinuationToken continuationToken = null;

                do
                {
                    var rq = new FolderProto.V3.GetFolderAccessRequest();
                    foreach (var f in batch)
                    {
                        rq.FolderUid.Add(ByteString.CopyFrom(f.Base64UrlDecode()));
                    }

                    if (continuationToken != null)
                    {
                        rq.ContinuationToken = continuationToken;
                    }

                    rq.PageSize = pageSize;

                    var rs = await vault.Auth.ExecuteAuthRest<FolderProto.V3.GetFolderAccessRequest, FolderProto.V3.GetFolderAccessResponse>(
                        "vault/folders/v3/access", rq).ConfigureAwait(false);

                    if (rs == null)
                    {
                        throw new VaultException("GetFolderAccessResponse was null from server.");
                    }

                    if (rs.HasMore && rs.ContinuationToken == null)
                    {
                        throw new VaultException("Server indicated more results but did not provide a continuation token.");
                    }

                    if (rs.FolderAccessResults != null)
                    {
                        foreach (var result in rs.FolderAccessResults)
                        {
                            if (result == null)
                            {
                                continue;
                            }

                            ByteString resultFolderUid = null;
                            string resultFolderUidB64 = null;
                            if (result.FolderUid != null && !result.FolderUid.IsEmpty)
                            {
                                resultFolderUid = result.FolderUid;
                                resultFolderUidB64 = CryptoUtils.Base64UrlEncode(resultFolderUid.ToByteArray());
                                returnedFolderUids.Add(resultFolderUidB64);
                            }

                            if (result.Error != null)
                            {
                                var errorMessage = string.IsNullOrWhiteSpace(result.Error.Message)
                                    ? result.Error.ToString()
                                    : result.Error.Message;
                                System.Diagnostics.Trace.TraceWarning($"GetFolderAccessResult error: {errorMessage}");
                                if (errorsByFolderUid != null && !string.IsNullOrEmpty(resultFolderUidB64))
                                {
                                    errorsByFolderUid[resultFolderUidB64] = string.IsNullOrWhiteSpace(errorMessage)
                                        ? "Failed to fetch folder access."
                                        : errorMessage;
                                }
                                continue;
                            }

                            if (result.Accessors == null || result.Accessors.Count == 0)
                            {
                                continue;
                            }

                            foreach (var accessor in result.Accessors)
                            {
                                if (accessor == null)
                                {
                                    continue;
                                }

                                // Nested accessors often omit FolderUid; stamp from the parent result.
                                if ((accessor.FolderUid == null || accessor.FolderUid.IsEmpty)
                                    && resultFolderUid != null)
                                {
                                    accessor.FolderUid = resultFolderUid;
                                }

                                allAccessors.Add(accessor);
                            }
                        }
                    }

                    continuationToken = rs.HasMore ? rs.ContinuationToken : null;
                }
                while (continuationToken != null);

                if (errorsByFolderUid != null)
                {
                    foreach (var requestedFolderUid in batch)
                    {
                        if (!returnedFolderUids.Contains(requestedFolderUid)
                            && !errorsByFolderUid.ContainsKey(requestedFolderUid))
                        {
                            errorsByFolderUid[requestedFolderUid] = "Server returned no folder access result.";
                        }
                    }
                }
            }

            return allAccessors;
        }

        // Batched vault/records/v3/details/access call; merges pages and UID chunks for permission checks.
        internal static async Task<RecordDetailsProto.RecordAccessResponse> FetchRecordAccessDetailsAsync(
            VaultOnline vault,
            IEnumerable<string> recordUids)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));
            if (recordUids == null) throw new ArgumentNullException(nameof(recordUids));

            var uids = recordUids
                .Where(uid => !string.IsNullOrWhiteSpace(uid))
                .Select(uid => uid.Trim())
                .Distinct(StringComparer.Ordinal)
                .ToList();

            var merged = new RecordDetailsProto.RecordAccessResponse();
            if (uids.Count == 0)
            {
                return merged;
            }

            for (var offset = 0; offset < uids.Count; offset += MaxRecordAccessUidsPerRequest)
            {
                var chunk = uids.Skip(offset).Take(MaxRecordAccessUidsPerRequest).ToList();
                var page = new Keeper.Api.Common.Page
                {
                    PageNumber = DefaultRecordAccessPageNumber,
                    PageSize = DefaultRecordAccessPageSize,
                };

                while (true)
                {
                    var rq = new RecordDetailsProto.RecordAccessRequest
                    {
                        Page = page,
                    };
                    foreach (var recordUid in chunk)
                    {
                        rq.RecordUids.Add(ByteString.CopyFrom(recordUid.Base64UrlDecode()));
                    }

                    var rs = await vault.Auth
                        .ExecuteAuthRest<RecordDetailsProto.RecordAccessRequest, RecordDetailsProto.RecordAccessResponse>(
                            "vault/records/v3/details/access", rq)
                        .ConfigureAwait(false);

                    if (rs == null)
                    {
                        break;
                    }

                    merged.RecordAccesses.AddRange(rs.RecordAccesses);
                    merged.ForbiddenRecords.AddRange(rs.ForbiddenRecords);

                    if (rs.PageInfo == null || !rs.PageInfo.HasMore)
                    {
                        break;
                    }

                    page = new Keeper.Api.Common.Page
                    {
                        PageNumber = rs.PageInfo.PageNumber + 1,
                        PageSize = ClampRecordAccessPageSize(rs.PageInfo.PageSize > 0
                            ? rs.PageInfo.PageSize
                            : DefaultRecordAccessPageSize),
                        CursorToken = rs.PageInfo.CursorToken ?? string.Empty,
                    };
                }
            }

            return merged;
        }

        private const int MaxFolderAccessUidsPerRequest = 20;
        // Record access API limits
        private const int MaxRecordAccessUidsPerRequest = 100;
        private const int DefaultRecordAccessPageNumber = 0;
        private const int DefaultRecordAccessPageSize = 500;
        private const int MaxRecordAccessPageSize = 500;

        private static int ClampRecordAccessPageSize(int pageSize)
        {
            if (pageSize <= 0) return DefaultRecordAccessPageSize;
            return Math.Min(pageSize, MaxRecordAccessPageSize);
        }

        // Throws when the current user lacks can_update_access on the folder (share/revoke/inherit changes).
        internal static async Task RequireKeeperNSFFolderSharePermissionAsync(VaultOnline vault, string folderUid)
        {
            await RequireKeeperNSFFolderPermissionAsync(
                vault,
                folderUid,
                "can_update_access",
                "You do not have permission to share this folder.").ConfigureAwait(false);
        }

        /// <summary>
        /// Batch-evaluates share permission for the current user on many folders.
        /// </summary>
        /// <returns>Map of folder UID → denial message. UIDs not present are allowed.</returns>
        internal static async Task<IReadOnlyDictionary<string, string>> EvaluateKeeperNSFFolderSharePermissionsAsync(
            VaultOnline vault,
            IEnumerable<string> folderUids)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));

            var denied = new Dictionary<string, string>(StringComparer.Ordinal);
            if (folderUids == null)
            {
                return denied;
            }

            var uids = folderUids
                .Where(uid => !string.IsNullOrWhiteSpace(uid))
                .Select(uid => uid.Trim())
                .Distinct(StringComparer.Ordinal)
                .ToList();

            foreach (var folderUid in uids)
            {
                try
                {
                    await RequireKeeperNSFFolderSharePermissionAsync(vault, folderUid).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    denied[folderUid] = ex.Message;
                }
            }

            return denied;
        }

        // Throws when the current user lacks can_add (link records into the folder).
        internal static async Task RequireKeeperNSFFolderAddPermissionAsync(VaultOnline vault, string folderUid)
        {
            await RequireKeeperNSFFolderPermissionAsync(
                vault,
                folderUid,
                "can_add",
                "You do not have permission to add content to this folder.").ConfigureAwait(false);
        }

        /// <summary> 
        /// Checks if the current user can delete the given folders and records (the owner or someone with 
        /// <c>can_delete</c> access). Uses saved access data and checks with the server if that data is missing,
        /// If no access data is available, the server decides.
        /// </summary>
        /// <returns>UID → error message for items that cannot be deleted. UIDs not listed are allowed.</returns>
        internal static async Task<IReadOnlyDictionary<string, string>> EvaluateKeeperNSFDeletePermissionsAsync(
            VaultOnline vault,
            IEnumerable<string> folderUids,
            IEnumerable<string> recordUids)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));

            var denied = new Dictionary<string, string>(StringComparer.Ordinal);
            var accountUidB64 = GetCurrentUserAccountUidB64(vault);

            foreach (var folderUid in (folderUids ?? Enumerable.Empty<string>())
                         .Where(uid => !string.IsNullOrWhiteSpace(uid) && !IsKeeperNSFVaultRootFolderUid(uid))
                         .Distinct(StringComparer.Ordinal))
            {
                var accessors = await CollectKeeperNSFFolderAccessorsAsync(vault, folderUid).ConfigureAwait(false);
                if (accessors.Count == 0)
                {
                    continue;
                }

                var allowed = accessors.Any(a =>
                    IsCurrentUserNsfAccessor(a, vault, accountUidB64)
                    && !a.DeniedAccess
                    && (a.Owner || IsAccessTypeOwner(a.AccessType) || GetPermissionValue(a.Permissions, "can_delete")));
                if (!allowed)
                {
                    denied[folderUid] = "You do not have permission to delete this folder.";
                }
            }

            foreach (var recordUid in (recordUids ?? Enumerable.Empty<string>())
                         .Where(uid => !string.IsNullOrWhiteSpace(uid))
                         .Distinct(StringComparer.Ordinal))
            {
                var accessors = await CollectKeeperNSFRecordAccessorsAsync(vault, recordUid).ConfigureAwait(false);
                if (accessors.Count == 0)
                {
                    continue;
                }

                var allowed = accessors.Any(a =>
                    IsCurrentUserNsfAccessor(a, vault, accountUidB64)
                    && !a.DeniedAccess
                    && (a.Owner || GetRecordPermissionValue(a, "can_delete")));
                if (!allowed)
                {
                    denied[recordUid] = "You do not have permission to delete this record.";
                }
            }

            return denied;
        }

        // Throws when the current user lacks can_remove (unlink records from the folder).
        internal static async Task RequireKeeperNSFFolderRemovePermissionAsync(VaultOnline vault, string folderUid)
        {
            await RequireKeeperNSFFolderPermissionAsync(
                vault,
                folderUid,
                "can_remove",
                "You do not have permission to remove content from this folder.").ConfigureAwait(false);
        }

        /// <summary>
        /// Batch-evaluates folder add permission for the current user.
        /// </summary>
        /// <returns>Map of folder UID → denial message. UIDs not present are allowed.</returns>
        internal static async Task<IReadOnlyDictionary<string, string>> EvaluateKeeperNSFFolderAddPermissionsAsync(
            VaultOnline vault,
            IEnumerable<string> folderUids)
        {
            return await EvaluateKeeperNSFFolderPermissionsAsync(
                vault,
                folderUids,
                RequireKeeperNSFFolderAddPermissionAsync).ConfigureAwait(false);
        }

        /// <summary>
        /// Batch-evaluates folder remove permission for the current user.
        /// </summary>
        /// <returns>Map of folder UID → denial message. UIDs not present are allowed.</returns>
        internal static async Task<IReadOnlyDictionary<string, string>> EvaluateKeeperNSFFolderRemovePermissionsAsync(
            VaultOnline vault,
            IEnumerable<string> folderUids)
        {
            return await EvaluateKeeperNSFFolderPermissionsAsync(
                vault,
                folderUids,
                RequireKeeperNSFFolderRemovePermissionAsync).ConfigureAwait(false);
        }

        // Runs a folder permission check per UID without throwing; used by batch link/unlink prep.
        private static async Task<IReadOnlyDictionary<string, string>> EvaluateKeeperNSFFolderPermissionsAsync(
            VaultOnline vault,
            IEnumerable<string> folderUids,
            Func<VaultOnline, string, Task> requireAsync)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));

            var denied = new Dictionary<string, string>(StringComparer.Ordinal);
            if (folderUids == null)
            {
                return denied;
            }

            var uids = folderUids
                .Select(uid => uid?.Trim() ?? string.Empty)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            foreach (var folderUid in uids)
            {
                try
                {
                    await requireAsync(vault, folderUid).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    denied[folderUid] = ex.Message;
                }
            }

            return denied;
        }

        // Throws when the current user lacks can_update_access on the record (share/unshare).
        internal static async Task RequireKeeperNSFRecordSharePermissionAsync(VaultOnline vault, string recordUid)
        {
            await RequireKeeperNSFRecordPermissionAsync(
                vault,
                recordUid,
                "can_update_access",
                "You do not have permission to share this record.").ConfigureAwait(false);
        }

        /// <summary>
        /// Batch-evaluates share permission for the current user on many records.
        /// Uses the server access API so cached ACL state cannot authorize a stale mutation.
        /// </summary>
        /// <returns>Map of record UID → denial message. UIDs not present are allowed.</returns>
        internal static async Task<IReadOnlyDictionary<string, string>> EvaluateKeeperNSFRecordSharePermissionsAsync(
            VaultOnline vault,
            IEnumerable<string> recordUids)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));

            var denied = new Dictionary<string, string>(StringComparer.Ordinal);
            if (recordUids == null)
            {
                return denied;
            }

            var uids = recordUids
                .Where(uid => !string.IsNullOrWhiteSpace(uid))
                .Select(uid => uid.Trim())
                .Distinct(StringComparer.Ordinal)
                .ToList();
            if (uids.Count == 0)
            {
                return denied;
            }

            const string permissionKey = "can_update_access";
            const string errorMessage = "You do not have permission to share this record.";
            var accountUidB64 = GetCurrentUserAccountUidB64(vault);
            var needsApi = uids;

            RecordDetailsProto.RecordAccessResponse accessRs;
            try
            {
                accessRs = await FetchRecordAccessDetailsAsync(vault, needsApi).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                foreach (var recordUid in needsApi)
                {
                    denied[recordUid] = $"Could not verify share permission: {ex.Message}";
                }

                return denied;
            }

            var forbidden = new HashSet<string>(StringComparer.Ordinal);
            if (accessRs?.ForbiddenRecords != null)
            {
                foreach (var forbiddenUid in accessRs.ForbiddenRecords)
                {
                    if (forbiddenUid == null || forbiddenUid.IsEmpty)
                    {
                        continue;
                    }

                    forbidden.Add(forbiddenUid.ToByteArray().Base64UrlEncode());
                }
            }

            var accessorsByRecord = new Dictionary<string, List<KeeperNSFAccessorInfo>>(StringComparer.Ordinal);
            if (accessRs?.RecordAccesses != null)
            {
                foreach (var row in accessRs.RecordAccesses)
                {
                    var data = row?.Data;
                    if (data?.RecordUid == null || data.RecordUid.IsEmpty)
                    {
                        continue;
                    }

                    var recordUid = data.RecordUid.ToByteArray().Base64UrlEncode();
                    if (!accessorsByRecord.TryGetValue(recordUid, out var list))
                    {
                        list = new List<KeeperNSFAccessorInfo>();
                        accessorsByRecord[recordUid] = list;
                    }

                    list.Add(new KeeperNSFAccessorInfo
                    {
                        AccessTypeUid = data.AccessTypeUid.ToByteArray().Base64UrlEncode(),
                        AccessType = (int)data.AccessType,
                        Owner = data.Owner,
                        Inherited = data.Inherited,
                        DeniedAccess = data.DeniedAccess,
                        Username = row.AccessorInfo?.Name,
                        CanUpdateAccess = data.CanUpdateAccess,
                        CanChangeOwnership = data.CanChangeOwnership,
                        CanDelete = data.CanDelete,
                    });
                }
            }

            foreach (var recordUid in needsApi)
            {
                if (forbidden.Contains(recordUid))
                {
                    denied[recordUid] = errorMessage;
                    continue;
                }

                if (!accessorsByRecord.TryGetValue(recordUid, out var accessors) || accessors.Count == 0)
                {
                    denied[recordUid] = $"No accessors data found for record {recordUid}.";
                    continue;
                }

                if (!TryEvaluateRecordPermission(
                        accessors, vault, accountUidB64, permissionKey, errorMessage, out var denyMessage))
                {
                    denied[recordUid] = denyMessage;
                }
            }

            return denied;
        }

        private static bool TryEvaluateRecordPermission(
            IReadOnlyList<KeeperNSFAccessorInfo> accessors,
            VaultOnline vault,
            string accountUidB64,
            string permissionKey,
            string errorMessage,
            out string denyMessage)
        {
            denyMessage = null;
            if (accessors == null || accessors.Count == 0)
            {
                denyMessage = "No accessors data found.";
                return false;
            }

            var foundCurrentUser = false;
            foreach (var accessor in accessors)
            {
                if (!IsCurrentUserNsfAccessor(accessor, vault, accountUidB64))
                {
                    continue;
                }

                foundCurrentUser = true;
                if (accessor.DeniedAccess)
                {
                    continue;
                }

                if (accessor.Owner || GetRecordPermissionValue(accessor, permissionKey))
                {
                    return true;
                }
            }

            denyMessage = foundCurrentUser
                ? errorMessage
                : "No accessors data found for the current user.";
            return false;
        }

        internal static async Task RequireKeeperNSFRecordOwnershipPermissionAsync(VaultOnline vault, string recordUid)
        {
            await RequireKeeperNSFRecordPermissionAsync(
                vault,
                recordUid,
                "can_change_ownership",
                "You do not have permission to transfer ownership of this record.").ConfigureAwait(false);
        }

        internal static async Task RequireKeeperNSFFolderPermissionAsync(
            VaultOnline vault,
            string folderUid,
            string permissionKey,
            string errorMessage)
        {
            // NSF vault root has no folder-access ACL payload; owners operate via data key.
            if (IsKeeperNSFVaultRootFolderUid(folderUid))
            {
                return;
            }

            var accessors = await CollectKeeperNSFFolderAccessorsAsync(
                vault, folderUid, forceRefresh: true).ConfigureAwait(false);
            if (accessors.Count == 0)
            {
                throw new VaultException($"No accessors data found for folder {folderUid}.");
            }

            var accountUidB64 = GetCurrentUserAccountUidB64(vault);
            var foundCurrentUser = false;

            foreach (var accessor in accessors)
            {
                if (!IsCurrentUserNsfAccessor(accessor, vault, accountUidB64))
                {
                    continue;
                }

                foundCurrentUser = true;

                if (accessor.DeniedAccess)
                {
                    continue;
                }

                if (accessor.Owner || IsAccessTypeOwner(accessor.AccessType))
                {
                    return;
                }

                if (GetPermissionValue(accessor.Permissions, permissionKey))
                {
                    return;
                }
            }

            if (!foundCurrentUser)
            {
                throw new VaultException($"No accessors data found for folder {folderUid}.");
            }

            throw new VaultException(errorMessage);
        }

        private static bool IsKeeperNSFVaultRootFolderUid(string folderUid)
        {
            return string.IsNullOrEmpty(folderUid)
                || string.Equals(folderUid, "/", StringComparison.Ordinal)
                || string.Equals(folderUid, "root", StringComparison.OrdinalIgnoreCase)
                || string.Equals(folderUid, KeeperNSFConstants.KeeperDriveRootFolderUid, StringComparison.Ordinal);
        }

        internal static async Task RequireKeeperNSFRecordPermissionAsync(
            VaultOnline vault,
            string recordUid,
            string permissionKey,
            string errorMessage)
        {
            var accessors = await CollectKeeperNSFRecordAccessorsAsync(
                vault, recordUid, forceRefresh: true).ConfigureAwait(false);
            if (accessors.Count == 0)
            {
                throw new VaultException($"No accessors data found for record {recordUid}.");
            }

            var accountUidB64 = GetCurrentUserAccountUidB64(vault);
            var foundCurrentUser = false;

            foreach (var accessor in accessors)
            {
                if (!IsCurrentUserNsfAccessor(accessor, vault, accountUidB64))
                {
                    continue;
                }

                foundCurrentUser = true;

                if (accessor.DeniedAccess)
                {
                    continue;
                }

                if (accessor.Owner)
                {
                    return;
                }

                if (GetRecordPermissionValue(accessor, permissionKey))
                {
                    return;
                }
            }

            if (!foundCurrentUser)
            {
                throw new VaultException($"No accessors data found for record {recordUid}.");
            }

            throw new VaultException(errorMessage);
        }

        internal static async Task<IReadOnlyList<KeeperNSFAccessorInfo>> CollectKeeperNSFFolderAccessorsAsync(
            VaultOnline vault,
            string folderUid,
            bool forceRefresh = false)
        {
            if (forceRefresh)
            {
                return await FetchFolderAccessorsFromApiAsync(vault, folderUid).ConfigureAwait(false);
            }

            var accessors = vault.Storage.KdFolderAccesses
                .GetLinksForSubject(folderUid)
                .Select(FromStoredFolderAccess)
                .ToList();

            if (accessors.Count > 0)
            {
                var accountUidB64 = GetCurrentUserAccountUidB64(vault);
                var hasCurrentUserAccessor = accessors.Any(a => IsCurrentUserNsfAccessor(a, vault, accountUidB64));
                if (!hasCurrentUserAccessor || StoredFolderAccessNeedsPermissionRefresh(vault, folderUid, accountUidB64))
                {
                    var fromApi = await FetchFolderAccessorsFromApiAsync(vault, folderUid).ConfigureAwait(false);
                    if (fromApi.Count > 0)
                    {
                        return fromApi;
                    }
                }

                return accessors;
            }

            return await FetchFolderAccessorsFromApiAsync(vault, folderUid).ConfigureAwait(false);
        }

        internal static async Task<IReadOnlyList<KeeperNSFAccessorInfo>> CollectKeeperNSFRecordAccessorsAsync(
            VaultOnline vault,
            string recordUid,
            bool forceRefresh = false)
        {
            if (forceRefresh)
            {
                return await FetchRecordAccessorsFromApiAsync(vault, recordUid).ConfigureAwait(false);
            }

            var accessors = vault.Storage.KdRecordAccesses
                .GetLinksForSubject(recordUid)
                .Select(FromStoredRecordAccess)
                .ToList();

            if (accessors.Count > 0)
            {
                var accountUidB64 = GetCurrentUserAccountUidB64(vault);
                var hasCurrentUserAccessor = accessors.Any(a => IsCurrentUserNsfAccessor(a, vault, accountUidB64));
                if (!hasCurrentUserAccessor)
                {
                    var fromApi = await FetchRecordAccessorsFromApiAsync(vault, recordUid).ConfigureAwait(false);
                    if (fromApi.Count > 0)
                    {
                        return fromApi;
                    }
                }

                return accessors;
            }

            return await FetchRecordAccessorsFromApiAsync(vault, recordUid).ConfigureAwait(false);
        }

        internal static bool IsKeeperNSFFolderOwnerUser(VaultOnline vault, string folderUid)
        {
            var accountUidB64 = GetCurrentUserAccountUidB64(vault);
            var username = vault.Auth?.Username;
            var (ownerUsername, ownerAccountUid) = GetFolderOwnerInfo(vault, folderUid);

            return IsKeeperNSFFolderAccessorOwner(accountUidB64, username, ownerAccountUid, ownerUsername);
        }

        internal static bool IsKeeperNSFFolderOwner(
            VaultOnline vault, string folderUid, NsfShareRecipient recipient, ByteString accessTypeUid)
        {
            if (recipient.Kind != NsfShareRecipientKind.User || accessTypeUid == null || accessTypeUid.IsEmpty)
            {
                return false;
            }

            var (ownerUsername, ownerAccountUid) = GetFolderOwnerInfo(vault, folderUid);
            return IsKeeperNSFFolderAccessorOwner(
                CryptoUtils.Base64UrlEncode(accessTypeUid.ToByteArray()),
                recipient.Identifier,
                ownerAccountUid,
                ownerUsername);
        }

        internal static bool IsKeeperNSFFolderAccessorOwner(
            string accessTypeUid,
            string username,
            string ownerAccountUid,
            string ownerUsername)
        {
            if (!string.IsNullOrEmpty(ownerAccountUid)
                && string.Equals(accessTypeUid, ownerAccountUid, StringComparison.Ordinal))
            {
                return true;
            }

            return !string.IsNullOrEmpty(ownerUsername)
                && !string.IsNullOrEmpty(username)
                && string.Equals(username, ownerUsername, StringComparison.OrdinalIgnoreCase);
        }

        private static KeeperNSFAccessorInfo FromStoredFolderAccess(IStorageKdFolderAccess access)
        {
            return new KeeperNSFAccessorInfo
            {
                AccessTypeUid = access.AccessTypeUid,
                AccessType = access.AccessType,
                Inherited = access.Inherited,
                DeniedAccess = access.DeniedAccess,
                Permissions = ParsePermissionsJson(access.PermissionsJson),
            };
        }

        private static KeeperNSFAccessorInfo FromStoredRecordAccess(IStorageKdRecordAccess access)
        {
            return new KeeperNSFAccessorInfo
            {
                AccessTypeUid = access.AccessTypeUid,
                AccessType = access.AccessType,
                Owner = access.Owner,
                Inherited = access.Inherited,
                DeniedAccess = access.DeniedAccess,
                CanUpdateAccess = access.CanUpdateAccess,
                CanChangeOwnership = access.CanChangeOwnership,
                CanDelete = access.CanDelete,
            };
        }

        private static async Task<IReadOnlyList<KeeperNSFAccessorInfo>> FetchFolderAccessorsFromApiAsync(
            VaultOnline vault,
            string folderUid)
        {
            var accessors = new List<KeeperNSFAccessorInfo>();
            try
            {
                foreach (var accessor in await FetchFolderAccessDataAsync(vault, folderUid).ConfigureAwait(false))
                {
                    accessors.Add(new KeeperNSFAccessorInfo
                    {
                        AccessTypeUid = accessor.AccessTypeUid.ToByteArray().Base64UrlEncode(),
                        AccessType = (int)accessor.AccessType,
                        Owner = accessor.AccessType == FolderProto.AccessType.AtOwner,
                        Inherited = accessor.Inherited,
                        DeniedAccess = accessor.DeniedAccess,
                        Permissions = FolderPermissionsToLookupDictionary(accessor.Permissions),
                    });
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.TraceWarning(
                    $"KeeperNSF: Could not fetch folder access for '{folderUid}': {ex.Message}");
            }

            return accessors;
        }

        private static async Task<IReadOnlyList<KeeperNSFAccessorInfo>> FetchRecordAccessorsFromApiAsync(
            VaultOnline vault,
            string recordUid)
        {
            var accessors = new List<KeeperNSFAccessorInfo>();
            try
            {
                var rs = await FetchRecordAccessDetailsAsync(vault, new[] { recordUid }).ConfigureAwait(false);
                foreach (var row in rs.RecordAccesses)
                {
                    var data = row?.Data;
                    if (data == null)
                    {
                        continue;
                    }

                    accessors.Add(new KeeperNSFAccessorInfo
                    {
                        AccessTypeUid = data.AccessTypeUid.ToByteArray().Base64UrlEncode(),
                        AccessType = (int)data.AccessType,
                        Owner = data.Owner,
                        Inherited = data.Inherited,
                        DeniedAccess = data.DeniedAccess,
                        Username = row.AccessorInfo?.Name,
                        CanUpdateAccess = data.CanUpdateAccess,
                        CanChangeOwnership = data.CanChangeOwnership,
                        CanDelete = data.CanDelete,
                    });
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.TraceWarning(
                    $"KeeperNSF: Could not fetch record access for '{recordUid}': {ex.Message}");
            }

            return accessors;
        }

        private static Dictionary<string, bool> FolderPermissionsToCamelCaseDictionary(
            FolderProto.FolderPermissions permissions)
        {
            return new Dictionary<string, bool>(StringComparer.Ordinal)
            {
                ["canAdd"] = permissions.CanAdd,
                ["canRemove"] = permissions.CanRemove,
                ["canDelete"] = permissions.CanDelete,
                ["canListAccess"] = permissions.CanListAccess,
                ["canUpdateAccess"] = permissions.CanUpdateAccess,
                ["canChangeOwnership"] = permissions.CanChangeOwnership,
                ["canEditRecords"] = permissions.CanEditRecords,
                ["canViewRecords"] = permissions.CanViewRecords,
                ["canApproveAccess"] = permissions.CanApproveAccess,
                ["canRequestAccess"] = permissions.CanRequestAccess,
                ["canUpdateSetting"] = permissions.CanUpdateSetting,
                ["canListRecords"] = permissions.CanListRecords,
                ["canListFolders"] = permissions.CanListFolders,
            };
        }

        private static Dictionary<string, bool> FolderPermissionsToLookupDictionary(
            FolderProto.FolderPermissions permissions)
        {
            if (permissions == null)
            {
                return new Dictionary<string, bool>(StringComparer.Ordinal);
            }

            var lookup = FolderPermissionsToCamelCaseDictionary(permissions);
            lookup["can_add"] = permissions.CanAdd;
            lookup["can_remove"] = permissions.CanRemove;
            lookup["can_delete"] = permissions.CanDelete;
            lookup["can_list_access"] = permissions.CanListAccess;
            lookup["can_update_access"] = permissions.CanUpdateAccess;
            lookup["can_change_ownership"] = permissions.CanChangeOwnership;
            lookup["can_edit_records"] = permissions.CanEditRecords;
            lookup["can_view_records"] = permissions.CanViewRecords;
            lookup["can_approve_access"] = permissions.CanApproveAccess;
            lookup["can_request_access"] = permissions.CanRequestAccess;
            lookup["can_update_setting"] = permissions.CanUpdateSetting;
            lookup["can_list_records"] = permissions.CanListRecords;
            lookup["can_list_folders"] = permissions.CanListFolders;
            return lookup;
        }

        private static Dictionary<string, bool> ParsePermissionsJson(string permissionsJson)
        {
            if (string.IsNullOrEmpty(permissionsJson))
            {
                return new Dictionary<string, bool>(StringComparer.Ordinal);
            }

            try
            {
                var parsed = JsonUtils.ParseJson<Dictionary<string, bool>>(Encoding.UTF8.GetBytes(permissionsJson));
                return parsed ?? new Dictionary<string, bool>(StringComparer.Ordinal);
            }
            catch
            {
                return new Dictionary<string, bool>(StringComparer.Ordinal);
            }
        }

        private static bool GetPermissionValue(Dictionary<string, bool> permissions, string key)
        {
            if (permissions == null || permissions.Count == 0)
            {
                return false;
            }

            if (permissions.TryGetValue(key, out var direct))
            {
                return direct;
            }

            if (PermissionKeyAliases.TryGetValue(key, out var aliasKey) && permissions.TryGetValue(aliasKey, out var aliasValue))
            {
                return aliasValue;
            }

            return false;
        }

        private static bool GetRecordPermissionValue(KeeperNSFAccessorInfo accessor, string key)
        {
            return key switch
            {
                "can_update_access" => accessor.CanUpdateAccess,
                "can_change_ownership" => accessor.CanChangeOwnership,
                "can_delete" => accessor.CanDelete || GetPermissionValue(accessor.Permissions, key),
                _ => GetPermissionValue(accessor.Permissions, key),
            };
        }

        private static bool IsCurrentUserNsfAccessor(
            KeeperNSFAccessorInfo accessor,
            VaultOnline vault,
            string accountUidB64)
        {
            var username = vault.Auth?.Username;
            if (!string.IsNullOrEmpty(accessor.Username)
                && !string.IsNullOrEmpty(username)
                && string.Equals(accessor.Username, username, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return !string.IsNullOrEmpty(accessor.AccessTypeUid)
                && !string.IsNullOrEmpty(accountUidB64)
                && string.Equals(accessor.AccessTypeUid, accountUidB64, StringComparison.Ordinal);
        }

        private static bool IsAccessTypeOwner(int accessType)
        {
            return accessType == (int)FolderProto.AccessType.AtOwner;
        }

        private static (string OwnerUsername, string OwnerAccountUid) GetFolderOwnerInfo(
            VaultOnline vault,
            string folderUid)
        {
            var row = vault.Storage.KdFolders.GetEntity(folderUid);
            if (row == null)
            {
                return (null, null);
            }

            return (row.OwnerUsername, row.OwnerAccountUid);
        }

        private static bool StoredFolderAccessNeedsPermissionRefresh(
            VaultOnline vault,
            string folderUid,
            string accountUidB64)
        {
            if (string.IsNullOrEmpty(accountUidB64))
            {
                return true;
            }

            foreach (var link in vault.Storage.KdFolderAccesses.GetLinksForSubject(folderUid))
            {
                if (!string.Equals(link.AccessTypeUid, accountUidB64, StringComparison.Ordinal))
                {
                    continue;
                }

                return string.IsNullOrEmpty(link.PermissionsJson);
            }

            return true;
        }

        private static string GetCurrentUserAccountUidB64(VaultOnline vault)
        {
            var accountUid = vault.Auth?.AuthContext?.AccountUid;
            return accountUid != null && accountUid.Length > 0
                ? accountUid.Base64UrlEncode()
                : string.Empty;
        }
    }
}
