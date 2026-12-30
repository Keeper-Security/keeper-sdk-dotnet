using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;
using KeeperSecurity.Utils;
using Enterprise;
using Records;
using AuthProto = Authentication;

namespace KeeperSecurity.Vault
{
    /// <summary>
    /// Represents Keeper Vault connected to Keeper server.
    /// </summary>
    public partial class VaultOnline : VaultData, IVault
    {
        private const string ShareDoesNotExistStatus = "doesnt_exist";

        /// <summary>
        /// Instantiate <see cref="VaultOnline"/> instance.
        /// </summary>
        /// <param name="auth">Keeper authentication.</param>
        /// <param name="storage">Keeper offline storage.</param>
        /// <param name="autoKeepAlive">When <c>true</c>, enables periodic session keep-alive on <paramref name="auth"/>.</param>
        /// <param name="usePushNotifications">When <c>true</c>, opens push notifications for vault sync.</param>
        public VaultOnline(IAuthentication auth, IKeeperStorage storage = null, bool autoKeepAlive = false,
            bool usePushNotifications = false)
            : base(auth.AuthContext.ClientKey, storage ?? new InMemoryKeeperStorage())
        {
            Auth = auth;
            if (autoKeepAlive)
            {
                auth.AutoKeepAlive = true;
            }

            if (usePushNotifications)
            {
                auth.ConnectPushNotifications();
            }
        }

        /// <summary>
        /// Gets Keeper authentication.
        /// </summary>
        public IAuthentication Auth { get; }

        private bool _autoSync;

        /// <summary>
        /// Gets or sets vault auto sync flag.
        /// </summary>
        /// <remarks>When <c>True</c> the library subscribes to the Vault change notifications.</remarks>
        public bool AutoSync
        {
            get => _autoSync;
            set
            {
                _autoSync = value && Auth.PushNotifications != null;
                if (_autoSync)
                {
                    Auth.PushNotifications?.RegisterCallback(OnNotificationReceived);
                }
                else
                {
                    Auth.PushNotifications?.RemoveCallback(OnNotificationReceived);
                }
            }
        }

        /// <exclude />
        public bool RecordTypesLoaded { get; set; }

        /// <summary>
        /// Gets User Interaction interface.
        /// </summary>
        public IVaultUi VaultUi { get; set; }

        private long _scheduledAt;
        private Task _syncDownTask;

        /// <summary>
        /// Schedules sync down.
        /// </summary>
        /// <param name="delay">delay</param>
        /// <param name="fullSync"></param>
        /// <returns>Awaitable task</returns>
        public Task ScheduleSyncDown(TimeSpan delay, bool fullSync = false)
        {
            if (delay > TimeSpan.FromSeconds(5))
            {
                delay = TimeSpan.FromSeconds(5);
            }

            var now = DateTimeOffset.Now.ToUnixTimeMilliseconds();

            if (_syncDownTask != null && _scheduledAt > now)
            {
                if (now + (long) delay.TotalMilliseconds < _scheduledAt)
                {
                    return _syncDownTask;
                }
            }

            Task myTask = null;
            myTask = Task.Run(async () =>
            {
                try
                {
                    if (delay.TotalMilliseconds > 10)
                    {
                        await Task.Delay(delay);
                    }

                    if (myTask == _syncDownTask)
                    {
                        _scheduledAt = DateTimeOffset.Now.ToUnixTimeMilliseconds() + 1000;
                        await this.RunSyncDownRest(fullSync: fullSync);
                        OnIdle();
                    }
                }
                finally
                {
                    if (myTask == _syncDownTask)
                    {
                        _syncDownTask = null;
                        _scheduledAt = 0;
                    }
                }
            });
            _scheduledAt = now + (long) delay.TotalMilliseconds;
            _syncDownTask = myTask;
            return myTask;
        }

        /// <summary>
        /// Immediately executes sync down.
        /// </summary>
        /// <returns>Awaitable task</returns>
        public async Task SyncDown(bool fullSync = false)
        {
            await ScheduleSyncDown(TimeSpan.Zero, fullSync);
        }

        private bool OnNotificationReceived(NotificationEvent evt)
        {
            if (evt?.Event is "sync" or "sharing_notice")
            {
                if (evt.Sync)
                {
                    ScheduleSyncDown(TimeSpan.FromSeconds(5));
                }
            }

            return false;
        }

        protected override void Dispose(bool disposing)
        {
            Auth.PushNotifications?.RemoveCallback(OnNotificationReceived);
            base.Dispose(disposing);
        }

        /// <inheritdoc/>
        public void AuditLogRecordOpen(string recordUid)
        {
            LogRecordAuditEvent("open_record", recordUid);
        }

        /// <inheritdoc/>
        public void AuditLogRecordCopyPassword(string recordUid)
        {
            LogRecordAuditEvent("copy_password", recordUid);
        }

        /// <inheritdoc/>
        public void AuditLogRecordRevealPassword(string recordUid)
        {
            LogRecordAuditEvent("revealed_password", recordUid);
        }

        private void LogRecordAuditEvent(string eventType, string recordUid)
        {
            if (string.IsNullOrWhiteSpace(recordUid)) return;

            Auth.ScheduleAuditEventLogging(eventType, new AuditEventInput { RecordUid = recordUid });
            // Wait for delivery without running async continuations on a caller's synchronization context.
            try
            {
                Task.Run(() => Auth.FlushAuditEvents()).GetAwaiter().GetResult();
            }
            catch (Exception e)
            {
                // The failed batch stays queued for the next audit call or the final flush.
                Trace.TraceWarning($"Unable to send client audit event: {e.Message}");
            }
        }


        /// <inheritdoc/>
        public Task<KeeperRecord> CreateRecord(KeeperRecord record, string folderUid = null)
        {
            return this.AddRecordToFolder(record, folderUid);
        }

        /// <inheritdoc/>
        public async Task<TryUpdateRecordResult> TryUpdateRecord(KeeperRecord record, bool skipExtra = true)
        {
            try
            {
                // Route NSF typed updates to NSF v3 update; classic still uses PutRecord.
                var recordUpdated = await UpdateRecordAsync(record, skipExtra).ConfigureAwait(false);
                return new TryUpdateRecordResult(true, recordUpdated, null);
            }
            catch (Exception e)
            {
                return new TryUpdateRecordResult(false, null, FormatUpdateErrorReason(e));
            }
        }

        /// <inheritdoc/>
        public Task<KeeperRecord> UpdateRecord(KeeperRecord record, bool skipExtra = true)
        {
            return UpdateRecordAsync(record, skipExtra);
        }

        /// <summary>
        /// Updates a classic or Keeper Drive record.
        /// If retryOnOutOfSync is false and the record has changed on the server the update fails without overwriting it.
        /// Use this when the caller has pinned the record's revision.
        /// </summary>
        public Task<KeeperRecord> UpdateRecord(KeeperRecord record, bool skipExtra, bool retryOnOutOfSync)
        {
            return UpdateRecordAsync(record, skipExtra, false, retryOnOutOfSync);
        }

        /// <summary>True when an update failed because the record changed on the server.</summary>
        public static bool IsOutOfSyncError(Exception e) => e is KeeperApiException kae && IsRecordOutOfSync(kae);

        /// <summary>Updates a classic or NSF typed record.</summary>
        private async Task<KeeperRecord> UpdateRecordAsync(KeeperRecord record, bool skipExtra,
            bool preserveTypedFields = false, bool retryNsfOutOfSync = true)
        {
            if (record is TypedRecord typed
                && !string.IsNullOrEmpty(typed.Uid)
                && !TryGetKeeperRecord(typed.Uid, out _)
                && TryGetKeeperNSFRecord(typed.Uid, out _))
            {
                const int maxOutOfSyncRetries = 1;
                var attempt = 0;
                while (true)
                {
                    try
                    {
                        await this.UpdateKeeperNSFTypedRecordInternal(typed, preserveTypedFields).ConfigureAwait(false);
                        return typed;
                    }
                    catch (KeeperApiException e) when (retryNsfOutOfSync && IsRecordOutOfSync(e) && attempt < maxOutOfSyncRetries)
                    {
                        attempt++;
                        var refreshed = await this.GetRefreshedKeeperNSFRecordAsync(typed.Uid).ConfigureAwait(false);
                        if (refreshed == null || string.IsNullOrEmpty(refreshed.RecordUid))
                        {
                            throw;
                        }

                        KeeperNSFRecords[refreshed.RecordUid] = refreshed;
                    }
                }
            }

            try
            {
                return await this.PutRecord(record, skipExtra).ConfigureAwait(false);
            }
            catch (KeeperApiException e) when (retryNsfOutOfSync && IsRecordOutOfSync(e))
            {
                if (string.IsNullOrEmpty(record?.Uid))
                {
                    throw;
                }

                var refreshed = await RecordSkipSyncDown
                    .GetOwnedRecordsAsync(Auth, new[] { record.Uid })
                    .ConfigureAwait(false);
                if (refreshed.Records.Count == 0)
                {
                    throw;
                }

                record.Revision = refreshed.Records[0].Revision;
                return await this.PutRecord(record, skipExtra).ConfigureAwait(false);
            }
        }

        private static bool IsRecordOutOfSync(KeeperApiException e)
        {
            return string.Equals(e.Code, "out_of_sync", StringComparison.OrdinalIgnoreCase)
                || string.Equals(e.Code, "RS_OUT_OF_SYNC", StringComparison.OrdinalIgnoreCase);
        }

        private static string FormatUpdateErrorReason(Exception e)
        {
            return e is KeeperApiException kae && !string.IsNullOrEmpty(kae.Code)
                ? $"{kae.Code}: {kae.Message}"
                : e.Message;
        }

        /// <inheritdoc/>
        public Task<IList<RecordUpdateStatus>> UpdateRecords(IEnumerable<KeeperRecord> records)
        {
            return this.UpdateRecordBatch(records);
        }


        /// <inheritdoc/>
        public Task StoreNonSharedData<T>(string recordUid, T nonSharedData) where T : RecordNonSharedData, new()
        {
            return this.PutNonSharedData(recordUid, nonSharedData);
        }

        /// <inheritdoc/>
        public Task DeleteRecords(RecordPath[] records)
        {
            return DeleteRecords(records, false);
        }

        /// <summary>
        /// Removes records from the current user's vault. Users the records are shared with keep access to them.
        /// </summary>
        /// <param name="records">an array of record paths.</param>
        /// <param name="force"><c>true</c> to skip the confirmation.</param>
        /// <returns>Awaitable task.</returns>
        /// <seealso cref="PurgeRecords"/>
        public Task DeleteRecords(RecordPath[] records, bool force)
        {
            foreach (var path in records)
            {
                if (string.IsNullOrEmpty(path.RecordUid))
                {
                    throw new VaultException("Record UID cannot be empty");
                }

                var folder = this.GetFolder(path.FolderUid);
                if (!folder.Records.Contains(path.RecordUid))
                {
                    throw new VaultException($"Record {path.RecordUid} not found in the folder {folder.Name}");
                }
            }

            return this.DeleteVaultObjects(records, force);
        }

        /// <summary>
        /// Permanently deletes records for ALL users they are shared with.
        /// </summary>
        /// <remarks>
        /// Asks <see cref="VaultUi"/> for confirmation when it is set.
        /// Only the record owner can purge a record. Records the user does not own are not sent
        /// to the server and are reported with the status <c>not_owner</c>.
        /// </remarks>
        /// <param name="recordUids">Record UIDs.</param>
        /// <returns>A task returning the status of every record.</returns>
        /// <seealso cref="DeleteRecords(RecordPath[], bool)"/>
        public Task<IList<RecordUpdateStatus>> PurgeRecords(IEnumerable<string> recordUids)
        {
            return VaultOnlineFunctions.PurgeRecords(this, recordUids, false);
        }

        /// <summary>
        /// Permanently deletes records for ALL users they are shared with.
        /// </summary>
        /// <param name="recordUids">Record UIDs.</param>
        /// <param name="force"><c>true</c> to skip the <see cref="VaultUi"/> confirmation.</param>
        /// <returns>A task returning the status of every record.</returns>
        /// <seealso cref="PurgeRecords(IEnumerable{string})"/>
        public Task<IList<RecordUpdateStatus>> PurgeRecords(IEnumerable<string> recordUids, bool force)
        {
            return VaultOnlineFunctions.PurgeRecords(this, recordUids, force);
        }

        /// <inheritdoc/>
        public async Task MoveRecords(RecordPath[] records, string dstFolderUid, bool link = false)
        {
            var recordUids = new HashSet<string>();

            var toMove = new List<RecordPath>();
            var toUnlink = new List<RecordPath>();
            foreach (var path in records)
            {
                if (string.IsNullOrEmpty(path.RecordUid)) continue;

                var srcFolder = this.GetFolder(path.FolderUid);
                if (srcFolder.Records.All(x => x != path.RecordUid))
                {
                    throw new VaultException($"Record {path.RecordUid} not found in the folder {srcFolder.Name} ({srcFolder.FolderUid})");
                }
                if (!recordUids.Add(path.RecordUid))
                {
                    if (!link)
                    {
                        toUnlink.Add(path);
                    }
                }
                else
                {
                    toMove.Add(path);
                }

            }

            var dstFolder = this.GetFolder(dstFolderUid);
            await this.MoveToFolder(toMove, dstFolder.FolderUid, link);
            if (toUnlink.Count > 0)
            {
                await this.DeleteVaultObjects(toUnlink, true);
            }
        }

        /// <summary>
        /// Moves a record without requiring it to appear in the source folder's local record list.
        /// Used when moving PAM configuration records from the vault root after pam/add_configuration_record.
        /// </summary>
        public Task MoveRecordToFolder(RecordPath recordPath, string dstFolderUid, bool link = false)
        {
            return this.MoveToFolder(new[] { recordPath }, dstFolderUid, link);
        }

        /// <inheritdoc/>
        public async Task MoveFolder(string srcFolderUid, string dstFolderUid, bool link = false)
        {
            var srcFolder = this.GetFolder(srcFolderUid);
            var dstFolder = this.GetFolder(dstFolderUid);

            await this.MoveToFolder(new[] { new RecordPath { FolderUid = srcFolder.FolderUid } }, dstFolder.FolderUid, link);
        }

        /// <inheritdoc/>
        public Task<FolderNode> CreateFolder(string folderName, string parentFolderUid = null, SharedFolderOptions sharedFolderOptions = null)
        {
            if (string.IsNullOrEmpty(folderName))
            {
                throw new VaultException("Folder name cannot be empty");
            }

            var parent = this.GetFolder(parentFolderUid);
            return this.AddFolder(folderName, parentFolderUid, sharedFolderOptions);
        }

        /// <inheritdoc/>
        public Task<FolderNode> RenameFolder(string folderUid, string newName)
        {
            var folder = this.GetFolder(folderUid);
            if (folder == null)
            {
                throw new VaultException($"Folder \"{folderUid}\" does not exist");
            }

            return this.FolderUpdate(folder.FolderUid, newName);
        }

        /// <inheritdoc/>
        public Task<FolderNode> UpdateFolder(string folderUid, string newName, SharedFolderOptions sharedFolderOptions = null)
        {
            var folder = this.GetFolder(folderUid);
            if (folder == null)
            {
                throw new VaultException($"Folder \"{folderUid}\" does not exist");
            }

            return this.FolderUpdate(folder.FolderUid, newName, sharedFolderOptions);
        }

        /// <inheritdoc/>
        public Task DeleteFolder(string folderUid)
        {
            var folder = this.GetFolder(folderUid);
            if (string.IsNullOrEmpty(folder.FolderUid))
            {
                throw new VaultException("Cannot delete the root folder");
            }

            return this.DeleteVaultObjects(Enumerable.Repeat(new RecordPath
            {
                FolderUid = folder.FolderUid,
            },
                1));
        }

        /// <inheritdoc/>
        public async Task<string> CreateKeeperNSFFolder(string folderName, string parentFolderUid = null, string color = null, bool inheritPermissions = true)
        {
            var folderUid = await this.AddKeeperNSFFolder(folderName, parentFolderUid, color, inheritPermissions);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
            return folderUid;
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFFolderCreateResult>> CreateKeeperNSFFolders(
            IReadOnlyList<KeeperNSFFolderCreateRequest> folders)
        {
            var results = await this.CreateKeeperNSFFoldersInternal(folders).ConfigureAwait(false);
            if (results.Any(r => r.Success))
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            return results;
        }

        /// <inheritdoc/>
        public async Task GrantKeeperNSFFolderAccess(string folderUid, string userEmail, string role = "viewer", SharedFolderUserOptions options = null)
        {
            await this.GrantKeeperNSFFolderAccessInternal(folderUid, userEmail, role, options);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFFolderAccessResult>> GrantKeeperNSFFolderAccesses(
            IReadOnlyList<KeeperNSFFolderAccessGrantRequest> grants)
        {
            var results = await this.GrantKeeperNSFFolderAccessesInternal(grants).ConfigureAwait(false);
            if (results.Any(r => r.Success))
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            return results;
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFFolderAccessResult>> UpdateKeeperNSFFolderAccesses(
            IReadOnlyList<KeeperNSFFolderAccessUpdateRequest> updates)
        {
            var results = await this.UpdateKeeperNSFFolderAccessesInternal(updates).ConfigureAwait(false);
            if (results.Any(r => r.Success))
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            return results;
        }

        /// <inheritdoc/>
        public async Task RevokeKeeperNSFFolderAccess(string folderUid, string userEmail)
        {
            await this.RevokeKeeperNSFFolderAccessInternal(folderUid, userEmail);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFFolderAccessResult>> RevokeKeeperNSFFolderAccesses(
            IReadOnlyList<KeeperNSFFolderAccessRevokeRequest> revokes)
        {
            var results = await this.RevokeKeeperNSFFolderAccessesInternal(revokes).ConfigureAwait(false);
            if (results.Any(r => r.Success))
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            return results;
        }

        /// <summary>
        /// Resolves a user email or team name/UID to a display label for NSF sharing output.
        /// </summary>
        public async Task<string> ResolveKeeperNSFShareRecipientLabel(string recipient)
        {
            var classified = await NsfShareRecipientHelper.ClassifyShareRecipientAsync(this, recipient)
                .ConfigureAwait(false);
            if (classified?.Kind == NsfShareRecipientKind.Team)
            {
                return await NsfShareRecipientHelper.ResolveTeamDisplayNameAsync(this, classified.Value.Identifier)
                    .ConfigureAwait(false);
            }

            return recipient;
        }

        /// <inheritdoc/>
        public async Task<string> CreateKeeperNSFRecord(string title, string recordType = "login", string folderUid = null, string notes = null, IDictionary<string, object> fields = null)
        {
            var recordUid = await this.CreateKeeperNSFRecordInternal(title, recordType, folderUid, notes, fields);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
            return recordUid;
        }

        /// <summary>
        /// Creates a typed record in a Keeper NSF folder.
        /// </summary>
        public async Task CreateKeeperNSFTypedRecord(TypedRecord typed, string folderUid)
        {
            await this.CreateKeeperNSFTypedRecordInternal(typed, folderUid).ConfigureAwait(false);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFRecordCreateResult>> CreateKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordCreateRequest> records)
        {
            var results = await this.CreateKeeperNSFRecordsInternal(records).ConfigureAwait(false);
            if (results.Any(r => r.Success))
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            return results;
        }

        /// <inheritdoc />
        public async Task<IReadOnlyList<KeeperNSFRecordConversionResult>> ConvertClassicRecordsToKeeperNSF(
            IReadOnlyList<string> recordUids, string folderUid = null)
        {
            if (recordUids == null || recordUids.Count == 0)
            {
                throw new ArgumentException("At least one classic record UID is required.", nameof(recordUids));
            }

            var results = new List<KeeperNSFRecordConversionResult>(recordUids.Count);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            for (var offset = 0; offset < recordUids.Count; offset += MaxClassicRecordConversions)
            {
                var batch = recordUids.Skip(offset).Take(MaxClassicRecordConversions).ToArray();
                var batchResults = await ConvertClassicRecordsToKeeperNSFInternal(batch, folderUid, seen).ConfigureAwait(false);
                results.AddRange(batchResults);
            }

            if (results.Any(x => x.Success || x.ServerOutcomeUncertain))
            {
                try
                {
                    await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    Trace.TraceWarning($"KeeperNSF: Vault refresh after conversion failed ({ex.GetType().Name}).");
                    foreach (var result in results.Where(x => x.Success || x.ServerOutcomeUncertain))
                    {
                        result.RefreshWarning = "Vault refresh failed after the conversion response. Refresh the vault and verify record state before relying on cached data.";
                    }
                }
            }

            return results;
        }

        /// <summary>
        /// PowerCommander-only bridge for Windows PowerShell 5.1, which cannot await the SDK task.
        /// The conversion runs without the PowerShell host's synchronization context.
        /// </summary>
        [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
        public IReadOnlyList<KeeperNSFRecordConversionResult> ConvertClassicRecordsToKeeperNSFForPowerCommander(
            IReadOnlyList<string> recordUids, string folderUid = null)
        {
            return Task.Run(() => ConvertClassicRecordsToKeeperNSF(recordUids, folderUid))
                .GetAwaiter().GetResult();
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFRecordCreateResult>> CreateKeeperNSFRecordsFromImport(
            ImportFile import,
            string defaultFolderUid = null)
        {
            var requests = KeeperImport.ToKeeperNSFCreateRequests(this, import, defaultFolderUid);
            return await CreateKeeperNSFRecords(requests).ConfigureAwait(false);
        }

        /// <inheritdoc/>
        public async Task<TryUpdateKeeperNSFRecordResult> TryUpdateKeeperNSFRecord(string recordUid, string title = null, string recordType = null, string notes = null, IDictionary<string, object> fields = null)
        {
            try
            {
                await this.UpdateKeeperNSFRecordInternal(recordUid, title, recordType, notes, fields).ConfigureAwait(false);
                return new TryUpdateKeeperNSFRecordResult(true, recordUid, null);
            }
            catch (Exception e)
            {
                return new TryUpdateKeeperNSFRecordResult(false, null, FormatUpdateErrorReason(e));
            }
        }

        /// <inheritdoc/>
        public async Task UpdateKeeperNSFRecord(string recordUid, string title = null, string recordType = null, string notes = null, IDictionary<string, object> fields = null)
        {
            await UpdateKeeperNSFRecordAsync(recordUid, title, recordType, notes, fields).ConfigureAwait(false);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFRecordUpdateResult>> UpdateKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordUpdateRequest> records)
        {
            var results = await this.UpdateKeeperNSFRecordsInternal(records).ConfigureAwait(false);
            if (results.Any(r => r != null && r.Success))
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            return results;
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFRecordUpdateResult>> UpdateKeeperNSFRecordsFromImport(ImportFile import)
        {
            var requests = KeeperImport.ToKeeperNSFUpdateRequests(this, import);
            return await UpdateKeeperNSFRecords(requests).ConfigureAwait(false);
        }

        private async Task UpdateKeeperNSFRecordAsync(string recordUid, string title, string recordType, string notes, IDictionary<string, object> fields)
        {
            // Out-of-sync retry is handled inside UpdateKeeperNSFRecordsInternal.
            await this.UpdateKeeperNSFRecordInternal(recordUid, title, recordType, notes, fields).ConfigureAwait(false);
        }

        /// <inheritdoc/>
        public async Task ShareKeeperNSFRecord(string recordUid, string userEmail, string role = "viewer", SharedFolderRecordOptions options = null)
        {
            await this.ShareKeeperNSFRecordInternal(recordUid, userEmail, role, options);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFRecordShareResult>> ShareKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordShareRequest> shares)
        {
            var results = await this.ShareKeeperNSFRecordsInternal(shares).ConfigureAwait(false);
            if (results.Any(r => r != null && r.Success))
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
            }

            return results;
        }

        /// <inheritdoc/>
        public async Task UnshareKeeperNSFRecord(string recordUid, string userEmail)
        {
            await this.UnshareKeeperNSFRecordInternal(recordUid, userEmail);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<KeeperNSFRecordUnshareResult>> UnshareKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordUnshareRequest> unshares)
        {
            var results = await this.UnshareKeeperNSFRecordsInternal(unshares).ConfigureAwait(false);
            if (results.Any(r => r != null && r.Success))
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
            }

            return results;
        }

        /// <inheritdoc/>
        public async Task<KeeperNSFPermissionResult> UpdateKeeperNSFRecordPermissions(string folderUid, string action, string role = null, bool recursive = false, bool dryRun = false)
        {
            if (string.IsNullOrEmpty(action))
                throw new VaultException("Action cannot be empty");
            if (action != "grant" && action != "revoke")
                throw new VaultException($"Invalid action '{action}'. Must be 'grant' or 'revoke'");
            if (action == "grant" && string.IsNullOrEmpty(role))
                throw new VaultException("Role is required for grant action");

            var result = await this.UpdateKeeperNSFRecordPermissionsInternal(folderUid, action, role, recursive, dryRun);
            if (!dryRun)
            {
                await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
            }
            return result;
        }

        /// <inheritdoc/>
        public IList<KeeperNSFShortcutEntry> GetKeeperNSFShortcuts(string recordUid = null, string folderUid = null)
        {
            return this.GetKeeperNSFShortcutsInternal(recordUid, folderUid);
        }

        /// <inheritdoc/>
        public Task<KeeperNSFRecordDetailsResult> GetKeeperNSFRecordDetails(IReadOnlyList<string> recordUids)
        {
            return this.GetKeeperNSFRecordDetailsInternal(recordUids);
        }

        /// <summary>Gets cached NSF folder and record permissions for the specified UIDs.</summary>
        public KeeperNSFSharePermissions GetKeeperNSFSharePermissions(
            IEnumerable<string> folderUids, IEnumerable<string> recordUids)
        {
            return KeeperNSFSharePermissions.Create(this, folderUids, recordUids);
        }

        /// <summary>
        /// Gets NSF folder and record permissions, enriching the sync cache with batched access APIs.
        /// </summary>
        public Task<KeeperNSFSharePermissions> GetKeeperNSFSharePermissionsAsync(
            IEnumerable<string> folderUids, IEnumerable<string> recordUids)
        {
            return KeeperNSFSharePermissions.CreateAsync(this, folderUids, recordUids);
        }

        /// <inheritdoc/>
        public async Task<KeeperNSFShortcutKeepResult> KeepKeeperNSFRecordInFolder(string recordUid, string keepFolderUid)
        {
            var result = await this.KeepKeeperNSFRecordInFolderInternal(recordUid, keepFolderUid);
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100));
            return result;
        }

        /// <inheritdoc/>
        public async Task<IEnumerable<TeamInfo>> GetTeamsForShare()
        {
            var request = new GetAvailableTeamsCommand();
            var response = await Auth.ExecuteAuthCommand<GetAvailableTeamsCommand, GetAvailableTeamsResponse>(request);
            return response.teams.Select(x => new TeamInfo
            {
                TeamUid = x.teamUid,
                Name = x.teamName,
            });
        }

        /// <inheritdoc/>
        public async Task<IReadOnlyList<TeamMemberInfo>> GetTeamMembers(string teamUid)
        {
            if (string.IsNullOrEmpty(teamUid))
            {
                return Array.Empty<TeamMemberInfo>();
            }

            var request = new GetTeamMemberRequest
            {
                TeamUid = ByteString.CopyFrom(teamUid.Base64UrlDecode())
            };

            var response = await Auth.ExecuteAuthRest<GetTeamMemberRequest, GetTeamMemberResponse>(
                "vault/get_team_members", request);

            if (response?.EnterpriseUser == null || response.EnterpriseUser.Count == 0)
            {
                return Array.Empty<TeamMemberInfo>();
            }

            return response.EnterpriseUser
                .Select(u => new TeamMemberInfo
                {
                    EnterpriseUserId = u.EnterpriseUserId,
                    Email = u.Email ?? "",
                    EnterpriseUsername = u.EnterpriseUsername ?? "",
                    IsShareAdmin = u.IsShareAdmin
                })
                .ToList();
        }

        /// <inheritdoc/>
        public async Task<ShareWithUsers> GetUsersForShare()
        {
            var rs = await Auth.ExecuteAuthRest<GetShareObjectsRequest, GetShareObjectsResponse>("vault/get_share_objects", new GetShareObjectsRequest());

            var response = new ShareWithUsers();
            var directUsers = new HashSet<string>();
            directUsers.UnionWith(rs.ShareRelationships.Where(x => x.Status == ShareStatus.Active).Select(x => x.Username));
            response.SharesWith = directUsers.ToArray();

            var familyUsers = new HashSet<string>();
            familyUsers.UnionWith(rs.ShareFamilyUsers.Where(x => x.Status == ShareStatus.Active).Select(x => x.Username));
            familyUsers.ExceptWith(directUsers);
            familyUsers.Remove(Auth.Username);
            response.SharesFrom = familyUsers.ToArray();

            var uniqueUsers = new HashSet<string>();
            uniqueUsers.UnionWith(rs.ShareEnterpriseUsers.Where(x => x.Status == ShareStatus.Active).Select(x => x.Username));
            uniqueUsers.ExceptWith(directUsers);
            uniqueUsers.ExceptWith(familyUsers);
            uniqueUsers.Remove(Auth.Username);
            response.GroupUsers = uniqueUsers.ToArray();

            uniqueUsers.Clear();
            uniqueUsers.UnionWith(rs.ShareRelationships.Where(x => x.Status == ShareStatus.Active).Select(x => x.Username));

            return response;
        }

        /// <summary>
        /// Resolves account UIDs returned by NSF ACL APIs to their usernames in one share-objects request.
        /// </summary>
        internal async Task<IReadOnlyDictionary<string, string>> GetShareObjectUsernamesAsync()
        {
            var usernames = new Dictionary<string, string>(StringComparer.Ordinal);
            try
            {
                var response = await Auth.ExecuteAuthRest<GetShareObjectsRequest, GetShareObjectsResponse>(
                    "vault/get_share_objects", new GetShareObjectsRequest()).ConfigureAwait(false);
                if (response == null) return usernames;
                foreach (var user in response.ShareRelationships
                    .Concat(response.ShareFamilyUsers)
                    .Concat(response.ShareEnterpriseUsers)
                    .Concat(response.ShareMCEnterpriseUsers))
                {
                    if (user?.UserAccountUid == null || user.UserAccountUid.IsEmpty ||
                        string.IsNullOrWhiteSpace(user.Username)) continue;
                    usernames[user.UserAccountUid.ToByteArray().Base64UrlEncode()] = user.Username;
                }
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"KeeperNSF: Could not resolve share-object usernames: {ex.Message}");
            }

            return usernames;
        }

        /// <inheritdoc/>
        public async Task<IEnumerable<RecordSharePermissions>> GetSharesForRecords(IEnumerable<string> recordUids)
        {
            var rq = new GetRecordDataWithAccessInfoRequest
            {
                ClientTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                RecordDetailsInclude = RecordDetailsInclude.ShareOnly,
            };
            rq.RecordUid.AddRange(recordUids.Select(x => ByteString.CopyFrom(x.Base64UrlDecode())));

            var rs = await Auth.ExecuteAuthRest<GetRecordDataWithAccessInfoRequest, GetRecordDataWithAccessInfoResponse>("vault/get_records_details", rq);
            return rs.RecordDataWithAccessInfo.Select(x => new RecordSharePermissions
                {
                RecordUid = x.RecordUid.ToArray().Base64UrlEncode(),
                UserPermissions = x.UserPermission.Select(y => new UserRecordPermissions
                {
                    Username = y.Username,
                    Owner = y.Owner,
                    CanEdit = y.Editable,
                    CanShare = y.Sharable,
                    AwaitingApproval = y.AwaitingApproval,
                    Expiration = y.Expiration > 0 ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(y.Expiration) : null,
                }).ToArray(),
                SharedFolderPermissions = x.SharedFolderPermission.Select(y => new SharedFolderRecordPermissions
                {
                    SharedFolderUid = y.SharedFolderUid.ToArray().Base64UrlEncode(),
                    CanEdit = y.Editable,
                    CanShare = y.Resharable,
                    Expiration = y.Expiration > 0 ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(y.Expiration) : null,

                }).ToArray()
            });
        }

        /// <inheritdoc/>
        public async Task CancelSharesWithUser(string username)
        {
            var rq = new CancelShareCommand
            {
                FromEmail = Auth.Username,
                ToEmail = username
            };

            await Auth.ExecuteAuthCommand(rq);
        }

        /// <inheritdoc/>
        public async Task SendShareInvitationRequest(string username)
        {
            var inviteRq = new AuthProto.SendShareInviteRequest
            {
                Email = username
            };
            await Auth.ExecuteAuthRest("vault/send_share_invite", inviteRq);
        }

        /// <inheritdoc/>
        public async Task ShareRecordWithUser(string recordUid, string username, IRecordShareOptions options)
        {
            await ShareRecordWithUser(recordUid, username, options, forceAdd: false);
        }

        /// <summary>
        /// Grants or updates a direct record share. forceAdd is used for an expired or stale
        /// permission: the server no longer has that share, so an Add with a newly encrypted
        /// record key is required instead of an Update.
        /// </summary>
        private async Task ShareRecordWithUser(string recordUid, string username, IRecordShareOptions options,
            bool forceAdd)
        {
            this.ValidateRotateOnExpirationForRecordGrant(recordUid, options);
            if (!TryGetKeeperRecord(recordUid, out var record))
            {
                throw new KeeperApiException("not_found", "Record not found");
            }

            var targetPermission = await GetRecordPermissionAsync(recordUid, username).ConfigureAwait(false);
            ThrowIfRecordOwner(targetPermission, username);

            var accessPath = new RecordAccessPath
            {
                RecordUid = recordUid,
            };
            this.ResolveRecordAccessPath(accessPath, forShare: true);

            var request = new RecordShareUpdateRequest();
            var ro = new SharedRecord
            {
                ToUsername = username,
                RecordUid = ByteString.CopyFrom(recordUid.Base64UrlDecode()),
            };
            if (!string.IsNullOrEmpty(accessPath.SharedFolderUid))
            {
                ro.SharedFolderUid = ByteString.CopyFrom(accessPath.SharedFolderUid.Base64UrlDecode());
            }
            if (!string.IsNullOrEmpty(accessPath.TeamUid))
            {
                ro.TeamUid = ByteString.CopyFrom(accessPath.TeamUid.Base64UrlDecode());
            }

            var isAdd = targetPermission == null || forceAdd;
            if (isAdd)
            {
                await Auth.LoadUsersKeys(Enumerable.Repeat(username, 1));
                if (Auth.TryGetUserKeys(username, out var keys))
                {
                    var useEcKey = keys.EcPublicKey != null && record.Version != 2;
                    if (useEcKey)
                    {
                        var pk = CryptoUtils.LoadEcPublicKey(keys.EcPublicKey);
                        ro.RecordKey = ByteString.CopyFrom(CryptoUtils.EncryptEc(record.RecordKey, pk));
                        ro.UseEccKey = true;
                    }
                    else
                    {
                        var pk = CryptoUtils.LoadRsaPublicKey(keys.RsaPublicKey);
                        ro.RecordKey = ByteString.CopyFrom(CryptoUtils.EncryptRsa(record.RecordKey, pk));
                    }
                    ro.Shareable = options?.CanShare ?? false;
                    ro.Editable = options?.CanEdit ?? false;
                    VaultShareExpirationExtensions.ApplyShareExpiration(options, ro);

                }
                request.AddSharedRecord.Add(ro);
            }
            else
            {
                ro.Shareable = options?.CanShare ?? targetPermission.CanShare;
                ro.Editable = options?.CanEdit ?? targetPermission.CanEdit;
                VaultShareExpirationExtensions.ApplyShareExpiration(options, ro);

                request.UpdateSharedRecord.Add(ro);
            }

            var rsuRs = await Auth.ExecuteAuthRest<RecordShareUpdateRequest, RecordShareUpdateResponse>("vault/records_share_update", request);
            var statuses = isAdd ? rsuRs.AddSharedRecordStatus : rsuRs.UpdateSharedRecordStatus;
            var status = statuses.FirstOrDefault(x => x.RecordUid.SequenceEqual(recordUid.Base64UrlDecode()) && string.Equals(x.Username, username, StringComparison.InvariantCultureIgnoreCase));
            if (status != null && status.Status != "success")
            {
                if (!isAdd && string.Equals(status.Status, ShareDoesNotExistStatus, StringComparison.OrdinalIgnoreCase))
                {
                    // The share disappeared after it was read (usually an expired share in a
                    // stale local view). Rebuild once as Add, including an encrypted record key.
                    await ShareRecordWithUser(recordUid, username, options, forceAdd: true);
                    return;
                }
                throw new KeeperApiException(status.Status, status.Message);
            }
        }

        /// <inheritdoc/>
        public async Task TransferRecordToUser(string recordUid, string username)
        {
            var pkRq = new AuthProto.GetPublicKeysRequest();
            pkRq.Usernames.Add(username);

            var pkRss = await Auth.ExecuteAuthRest<AuthProto.GetPublicKeysRequest, AuthProto.GetPublicKeysResponse>("vault/get_public_keys", pkRq);
            var pkRs = pkRss.KeyResponses[0];
            EcPublicKey ecPk = null;
            RsaPublicKey rsaPk = null;
            if (!pkRs.PublicEccKey.IsEmpty)
            {
                ecPk = CryptoUtils.LoadEcPublicKey(pkRs.PublicEccKey.ToByteArray());
            }
            else if (!pkRs.PublicKey.IsEmpty)
            {
                rsaPk = CryptoUtils.LoadRsaPublicKey(pkRs.PublicKey.ToByteArray());
            }
            else
            {
                throw new KeeperApiException("public_key_error", pkRs.Message);
            }

            if (!TryGetKeeperRecord(recordUid, out var record))
            {
                throw new KeeperApiException("not_found", "Record not found");
            }
            var tr = new TransferRecord
            {
                RecordUid = ByteString.CopyFrom(recordUid.Base64UrlDecode()),
                Username = username,
            };
            if (ecPk != null)
            {
                tr.RecordKey = ByteString.CopyFrom(CryptoUtils.EncryptEc(record.RecordKey, ecPk));
                tr.UseEccKey = true;
            }
            else
            {
                tr.RecordKey = ByteString.CopyFrom(CryptoUtils.EncryptRsa(record.RecordKey, rsaPk));
            }
            var request = new RecordsOnwershipTransferRequest();
            request.TransferRecords.Add(tr);

            var response = await Auth.ExecuteAuthRest<RecordsOnwershipTransferRequest, RecordsOnwershipTransferResponse>("vault/records_ownership_transfer", request);
            var status = response.TransferRecordStatus.FirstOrDefault(x => x.RecordUid.SequenceEqual(recordUid.Base64UrlDecode()) && string.Equals(x.Username, username, StringComparison.InvariantCultureIgnoreCase));
            if (status != null && status.Status != "transfer_record_success")
            {
                throw new KeeperApiException(status.Status, status.Message);
            }
        }

        /// <summary>
        /// Transfers a record when the caller already has the record key, for example
        /// immediately after creating a record through a batch operation.
        /// </summary>
        internal async Task TransferRecordToUser(string recordUid, string username, byte[] recordKey)
        {
            if (string.IsNullOrEmpty(recordUid) || string.IsNullOrEmpty(username) || recordKey == null)
            {
                throw new ArgumentException("Record UID, username, and record key are required.");
            }

            await Auth.LoadUsersKeys(new[] { username });
            if (!Auth.TryGetUserKeys(username, out var userKeys) || userKeys == null)
            {
                throw new KeeperApiException("public_key_error", $"Public key for user \"{username}\" was not found.");
            }

            await TransferRecordToUser(recordUid, username, recordKey, userKeys);
        }

        internal async Task TransferRecordToUser(string recordUid, string username, byte[] recordKey, UserKeys userKeys)
        {
            if (string.IsNullOrEmpty(recordUid) || string.IsNullOrEmpty(username) || recordKey == null || userKeys == null)
            {
                throw new ArgumentException("Record UID, username, record key, and user keys are required.");
            }

            EcPublicKey ecPk = null;
            RsaPublicKey rsaPk = null;
            if (Auth.AuthContext.ForbidKeyType2)
            {
                if (userKeys.EcPublicKey == null || userKeys.EcPublicKey.Length == 0)
                {
                    throw new KeeperApiException("public_key_error", $"ECC public key for user \"{username}\" was not found.");
                }

                ecPk = CryptoUtils.LoadEcPublicKey(userKeys.EcPublicKey);
            }
            else
            {
                if (userKeys.RsaPublicKey == null || userKeys.RsaPublicKey.Length == 0)
                {
                    throw new KeeperApiException("public_key_error", $"RSA public key for user \"{username}\" was not found.");
                }

                rsaPk = CryptoUtils.LoadRsaPublicKey(userKeys.RsaPublicKey);
            }

            var tr = new TransferRecord
            {
                RecordUid = ByteString.CopyFrom(recordUid.Base64UrlDecode()),
                Username = username,
            };
            if (ecPk != null)
            {
                tr.RecordKey = ByteString.CopyFrom(CryptoUtils.EncryptEc(recordKey, ecPk));
                tr.UseEccKey = true;
            }
            else
            {
                tr.RecordKey = ByteString.CopyFrom(CryptoUtils.EncryptRsa(recordKey, rsaPk));
            }
            var request = new RecordsOnwershipTransferRequest();
            request.TransferRecords.Add(tr);

            var response = await Auth.ExecuteAuthRest<RecordsOnwershipTransferRequest, RecordsOnwershipTransferResponse>("vault/records_ownership_transfer", request);
            var status = response.TransferRecordStatus.FirstOrDefault(x => x.RecordUid.SequenceEqual(recordUid.Base64UrlDecode()) && string.Equals(x.Username, username, StringComparison.InvariantCultureIgnoreCase));
            if (status == null)
            {
                throw new KeeperApiException("transfer_record_error", $"No transfer status returned for record \"{recordUid}\" and user \"{username}\".");
            }
            if (status.Status != "transfer_record_success")
            {
                throw new KeeperApiException(status.Status, status.Message);
            }
        }

        internal async Task RemoveTransferredRecord(string recordUid)
        {
            if (string.IsNullOrEmpty(recordUid))
            {
                throw new ArgumentException("Record UID is required.", nameof(recordUid));
            }

            var preDeleteResponse = await Auth.ExecuteAuthCommand<PreDeleteCommand, PreDeleteResponse>(new PreDeleteCommand
            {
                objects = new[]
                {
                    new PreDeleteObject
                    {
                        objectUid = recordUid,
                        objectType = "record",
                        fromType = "user_folder",
                        deleteResolution = "unlink",
                    }
                }
            });
            var token = preDeleteResponse?.preDeleteResponse?.preDeleteToken;
            if (string.IsNullOrEmpty(token))
            {
                throw new KeeperApiException("delete_error", $"No delete token returned for record \"{recordUid}\".");
            }

            await Auth.ExecuteAuthCommand(new DeleteCommand
            {
                preDeleteToken = token,
            });
        }

        /// <inheritdoc/>
        public async Task RevokeShareFromUser(string recordUid, string username)
        {
            if (!TryGetKeeperRecord(recordUid, out _))
            {
                throw new KeeperApiException("not_found", "Record not found");
            }

            var targetPermission = await GetRecordPermissionAsync(recordUid, username).ConfigureAwait(false);
            ThrowIfRecordOwner(targetPermission, username);

            var accessPath = new RecordAccessPath
            {
                RecordUid = recordUid,
            };
            this.ResolveRecordAccessPath(accessPath, forShare: true);

            var sr = new SharedRecord
            {
                ToUsername = username,
                RecordUid = ByteString.CopyFrom(recordUid.Base64UrlDecode()),
            };
            if (!string.IsNullOrEmpty(accessPath.SharedFolderUid))
            {
                sr.SharedFolderUid = ByteString.CopyFrom(accessPath.SharedFolderUid.Base64UrlDecode());
            }
            if (!string.IsNullOrEmpty(accessPath.TeamUid))
            {
                sr.TeamUid = ByteString.CopyFrom(accessPath.TeamUid.Base64UrlDecode());
            }

            var request = new RecordShareUpdateRequest();
            request.RemoveSharedRecord.Add(sr);

            var response = await Auth.ExecuteAuthRest<RecordShareUpdateRequest, RecordShareUpdateResponse>("vault/records_share_update", request);
            var status = response.RemoveSharedRecordStatus
                .FirstOrDefault(x => x.RecordUid.SequenceEqual(recordUid.Base64UrlDecode()) &&
                                     string.Equals(x.Username, username, StringComparison.InvariantCultureIgnoreCase));
            if (status != null && status.Status != "success")
            {
                throw new KeeperApiException(status.Status, status.Message);
            }
        }

        private async Task<UserRecordPermissions> GetRecordPermissionAsync(string recordUid, string username)
        {
            var recordShares = (await GetSharesForRecords(new[] { recordUid }).ConfigureAwait(false))
                .FirstOrDefault(x => x.RecordUid == recordUid);
            return recordShares?.UserPermissions
                .FirstOrDefault(x => string.Equals(x.Username, username, StringComparison.InvariantCultureIgnoreCase));
        }

        private static void ThrowIfRecordOwner(UserRecordPermissions permission, string username)
        {
            if (permission?.Owner == true)
            {
                throw ShareOwnerValidation.RecordOwner(username);
            }
        }

        private readonly ISet<string> _recordsForAudit = new HashSet<string>();

        internal void ScheduleForAudit(params string[] recordUids)
        {
            if (Auth?.AuthContext?.EnterprisePublicEcKey != null)
            {
                lock (_recordsForAudit)
                {
                    _recordsForAudit.UnionWith(recordUids);
                }
            }
        }

        private void OnIdle()
        {
            string[] recordUids = null;
            lock (_recordsForAudit)
            {
                if (_recordsForAudit.Count > 0)
                {
                    recordUids = _recordsForAudit.ToArray();
                    _recordsForAudit.Clear();
                }
            }

            if (recordUids == null || recordUids.Length == 0) return;
            var publicEcKey = Auth?.AuthContext?.EnterprisePublicEcKey;
            if (publicEcKey == null) return;

            _ = Task.Run(async () =>
            {
                var auditData = recordUids
                    .Select(x => TryGetKeeperRecord(x, out var r) ? r : null)
                    .OfType<PasswordRecord>()
                    .Select(x =>
                    {
                        var rad = x.ExtractRecordAuditData();
                        return new RecordAddAuditData
                        {
                            RecordUid = ByteString.CopyFrom(x.Uid.Base64UrlDecode()),
                            Revision = x.Revision,
                            Data = ByteString.CopyFrom(CryptoUtils.EncryptEc(JsonUtils.DumpJson(rad), publicEcKey))
                        };

                    })
                    .ToList();

                try
                {
                    while (auditData.Count > 0)
                    {
                        var rq = new AddAuditDataRequest();
                        rq.Records.AddRange(auditData.Take(999));
                        if (auditData.Count > 999)
                        {
                            auditData.RemoveRange(0, 999);
                        }
                        else
                        {
                            auditData.Clear();
                        }

                        await Auth.ExecuteAuthRest("vault/record_add_audit_data", rq);
                    }
                }
                catch (Exception e)
                {
                    Debug.WriteLine(e.Message);
                }

            });
        }
    }
}
