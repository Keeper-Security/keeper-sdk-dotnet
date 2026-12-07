using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;
using KeeperSecurity.Utils;
using System.Collections;
using System.Diagnostics;
using System.Runtime.Serialization;
using Enterprise;

namespace KeeperSecurity.Vault
{
    /// <summary>
    /// Defines properties and methods of decrypted Vault data.
    /// </summary>
    /// <seealso cref="VaultData"/>
    public interface IVaultData
    {
        /// <summary>
        /// Gets encrypted vault storage.
        /// </summary>
        IKeeperStorage Storage { get; }

        /// <summary>
        /// Gets client key. AES encryption key that encrypts data in the local storage <see cref="Storage"/>
        /// </summary>
        byte[] ClientKey { get; }

        /// <summary>
        /// Gets vault root folder. <c>My Vault</c>
        /// </summary>
        FolderNode RootFolder { get; }

        /// <summary>
        /// Get the list of all folders in the vault. Both user and shared folders.
        /// </summary>
        IEnumerable<FolderNode> Folders { get; }

        /// <summary>
        /// Gets the folder associated with the specified folder UID.
        /// </summary>
        /// <param name="folderUid">Folder UID</param>
        /// <param name="node">When this method returns <c>true</c>, contains requested folder; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> in the vault contains a folder with specified UID; otherwise, <c>false</c></returns>
        bool TryGetFolder(string folderUid, out FolderNode node);

        /// <summary>
        /// Gets the number of all records in the vault.
        /// </summary>
        int RecordCount { get; }

        /// <summary>
        /// Get the list of all records in the vault.
        /// </summary>
        IEnumerable<KeeperRecord> KeeperRecords { get; }

        /// <summary>
        /// Gets the Keeper record associated with the specified record UID from a record cache.
        /// </summary>
        /// <param name="recordUid">Record UID</param>
        /// <param name="record">When this method returns <c>true</c>, contains requested record; otherwise <c>null</c></param>
        /// <returns><c>true</c> in the vault contains a record with specified UID; otherwise, <c>false</c></returns>
        /// <seealso cref="TryLoadKeeperRecord"/>
        bool TryGetKeeperRecord(string recordUid, out KeeperRecord record);

        /// <summary>
        /// Tries to load a Keeper from storage. 
        /// The loaded record can be modified and discarded without changing a record cache.
        /// </summary>
        /// <param name="recordUid">Record UID</param>
        /// <param name="record">When this method returns <c>true</c>, contains requested record; otherwise <c>null</c></param>
        /// <returns><c>true</c> in the vault contains a record with specified UID; otherwise, <c>false</c></returns>
        /// <seealso cref="TryGetKeeperRecord"/>
        bool TryLoadKeeperRecord(string recordUid, out KeeperRecord record);

        /// <summary>
        /// Get the list of all legacy records in the vault.
        /// </summary>
        [Obsolete("Use KeeperRecords")]
        IEnumerable<PasswordRecord> Records { get; }

        /// <summary>
        /// Gets the legacy record associated with the specified record UID.
        /// </summary>
        /// <param name="recordUid">Record UID.</param>
        /// <param name="record">When this method returns <c>true</c>, contains requested record; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> in the vault contains a record with specified UID; otherwise, <c>false</c></returns>
        [Obsolete("Use TryGetKeeperRecord")]
        bool TryGetRecord(string recordUid, out PasswordRecord record);

        /// <summary>
        /// Gets the number of Keeper NSF folders in the vault.
        /// </summary>
        int KeeperNSFFolderCount { get; }

        /// <summary>
        /// Gets all Keeper NSF folders in the vault.
        /// </summary>
        IEnumerable<FolderNode> KeeperNSFFolderNodes { get; }

        /// <summary>
        /// Gets the Keeper NSF folder associated with the specified folder UID.
        /// </summary>
        bool TryGetKeeperNSFFolder(string folderUid, out FolderNode folder);

        /// <summary>
        /// Gets the number of Keeper NSF records in the vault.
        /// </summary>
        int KeeperNSFRecordCount { get; }

        /// <summary>
        /// Gets all Keeper NSF records in the vault.
        /// </summary>
        IEnumerable<KeeperNSFRecord> KeeperNSFRecordEntries { get; }

        /// <summary>
        /// Gets the Keeper NSF record associated with the specified record UID.
        /// </summary>
        bool TryGetKeeperNSFRecord(string recordUid, out KeeperNSFRecord record);

        /// <summary>
        /// Gets  number of all shared folders in the vault.
        /// </summary>
        int SharedFolderCount { get; }

        /// <summary>
        /// Get the list of all shared folders in the vault.
        /// </summary>
        IEnumerable<SharedFolder> SharedFolders { get; }

        /// <summary>
        /// Gets shared folder associated with a specified record UID.
        /// </summary>
        /// <param name="sharedFolderUid">Shared Folder UID</param>
        /// <param name="sharedFolder">When this method returns <c>true</c>, contains requested shared folder; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> in the vault contains a shared folder with specified UID; otherwise, <c>false</c>.</returns>
        bool TryGetSharedFolder(string sharedFolderUid, out SharedFolder sharedFolder);

        /// <summary>
        /// Gets the number of all teams user is member of.
        /// </summary>
        int TeamCount { get; }

        /// <summary>
        /// Get list of all teams user is member of.
        /// </summary>
        IEnumerable<Team> Teams { get; }

        /// <summary>
        /// Gets a team associated with a specified team UID.
        /// </summary>
        /// <param name="teamUid">Team UID.</param>
        /// <param name="team">When this method returns <c>true</c>, contains requested team; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> in the vault contains a team with specified UID; otherwise, <c>false</c>.</returns>
        bool TryGetTeam(string teamUid, out Team team);

        /// <summary>
        /// Loads non shared (or per user) data associated with the record.
        /// </summary>
        /// <typeparam name="T">App specific per-user data type</typeparam>
        /// <param name="recordUid">Record UID</param>
        /// <returns>Non shared data associated with the record</returns>
        T LoadNonSharedData<T>(string recordUid) where T : RecordNonSharedData, new();

        /// <summary>
        /// Gets list of all registered record types.
        /// </summary>
        IEnumerable<RecordType> RecordTypes { get; }

        /// <summary>
        /// Gets record type meta data associated with the record type name.
        /// </summary>
        /// <param name="name">Record type name.</param>
        /// <param name="recordType">When this method returns <c>true</c>, contains requested record type; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> if record type exists; otherwise, <c>false</c>.</returns>
        bool TryGetRecordTypeByName(string name, out RecordType recordType);

        /// <summary>
        /// Gets user email by user account Uid
        /// </summary>
        /// <param name="accountUid">User Account Uid</param>
        /// <param name="username">Username / Email</param>
        /// <returns><c>true</c> if accountUid exists; otherwise, <c>false</c>.</returns>
        bool TryGetUsername(string accountUid, out string username);

        /// <summary>
        /// Gets user email by user account Uid
        /// </summary>
        /// <param name="username">Username / Email</param>
        /// <param name="accountUid">User Account Uid</param>
        /// <returns><c>true</c> if email exists; otherwise, <c>false</c>.</returns>
        bool TryGetAccountUid(string username, out string accountUid);
    }

    /// <summary>
    /// Represents a record in folder.
    /// </summary>
    public class RecordPath
    {
        /// <summary>
        /// Record UID.
        /// </summary>
        public string RecordUid { get; set; }

        /// <summary>
        /// Folder UID.
        /// </summary>
        public string FolderUid { get; set; }
    }

    /// <summary>
    /// Defines shared folder record permissions.
    /// </summary>
    public interface IRecordShareOptions
    {
        /// <summary>
        /// Record can be edited.
        /// </summary>
        bool? CanEdit { get; }

        /// <summary>
        /// Record can be re-shared.
        /// </summary>
        bool? CanShare { get; }

        /// <summary>
        /// Share expiration time.
        /// </summary>
        DateTimeOffset? Expiration { get; }

        /// <summary>
        /// Rotate the password when share access expires (requires pamUser with rotation configured).
        /// </summary>
        bool? RotateOnExpiration { get; }
    }

    /// <summary>
    /// Defines shared folder user permissions.
    /// </summary>
    public interface IUserShareOptions
    {
        /// <summary>
        /// User can manage other users.
        /// </summary>
        bool? ManageUsers { get; }

        /// <summary>
        /// User can manage records.
        /// </summary>
        bool? ManageRecords { get; }

        /// <summary>
        /// Share expiration time.
        /// </summary>
        DateTimeOffset? Expiration { get; }

        /// <summary>
        /// Rotate the password when share access expires (requires pamUser with rotation configured).
        /// </summary>
        bool? RotateOnExpiration { get; }
    }

    /// <summary>
    /// Defines methods for interaction between Vault API and user.
    /// </summary>
    public interface IVaultUi
    {
        /// <summary>
        /// Ask confirmation from user.
        /// </summary>
        /// <param name="information">text to be displayed in the dialog.</param>
        /// <returns>Task returning <c>bool</c>; <c>true</c> means Yes/Accept; <c>false</c> No/Decline</returns>
        /// <seealso cref="IVault.DeleteRecords"/>
        /// <seealso cref="IVault.DeleteFolder"/>
        Task<bool> Confirmation(string information);
    }

    /// <summary>
    /// Represents an exception that occurs when current user requests other user's public for the first time.
    /// </summary>
    public class NoActiveShareWithUserException : Authentication.KeeperApiException
    {
        /// <exclude />
        public NoActiveShareWithUserException(string username, string code, string message) : base(code, message)
        {
            Username = username;
        }

        /// <summary>
        /// Gets user email to send share invite
        /// </summary>
        public string Username { get; }
    }

    [Flags]
    public enum RecordChange
    {
        RecordType = 1 << 0,
        Title = 1 << 1,
        Login = 1 << 2,
        Password = 1 << 3,
        Url = 1 << 4,
        Totp = 1 << 5,
        Hostname = 1 << 6,
        Address = 1 << 7,
        PaymentCard = 1 << 8,
        Notes = 1 << 9,
        File = 1 << 10,
        CustomField = 1 << 11,
    }

    /// <summary>
    /// Represents a record history
    /// </summary>
    public class RecordHistory
    {
        /// <summary>
        /// Keeper record
        /// </summary>
        public KeeperRecord KeeperRecord { get; internal set; }

        /// <summary>
        /// User modified the record
        /// </summary>
        public string Username { get; internal set; }

        /// <summary>
        /// Summary of changes
        /// </summary>
        public RecordChange RecordChange { get; internal set; }

        /// <summary>
        /// Revision number for this history entry
        /// </summary>
        public long Revision { get; internal set; }
    }


    /// <summary>
    /// Defines methods for modifying the vault records and folders. 
    /// </summary>
    /// <seealso cref="VaultOnline"/>
    public interface IVault : IVaultData
    {
        /// <summary>
        /// Gets Vault user interaction interface.
        /// </summary>
        IVaultUi VaultUi { get; }

        /// <summary>
        /// Gets or Sets automatic sync down flag.
        /// </summary>
        bool AutoSync { get; set; }

        /// <summary>
        /// Records "open_record" audit event for enterprise accounts
        /// </summary>
        /// <param name="recordUid"></param>
        void AuditLogRecordOpen(string recordUid);

        /// <summary>
        /// Records "copy_password" audit event for enterprise accounts
        /// </summary>
        /// <param name="recordUid"></param>
        void AuditLogRecordCopyPassword(string recordUid);

        /// <summary>
        /// Records "revealed_password" audit event for enterprise accounts
        /// </summary>
        /// <param name="recordUid"></param>
        void AuditLogRecordRevealPassword(string recordUid);

        /// <summary>
        /// Creates a password record.
        /// </summary>
        /// <param name="record">Keeper Record.</param>
        /// <param name="folderUid">Folder UID where the record to be created. Optional.</param>
        /// <returns>A task returning created password record.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task<KeeperRecord> CreateRecord(KeeperRecord record, string folderUid = null);

        /// <summary>
        /// Modifies a password record.
        /// </summary>
        /// <param name="record">Keeper Record.</param>
        /// <param name="skipExtra">Do not update file attachment information on the record.</param>
        /// <returns>A task returning updated password record.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task<KeeperRecord> UpdateRecord(KeeperRecord record, bool skipExtra = true);

        /// <summary>
        /// Attempts to modify a password record without throwing.
        /// </summary>
        /// <param name="record">Keeper Record.</param>
        /// <param name="skipExtra">Do not update file attachment information on the record.</param>
        /// <returns>A task returning success with the updated record, or failure with an error reason.</returns>
        Task<TryUpdateRecordResult> TryUpdateRecord(KeeperRecord record, bool skipExtra = true);

        /// <summary>
        /// Modifies multiple password records.
        /// </summary>
        /// <param name="records">Keeper Records.</param>
        /// <returns>A task returning record update statuses.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task<IList<RecordUpdateStatus>> UpdateRecords(IEnumerable<KeeperRecord> records);

        /// <summary>
        /// Deletes records.
        /// </summary>
        /// <param name="records">an array of record paths.</param>
        /// <returns>Awaitable task.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task DeleteRecords(RecordPath[] records);

        /// <summary>
        /// Moves records to a folder.
        /// </summary>
        /// <param name="records">an array of record paths.</param>
        /// <param name="dstFolderUid">Destination folder UID.</param>
        /// <param name="link"><c>true</c>creates a link. The source record in not deleted; otherwise record will be removed from the source.</param>
        /// <returns>Awaitable task.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task MoveRecords(RecordPath[] records, string dstFolderUid, bool link = false);

        /// <summary>
        /// Stores non shared (or per user) data associated with the record.
        /// </summary>
        /// <typeparam name="T">App specific per-user data type</typeparam>
        /// <param name="recordUid">Record UID</param>
        /// <param name="nonSharedData">Non shared data</param>
        /// <returns>Awaitable task.</returns>
        /// <exception cref="Authentication.KeeperApiException">Keeper API error</exception>
        Task StoreNonSharedData<T>(string recordUid, T nonSharedData) where T : RecordNonSharedData, new();

        /// <summary>
        /// Creates a folder.
        /// </summary>
        /// <param name="name">Folder Name.</param>
        /// <param name="parentFolderUid">Parent Folder UID.</param>
        /// <param name="sharedFolderOptions">Shared Folder creation options. Optional.</param>
        /// <returns>A task returning created folder.</returns>
        /// <remarks>Pass sharedFolderOptions parameter to create a Shared Folder.</remarks>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        /// <seealso cref="SharedFolderOptions"/>
        Task<FolderNode> CreateFolder(string name, string parentFolderUid = null,
            SharedFolderOptions sharedFolderOptions = null);

        /// <summary>
        /// Renames a folder.
        /// </summary>
        /// <param name="folderUid">Folder UID.</param>
        /// <param name="newName">New folder name.</param>
        /// <returns>A task returning renamed folder.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task<FolderNode> RenameFolder(string folderUid, string newName);

        /// <summary>
        /// Renames a folder.
        /// </summary>
        /// <param name="folderUid">Folder UID.</param>
        /// <param name="newName">New folder name.</param>
        /// <param name="sharedFolderOptions">Shared Folder creation options. Optional.</param>
        /// <returns>A task returning renamed folder.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task<FolderNode> UpdateFolder(string folderUid, string newName, SharedFolderOptions sharedFolderOptions = null);

        /// <summary>
        /// Moves a folder to the another folder.
        /// </summary>
        /// <param name="srcFolderUid">Source Folder UID.</param>
        /// <param name="dstFolderUid">Destination Folder UID.</param>
        /// <param name="link"><c>true</c>creates a link. The source folder in not deleted; otherwise source folder will be removed.</param>
        /// <returns>Awaitable task.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task MoveFolder(string srcFolderUid, string dstFolderUid, bool link = false);

        /// <summary>
        /// Delete folder.
        /// </summary>
        /// <param name="folderUid">Folder UID.</param>
        /// <returns>Awaitable task.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task DeleteFolder(string folderUid);

        /// <summary>
        /// Creates a new Keeper NSF folder using the v3 API.
        /// </summary>
        /// <param name="folderName">Folder name.</param>
        /// <param name="parentFolderUid">Parent folder UID. If null, the folder is created at root level.</param>
        /// <param name="color">Optional folder color.</param>
        /// <param name="inheritPermissions">Whether to inherit permissions from the parent folder. Default is true.</param>
        /// <returns>A task returning the UID of the created folder.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task<string> CreateKeeperNSFFolder(string folderName, string parentFolderUid = null, string color = null, bool inheritPermissions = true);

        /// <summary>
        /// Creates multiple Keeper NSF folders in one or more batch requests (up to 100 folders per request).
        /// Creating under an existing parent requires add/create permission on that parent.
        /// Folder keys are AES-GCM encrypted; the folder name is stored in encrypted <c>FolderData.Data</c>.
        /// </summary>
        /// <param name="folders">Folder payloads to create.</param>
        /// <returns>Per-folder create results in the same order as <paramref name="folders"/>.</returns>
        Task<IReadOnlyList<KeeperNSFFolderCreateResult>> CreateKeeperNSFFolders(
            IReadOnlyList<KeeperNSFFolderCreateRequest> folders);

        /// <summary>
        /// Grants a user or team access to a Keeper NSF folder.
        /// </summary>
        /// <param name="folderUid">Folder UID to share.</param>
        /// <param name="userEmail">User email, team name, or team UID to grant access.</param>
        /// <param name="role">Access role: viewer, share-manager, content-manager, content-share-manager, full-manager.</param>
        /// <param name="options">Optional share options such as expiration.</param>
        /// <returns>Awaitable task.</returns>
        Task GrantKeeperNSFFolderAccess(string folderUid, string userEmail, string role = "viewer", SharedFolderUserOptions options = null);

        /// <summary>
        /// Grants user/team access to Keeper NSF folders in batch (up to 500 access entries per request).
        /// Actor must have share/update-access permission on each folder. Independent of
        /// <see cref="GrantKeeperNSFFolderAccess"/> (which may update an existing share).
        /// </summary>
        /// <param name="grants">Grant payloads. Each item requires folder UID and accessor.</param>
        /// <returns>Per-entry results in the same order as <paramref name="grants"/>.</returns>
        Task<IReadOnlyList<KeeperNSFFolderAccessResult>> GrantKeeperNSFFolderAccesses(
            IReadOnlyList<KeeperNSFFolderAccessGrantRequest> grants);

        /// <summary>
        /// Updates existing user/team access on Keeper NSF folders in batch (up to 500 entries per request).
        /// Actor must have share/update-access permission on each folder.
        /// </summary>
        /// <param name="updates">Update payloads. Each item requires folder UID, accessor, and role and/or options.</param>
        /// <returns>Per-entry results in the same order as <paramref name="updates"/>.</returns>
        Task<IReadOnlyList<KeeperNSFFolderAccessResult>> UpdateKeeperNSFFolderAccesses(
            IReadOnlyList<KeeperNSFFolderAccessUpdateRequest> updates);

        /// <summary>
        /// Revokes a user's or team's access from a Keeper NSF folder.
        /// </summary>
        /// <param name="folderUid">Folder UID to revoke access from.</param>
        /// <param name="userEmail">User email, team name, or team UID to revoke.</param>
        /// <returns>Awaitable task.</returns>
        Task RevokeKeeperNSFFolderAccess(string folderUid, string userEmail);

        /// <summary>
        /// Revokes user/team access from Keeper NSF folders in batch (up to 500 entries per request).
        /// Actor must have share/update-access permission on each folder.
        /// </summary>
        /// <param name="revokes">Revoke payloads. Each item requires folder UID and accessor.</param>
        /// <returns>Per-entry results in the same order as <paramref name="revokes"/>.</returns>
        Task<IReadOnlyList<KeeperNSFFolderAccessResult>> RevokeKeeperNSFFolderAccesses(
            IReadOnlyList<KeeperNSFFolderAccessRevokeRequest> revokes);

        /// <summary>
        /// Creates a new Keeper NSF record.
        /// </summary>
        /// <param name="title">Record title.</param>
        /// <param name="recordType">Record type (e.g. "login", "general").</param>
        /// <param name="folderUid">Optional folder UID to place the record in.</param>
        /// <param name="notes">Optional notes.</param>
        /// <param name="fields">Optional fields as key-value pairs. Values may be strings (plain scalars) or complex objects (e.g. host = { hostName, port } on a databaseCredentials record).</param>
        /// <returns>The new record UID.</returns>
        Task<string> CreateKeeperNSFRecord(string title, string recordType = "login", string folderUid = null, string notes = null, IDictionary<string, object> fields = null);

        /// <summary>
        /// Creates multiple Keeper NSF records in batch requests (up to 1000 records per API call).
        /// Used by nsf-add and bulk import paths.
        /// </summary>
        /// <param name="records">Record payloads to create.</param>
        /// <returns>Per-record create results in the same order as <paramref name="records"/>.</returns>
        Task<IReadOnlyList<KeeperNSFRecordCreateResult>> CreateKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordCreateRequest> records);

        /// <summary>
        /// Permanently converts classic records to Keeper NSF records. The caller must own every
        /// source record. When <paramref name="folderUid"/> is omitted the records are placed at
        /// the Keeper NSF root; otherwise it must identify a cached Keeper NSF folder.
        /// </summary>
        /// <param name="recordUids">Classic record UIDs to convert (sent in batches of up to 100).</param>
        /// <param name="folderUid">Optional destination Keeper NSF folder UID.</param>
        /// <returns>An outcome for each input UID, including skipped and uncertain entries.</returns>
        Task<IReadOnlyList<KeeperNSFRecordConversionResult>> ConvertClassicRecordsToKeeperNSF(
            IReadOnlyList<string> recordUids, string folderUid = null);

        /// <summary>Previews a Classic folder tree conversion without changing vault objects.</summary>
        Task<KeeperNSFFolderConversionPlan> PlanClassicFolderToKeeperNSF(
            string sourceUid, string destinationUid = null, bool retry = false);

        /// <summary>Converts a previously reviewed Classic folder tree plan to NSF.</summary>
        Task<KeeperNSFFolderConversionPlan> ConvertClassicFolderToKeeperNSF(
            KeeperNSFFolderConversionPlan plan, bool deleteSource = false);

        /// <summary>Deletes the Classic source after a completed, verified conversion.</summary>
        Task<KeeperNSFFolderConversionPlan> DeleteClassicFolderAfterKeeperNSFConversion(
            KeeperNSFFolderConversionPlan plan);

        /// <summary>
        /// Creates multiple Keeper NSF records from an import file payload (same JSON record shape as Export/Import-KeeperVault).
        /// </summary>
        /// <param name="import">Import file containing records. <c>shared_folders</c> are ignored.</param>
        /// <param name="defaultFolderUid">Optional NSF folder UID for records without <c>folders[].folder</c>.</param>
        Task<IReadOnlyList<KeeperNSFRecordCreateResult>> CreateKeeperNSFRecordsFromImport(
            ImportFile import,
            string defaultFolderUid = null);

        /// <summary>
        /// Updates an existing Keeper NSF record.
        /// </summary>
        /// <param name="recordUid">Record UID to update.</param>
        /// <param name="title">New title (null to keep existing).</param>
        /// <param name="recordType">New record type (null to keep existing).</param>
        /// <param name="notes">New notes (null to keep existing).</param>
        /// <param name="fields">Fields to add or update. Values may be strings (plain scalars) or complex objects (e.g. host = { hostName, port } on a databaseCredentials record).</param>
        Task UpdateKeeperNSFRecord(string recordUid, string title = null, string recordType = null, string notes = null, IDictionary<string, object> fields = null);

        /// <summary>
        /// Updates multiple Keeper NSF records in one or more batch requests (up to 1000 records per request).
        /// </summary>
        /// <param name="records">Record payloads to update. Each item requires <see cref="KeeperNSFRecordUpdateRequest.RecordUid"/>.</param>
        /// <returns>Per-record update results in the same order as <paramref name="records"/>.</returns>
        Task<IReadOnlyList<KeeperNSFRecordUpdateResult>> UpdateKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordUpdateRequest> records);

        /// <summary>
        /// Updates multiple Keeper NSF records from an import file payload (same JSON record shape as Export/Import-KeeperVault).
        /// Each record must include <c>uid</c>.
        /// </summary>
        /// <param name="import">Import file containing records with UIDs. <c>shared_folders</c> and <c>folders</c> are ignored.</param>
        Task<IReadOnlyList<KeeperNSFRecordUpdateResult>> UpdateKeeperNSFRecordsFromImport(ImportFile import);

        /// <summary>
        /// Attempts to update a Keeper NSF record without throwing.
        /// </summary>
        /// <param name="recordUid">Record UID to update.</param>
        /// <param name="title">New title (null to keep existing).</param>
        /// <param name="recordType">New record type (null to keep existing).</param>
        /// <param name="notes">New notes (null to keep existing).</param>
        /// <param name="fields">Fields to add or update.</param>
        /// <returns>A task returning success with the record UID, or failure with an error reason.</returns>
        Task<TryUpdateKeeperNSFRecordResult> TryUpdateKeeperNSFRecord(string recordUid, string title = null, string recordType = null, string notes = null, IDictionary<string, object> fields = null);

        /// <summary>
        /// Grants a user access to a Keeper NSF record by sharing the record key.
        /// </summary>
        /// <param name="recordUid">Record UID to share.</param>
        /// <param name="userEmail">Email of the user to grant access.</param>
        /// <param name="role">Access role: viewer, share-manager, content-manager, content-share-manager, full-manager.</param>
        /// <param name="options">Optional share options such as expiration.</param>
        Task ShareKeeperNSFRecord(string recordUid, string userEmail, string role = "viewer", SharedFolderRecordOptions options = null);

        /// <summary>
        /// Grants user access to Keeper NSF records in batch requests (up to 1000 per API call).
        /// </summary>
        /// <param name="shares">Share payloads. Each item requires record UID and user email.</param>
        /// <returns>Per-share results in the same order as <paramref name="shares"/>.</returns>
        Task<IReadOnlyList<KeeperNSFRecordShareResult>> ShareKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordShareRequest> shares);

        /// <summary>
        /// Revokes a user's access from a Keeper NSF record.
        /// </summary>
        /// <param name="recordUid">Record UID to unshare.</param>
        /// <param name="userEmail">Email of the user to revoke access from.</param>
        Task UnshareKeeperNSFRecord(string recordUid, string userEmail);

        /// <summary>
        /// Revokes user access from Keeper NSF records in batch requests (up to 1000 per API call).
        /// </summary>
        /// <param name="unshares">Unshare payloads. Each item requires record UID and user email.</param>
        /// <returns>Per-unshare results in the same order as <paramref name="unshares"/>.</returns>
        Task<IReadOnlyList<KeeperNSFRecordUnshareResult>> UnshareKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordUnshareRequest> unshares);

        /// <summary>
        /// Bulk grant or revoke record-level sharing permissions for all records in a Keeper NSF folder.
        /// </summary>
        /// <param name="folderUid">Folder UID containing the records. If null, operates on root-level records.</param>
        /// <param name="action">Action: "grant" or "revoke".</param>
        /// <param name="role">Role to grant or revoke (e.g. "viewer", "content-manager"). Required for grant.</param>
        /// <param name="recursive">Whether to include records in subfolders.</param>
        /// <param name="dryRun">If true, computes the plan without executing any changes.</param>
        Task<KeeperNSFPermissionResult> UpdateKeeperNSFRecordPermissions(string folderUid, string action, string role = null, bool recursive = false, bool dryRun = false);

        /// <summary>
        /// Lists Keeper NSF records that appear in more than one folder (shortcuts).
        /// </summary>
        /// <param name="recordUid">Optional record UID to filter results.</param>
        /// <param name="folderUid">Optional folder UID to filter results to records in that folder.</param>
        /// <returns>A list of shortcut entries.</returns>
        IList<KeeperNSFShortcutEntry> GetKeeperNSFShortcuts(string recordUid = null, string folderUid = null);

        /// <summary>
        /// Fetches Keeper NSF record metadata for one or more UIDs (batched API calls).
        /// </summary>
        /// <param name="recordUids">Record UIDs to query.</param>
        /// <returns>Record metadata and any UIDs the server refused to return.</returns>
        Task<KeeperNSFRecordDetailsResult> GetKeeperNSFRecordDetails(IReadOnlyList<string> recordUids);

        /// <summary>
        /// Keeps a Keeper NSF record in exactly one folder and removes it from all other folders.
        /// </summary>
        /// <param name="recordUid">Record UID to keep.</param>
        /// <param name="keepFolderUid">Folder UID to keep the record in.</param>
        /// <returns>Result describing what was kept and what was removed.</returns>
        Task<KeeperNSFShortcutKeepResult> KeepKeeperNSFRecordInFolder(string recordUid, string keepFolderUid);

        /// <summary>
        /// Removes Keeper NSF records via preview/confirm. Large lists are chunked (500 records per API call).
        /// </summary>
        Task<KeeperNSFRemoveResult> RemoveKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordRemoval> removals, bool dryRun = false);

        /// <summary>
        /// Removes a single Keeper NSF record (preview/confirm).
        /// Thin wrapper over <see cref="RemoveKeeperNSFRecords"/>.
        /// </summary>
        Task<KeeperNSFRemoveResult> RemoveKeeperNSFRecord(
            KeeperNSFRecordRemoval removal, bool dryRun = false);

        /// <summary>
        /// Removes Keeper NSF folders (preview/confirm) via <c>vault/folders/v3/remove_folder</c>.
        /// Chunks up to 100 folders per API request. Each item requires a valid
        /// <see cref="KeeperNSFFolderRemoval.FolderUid"/>; duplicate UIDs in the same request are rejected.
        /// <see cref="KeeperNSFFolderRemoveOperation.FolderTrash"/> and
        /// <see cref="KeeperNSFFolderRemoveOperation.DeletePermanent"/> are supported;
        /// owner-trash is not supported for folders.
        /// Prefer <c>dryRun: true</c> then <see cref="ConfirmKeeperNSFFolders"/> with the same
        /// removals list (same UIDs, operations, and order) — do not reorder or dedupe between steps.
        /// </summary>
        Task<KeeperNSFRemoveResult> RemoveKeeperNSFFolders(
            IReadOnlyList<KeeperNSFFolderRemoval> removals, bool dryRun = false);

        /// <summary>
        /// Confirms a prior folder-remove preview without calling PREVIEW again.
        /// Pass the same removals list used for dry-run preview (same order) and the
        /// <paramref name="previewResult"/> from that call. The SDK checks a fingerprint and
        /// token/chunk counts; a mismatch means re-run preview.
        /// </summary>
        Task<KeeperNSFRemoveResult> ConfirmKeeperNSFFolders(
            IReadOnlyList<KeeperNSFFolderRemoval> removals, KeeperNSFRemoveResult previewResult);

        /// <summary>
        /// Removes a single Keeper NSF folder (preview/confirm).
        /// Thin wrapper over <see cref="RemoveKeeperNSFFolders"/>.
        /// </summary>
        Task<KeeperNSFRemoveResult> RemoveKeeperNSFFolder(
            KeeperNSFFolderRemoval removal, bool dryRun = false);

        /// <summary>Shows what's currently in the Keeper NSF trash (deleted records and folders).</summary>
        /// <param name="reload">When <c>true</c>, discards the cached trashcan snapshot and resyncs first.</param>
        Task<KeeperNSFTrashListResult> GetKeeperNSFTrash(bool reload = false);

        /// <summary>Restores records and/or folders out of the Keeper NSF trash.</summary>
        /// <param name="uids">Record and/or folder UIDs, or title patterns (<c>*</c>/<c>?</c> wildcards supported).</param>
        /// <param name="targetFolderUid">Optional target folder to restore items into. Specify "root" to restore items to the root directory.</param>
        /// <param name="dryRun">When <c>true</c>, reports what would be restored (e.g. for a confirmation prompt) without calling the restore endpoint.</param>
        Task<KeeperNSFTrashRestoreResult> RestoreKeeperNSFTrash(
            IReadOnlyList<string> uids, string targetFolderUid = null, bool dryRun = false);

        /// <summary>Looks up a single record or folder in the Keeper NSF trash. Returns <c>null</c> if not found.</summary>
        /// <param name="uid">Record or folder UID to look up.</param>
        Task<KeeperNSFTrashGetResult> GetKeeperNSFTrashItem(string uid);

        /// <summary>Renames, recolors, or disables permission inheritance for a Keeper NSF folder.</summary>
        /// <param name="inheritPermissions">When set to <c>false</c>, disables inheriting parent folder permissions.
        /// Setting <c>true</c> is not supported on update (create-time only).</param>
        Task<Folder.FolderModifyResult> UpdateKeeperNSFFolder(
            string folderUidOrName, string newName = null, string color = null, bool? inheritPermissions = null);

        /// <summary>
        /// Updates multiple Keeper NSF folders in one or more batch requests (up to 100 folders per request).
        /// Folder name/color are AES-GCM encrypted into <c>FolderData.Data</c>.
        /// <see cref="KeeperNSFFolderUpdateRequest.InheritPermissions"/> may only be set to <c>false</c>
        /// (disabling inheritance); enabling requires create-time setting. Changing inherit permissions
        /// requires share/update-access permission on each folder.
        /// </summary>
        /// <param name="folders">Folder update payloads. Each item requires <see cref="KeeperNSFFolderUpdateRequest.FolderUid"/>.</param>
        /// <returns>Per-folder update results in the same order as <paramref name="folders"/>.</returns>
        Task<IReadOnlyList<KeeperNSFFolderUpdateResult>> UpdateKeeperNSFFolders(
            IReadOnlyList<KeeperNSFFolderUpdateRequest> folders);

        /// <summary>Links a Keeper NSF record into a Keeper NSF folder (hard-link).</summary>
        Task<Folder.FolderRecordUpdateResult> LinkKeeperNSFRecordToFolder(
            string recordUidOrTitle, string folderUidOrName);

        /// <summary>
        /// Links Keeper NSF records into folders in batch via <c>vault/folders/v3/record_update</c>
        /// (AddRecords). Max 500 records per folder request. Actor needs folder add permission.
        /// </summary>
        Task<IReadOnlyList<KeeperNSFFolderRecordResult>> LinkKeeperNSFRecordsToFolders(
            IReadOnlyList<KeeperNSFFolderRecordLinkRequest> links);

        /// <summary>
        /// Unlinks Keeper NSF records from folders in batch via <c>vault/folders/v3/record_update</c>
        /// (RemoveRecords). Max 500 records per folder request. Actor needs folder remove permission.
        /// Record remains in other folders.
        /// </summary>
        Task<IReadOnlyList<KeeperNSFFolderRecordResult>> UnlinkKeeperNSFRecordsFromFolders(
            IReadOnlyList<KeeperNSFFolderRecordUnlinkRequest> unlinks);

        /// <summary>Transfers ownership of Keeper NSF record(s) to another user.</summary>
        Task<IReadOnlyList<KeeperNSFRecordTransferResult>> TransferKeeperNSFRecordOwnership(
            IReadOnlyList<string> recordUidOrTitles, string newOwnerEmail);

        /// <summary>
        /// Moves Keeper NSF records between folders in a single batch request.
        /// Source and target folders can be specified by UID/name, or as "", "/", or "root" for the NSF root.
        /// </summary>
        /// <param name="moves">Record move payloads.</param>
        /// <returns>Per-record move results in the same order as <paramref name="moves"/>.</returns>
        Task<IReadOnlyList<KeeperNSFRecordMoveResult>> MoveKeeperNSFRecords(
            IReadOnlyList<KeeperNSFRecordMoveRequest> moves);

        /// <summary>
        /// Moves a single Keeper NSF record between folders. <paramref name="sourceFolderUidOrName"/> and
        /// <paramref name="targetFolderUidOrName"/> accept <c>""</c>, <c>"/"</c>, or <c>"root"</c> for the
        /// Keeper NSF root. Thin wrapper over <see cref="MoveKeeperNSFRecords"/>.
        /// </summary>
        Task<KeeperNSFRecordMoveResult> MoveKeeperNSFRecord(
            string recordUidOrTitle, string sourceFolderUidOrName, string targetFolderUidOrName);

        /// <summary>
        /// Moves Keeper NSF folders to new parent folders in a single batch request.
        /// The target can be a folder UID/name, or "", "/", or "root" for the NSF top level.
        /// </summary>
        /// <param name="moves">Folder move payloads.</param>
        /// <returns>Per-folder move results in the same order as <paramref name="moves"/>.</returns>
        Task<IReadOnlyList<KeeperNSFFolderMoveResult>> MoveKeeperNSFFolders(
            IReadOnlyList<KeeperNSFFolderMoveRequest> moves);

        /// <summary>
        /// Moves a single Keeper NSF folder to a new parent folder.
        /// Thin wrapper over <see cref="MoveKeeperNSFFolders"/>.
        /// </summary>
        Task<KeeperNSFFolderMoveResult> MoveKeeperNSFFolder(
            string folderUidOrName, string targetParentUidOrName);

        /// <summary>Resolves a Keeper NSF record by UID or title.</summary>
        bool TryResolveKeeperNSFRecord(string uidOrTitle, out KeeperNSFRecord record);

        /// <summary>Resolves a Keeper NSF folder by UID or name.</summary>
        bool TryResolveKeeperNSFFolder(string uidOrName, out FolderNode folder);

        /// <summary>Gets NSF folder UIDs that contain the specified record.</summary>
        IEnumerable<string> GetKeeperNSFFoldersForRecord(string recordUid);

        /// <summary>
        /// Resolves folder context for record removal (explicit folder, first containing folder, or none for owner-trash).
        /// Never throws: if <paramref name="folderUidOrName"/> is a name that matches more than one
        /// Nested Shared Folder, it fails safe and returns <c>false</c> rather than silently picking one.
        /// </summary>
        bool TryResolveKeeperNSFRecordRemovalFolder(
            string recordUid,
            string folderUidOrName,
            KeeperNSFRecordRemoveOperation operation,
            out string folderUid);

        /// <summary>Enterprise teams for sharing (see also <see cref="SharedFolderSkipSyncDown.GetAvailableTeamsForShareAsync(IAuthentication)"/> without vault).</summary>
        /// <returns>A list of all enterprise teams. (awaitable)</returns>
        /// <remarks>
        /// The same data is available without loading a vault via
        /// <see cref="SharedFolderSkipSyncDown.GetAvailableTeamsForShareAsync(IAuthentication)"/>.
        /// </remarks>
        Task<IEnumerable<TeamInfo>> GetTeamsForShare();

        /// <summary>
        /// Retrieves team members for the given team UID.
        /// Returns an empty list when the team has no members.
        /// </summary>
        /// <param name="teamUid">Team UID.</param>
        Task<IReadOnlyList<TeamMemberInfo>> GetTeamMembers(string teamUid);

        /// <summary>
        /// Retrieves all known users for sharing
        /// </summary>
        /// <returns></returns>
        Task<ShareWithUsers> GetUsersForShare();

        /// <summary>
        /// Sends share invitation request to the user.
        /// </summary>
        /// <param name="username">User email</param>
        /// <returns>Awaitable task</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task SendShareInvitationRequest(string username);

        /// <summary>
        /// Retrieves record sharing information. 
        /// </summary>
        /// <param name="recordUids">List of record UIDs</param>
        /// <returns>Awaitable task returning record share details</returns>
        Task<IEnumerable<RecordSharePermissions>> GetSharesForRecords(IEnumerable<string> recordUids);

        /// <summary>
        /// Cancels all shares with a user.
        /// </summary>
        /// <param name="username">User account email.</param>
        /// <returns>Awaitable task.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task CancelSharesWithUser(string username);

        /// <summary>
        /// Shares a record with a user
        /// </summary>
        /// <param name="recordUid">Record UID.</param>
        /// <param name="username">User account email</param>
        /// <param name="options">Record share options</param>
        /// <exception cref="NoActiveShareWithUserException"/>
        /// <returns>Awaitable task.</returns>
        Task ShareRecordWithUser(string recordUid, string username, IRecordShareOptions options);

        /// <summary>
        /// Transfers a record to user
        /// </summary>
        /// <param name="recordUid">Record UID.</param>
        /// <param name="username">User account email</param>
        /// <returns>Awaitable task.</returns>
        Task TransferRecordToUser(string recordUid, string username);

        /// <summary>
        /// Removes a record share from a user
        /// </summary>
        /// <param name="recordUid">Record UID.</param>
        /// <param name="username">User account email</param>
        /// <returns>Awaitable task.</returns>
        Task RevokeShareFromUser(string recordUid, string username);

        Task<RecordHistory[]> GetRecordHistory(string recordUid);
    }

    /// <summary>
    /// Defines properties of Secrets Manager configuration
    /// </summary>
    public interface ISecretManagerConfiguration
    {
        /// <summary>
        /// Keeper Hostname
        /// </summary>
        string Hostname { get; }

        /// <summary>
        /// Client or Device ID
        /// </summary>
        string ClientId { get; }

        /// <summary>
        /// Device Private Key
        /// </summary>
        string PrivateKey { get; }

        /// <summary>
        /// Application Key
        /// </summary>
        string AppKey { get; }

        /// <exclude />
        string ServerPublicKeyId { get; }

        /// <summary>
        /// Public Key for record creation
        /// </summary>
        string AppOwnerPublicKey { get; }
    }

    /// <summary>
    ///     Represents Enterprise Managed Record Types.
    /// </summary>
    public interface IRecordTypeManagement
    {
        /// <summary>
        ///     Adds Record type to available record types across the enterprise.
        /// </summary>
        /// <param name="recordTypeData">Record type data to be given as stringified json</param>
        /// <returns>Task</returns>
        Task<string> AddRecordType(string recordTypeData);

        /// <summary>
        ///     Updates Record type to given record type across the enterprise.
        /// </summary>
        /// <param name="recordTypeId">Record type ID to be given as string</param>
        /// <param name="recordTypeData">Record type data to be given as stringified json</param>
        /// <returns>Task</returns>
        Task<string> UpdateRecordTypeAsync(string recordTypeId, string recordTypeData);

        /// <summary>
        ///     Deletes Record type from record types across the enterprise.
        /// </summary>
        /// <param name="recordTypeId">Record type ID to be given as string</param>
        /// <returns>Task</returns>
        Task<string> DeleteRecordTypeAsync(string recordTypeId);
    }

    /// <summary>
    /// Define methods for Keeper Secret Maneger (KSM)
    /// </summary>
    public interface ISecretManager
    {
        /// <summary>
        /// Gets Keeper Secret Manager Application Details
        /// </summary>
        /// <param name="applicationUid">Application UID.</param>
        /// <param name="force">Force reloading</param>
        /// <returns>Secret Manager Application Info</returns>
        Task<SecretsManagerApplication> GetSecretManagerApplication(string applicationUid, bool force = true);

        /// <summary>
        /// Creates Secret Manager Application
        /// </summary>
        /// <param name="title">Application Title</param>
        /// <returns>Application Record</returns>
        Task<ApplicationRecord> CreateSecretManagerApplication(string title);

        /// <summary>
        /// Deletes Secret Manager Application
        /// </summary>
        /// <param name="applicationId"></param>
        /// <returns>Awaitable Task</returns>
        Task DeleteSecretManagerApplication(string applicationId);

        /// <summary>
        /// Renames an existing Secret Manager Application (updates the application record title).
        /// </summary>
        /// <param name="applicationId">Application UID or current Title</param>
        /// <param name="newTitle">New application title</param>
        Task<ApplicationRecord> UpdateSecretManagerApplication(string applicationId, string newTitle);

        /// <summary>
        /// Grants Shared Folder or Record Access to Secret Manager Application
        /// </summary>
        /// <param name="applicationId">Application ID</param>
        /// <param name="sharedFolderOrRecordUid">Shared Folder or Record UID</param>
        /// <param name="canEdit">permission to edit</param>
        /// <returns>Secret Manager Application</returns>
        Task<SecretsManagerApplication> ShareToSecretManagerApplication(string applicationId,
            string sharedFolderOrRecordUid, bool canEdit);

        /// <summary>
        /// Updates editable vs read-only permission for a secret already shared with the application.
        /// </summary>
        Task<SecretsManagerApplication> UpdateSecretManagerApplicationShare(string applicationId,
            string sharedFolderOrRecordUid, bool canEdit);

        /// <summary>
        /// Revokes Shared Folder or Record access from Secret Manager Application
        /// </summary>
        /// <param name="applicationId">Application ID</param>
        /// <param name="sharedFolderOrRecordUid">Shared Folder or Record UID</param>
        /// <returns>Secret Manager Application</returns>
        Task<SecretsManagerApplication> UnshareFromSecretManagerApplication(string applicationId,
            string sharedFolderOrRecordUid);

        /// <summary>
        /// Adds a client/device to Secret Manager Application
        /// </summary>
        /// <param name="applicationId">Application ID</param>
        /// <param name="unlockIp">Optional. If false the first call from the client locks IP. If true no IP locking</param>
        /// <param name="firstAccessExpireInMinutes">Optional. First access duration in minutes. Default: an hour (60). Maximum: a day (1440) </param>
        /// <param name="accessExpiresInMinutes">Optional. Access Expiration duration in minutes.</param>
        /// <param name="name">Optional. Client/Device name</param>
        /// <returns>Tuple: Client Device, Client Key</returns>
        Task<Tuple<SecretsManagerDevice, string>> AddSecretManagerClient(
            string applicationId, bool? unlockIp = null, int? firstAccessExpireInMinutes = null,
            int? accessExpiresInMinutes = null, string name = null, AppClientType? appClientType = null);

        /// <summary>
        /// Creates SecretsManager Configuration Storage
        /// </summary>
        /// <param name="oneTimeToken">One time token</param>
        /// <returns>Configuration Storage</returns>
        Task<ISecretManagerConfiguration> GetConfiguration(string oneTimeToken);

        /// <summary>
        /// Deletes a client/device from Secret Manager Application
        /// </summary>
        /// <param name="applicationId">Application ID</param>
        /// <param name="deviceId">Device ID or Name</param>
        /// <returns>Awaitable Task</returns>
        Task DeleteSecretManagerClient(string applicationId, string deviceId);
   }

    /// <summary>
    /// Shared-folder operations without loading the full vault. Intended for direct user access to the folder.
    /// Users and teams can be added or updated when you know the target id (email/username, team UID, or team name resolved via <see cref="SharedFolderSkipSyncDown.GetTeamUidFromNameAsync"/>).
    /// </summary>
    /// <seealso cref="SharedFolderSkipSyncDown"/>
    public interface ISharedFolderSkipSyncDown
    {
        /// <summary>
        /// Returns data for the shared folder with the given UID, or <c>null</c> if it is not available.
        /// </summary>
        /// <param name="auth">Authenticated session.</param>
        /// <param name="sharedFolderUid">Shared folder UID.</param>
        Task<GetSharedFoldersResponse> GetSharedFolderAsync(IAuthentication auth, string sharedFolderUid);

        /// <summary>
        /// Distinct record UIDs from <c>get_shared_folders</c> with <c>sfrecords</c>, or empty if the folder is unavailable or has no rows.
        /// would be used with <see cref="RecordSkipSyncDown.GetOwnedRecordsAsync"/> when decrypting with keys from <c>get_records_details</c>.
        /// </summary>
        /// <param name="auth">Authenticated session.</param>
        /// <param name="sharedFolderUid">Shared folder UID (base64url).</param>
        Task<IReadOnlyList<string>> GetRecordUidsFromSharedFolderAsync(IAuthentication auth, string sharedFolderUid);

        /// <summary>
        /// Map of record UID → decrypted AES key from <c>get_shared_folders</c> <c>records</c>: each <c>record_key</c> unwrapped with the shared folder key.
        /// Empty when the folder is unavailable or no keys could be derived. Used by <see cref="RecordSkipSyncDown.GetSharedFolderRecordsAsync"/>.
        /// </summary>
        /// <param name="auth">Authenticated session.</param>
        /// <param name="sharedFolderUid">Shared folder UID (base64url).</param>
        Task<IReadOnlyDictionary<string, byte[]>> GetRecordKeysFromSharedFolderAsync(IAuthentication auth,
            string sharedFolderUid);

        /// <summary>
        /// Adds a user to the folder or updates their permissions.
        /// </summary>
        /// <param name="auth">Authenticated session.</param>
        /// <param name="sharedFolderUid">Shared folder UID.</param>
        /// <param name="userId">User email or username.</param>
        /// <param name="options">Permission and expiration options.</param>
        Task PutUserToSharedFolderAsync(IAuthentication auth, string sharedFolderUid,
            string userId, IUserShareOptions options = null);

        /// <summary>
        /// Removes a user from the folder.
        /// </summary>
        /// <param name="auth">Authenticated session.</param>
        /// <param name="sharedFolderUid">Shared folder UID.</param>
        /// <param name="userId">User email or username.</param>
        Task RemoveUserFromSharedFolderAsync(IAuthentication auth, string sharedFolderUid,
            string userId);

        /// <summary>
        /// Adds a team to the folder or updates its permissions. Requires the team UID; loads team keys via <c>team_get_keys</c>.
        /// </summary>
        /// <param name="auth">Authenticated session.</param>
        /// <param name="sharedFolderUid">Shared folder UID.</param>
        /// <param name="teamUid">Team UID (base64url).</param>
        /// <param name="options">Permission and expiration options.</param>
        Task PutTeamToSharedFolderAsync(IAuthentication auth, string sharedFolderUid,
            string teamUid, IUserShareOptions options = null);

        /// <summary>
        /// Removes a team from the folder.
        /// </summary>
        /// <param name="auth">Authenticated session.</param>
        /// <param name="sharedFolderUid">Shared folder UID.</param>
        /// <param name="teamUid">Team UID (base64url).</param>
        Task RemoveTeamFromSharedFolderAsync(IAuthentication auth, string sharedFolderUid,
            string teamUid);

        /// <summary>
        /// Returns teams the user may share with, without loading the vault. Uses the <c>get_available_teams</c> API (same as <see cref="IVault.GetTeamsForShare"/>).
        /// </summary>
        /// <param name="auth">Authenticated session.</param>
        Task<IEnumerable<TeamInfo>> GetAvailableTeamsForShareAsync(IAuthentication auth);
    }

    /// <summary>
    /// Metadata entry returned by <see cref="IVault.GetKeeperNSFRecordDetails"/>.
    /// </summary>
    public class KeeperNSFRecordDetailEntry
    {
        public string RecordUid { get; set; }
        public string Title { get; set; }
        public string Type { get; set; }
        public int Version { get; set; }
        public long Revision { get; set; }
    }

    /// <summary>
    /// Result of <see cref="IVault.GetKeeperNSFRecordDetails"/>.
    /// </summary>
    public class KeeperNSFRecordDetailsResult
    {
        public List<KeeperNSFRecordDetailEntry> Data { get; } = new List<KeeperNSFRecordDetailEntry>();
        public List<string> ForbiddenRecords { get; } = new List<string>();
    }

    /// <summary>
    /// Result of a Keeper NSF removal request (preview and optional confirm).
    /// </summary>
    public class KeeperNSFRemoveResult
    {
        /// <summary>Preview response from the server.</summary>
        public Folder.V3.Remove.RemoveResponse PreviewResponse { get; set; }

        /// <summary>True when every removal chunk was confirmed on the server.</summary>
        public bool Confirmed { get; set; }

        /// <summary>Number of removal chunks that confirmed successfully.</summary>
        public int ConfirmedChunkCount { get; set; }

        /// <summary>Number of removal chunks that failed (preview or confirm).</summary>
        public int FailedChunkCount { get; set; }

        /// <summary>
        /// True when some chunks confirmed and others failed.
        /// Callers should treat this as a non-fatal aggregated result (do not assume all items were removed).
        /// Preview (dry-run) failures for folders throw; confirm/execute returns this flag instead of throwing.
        /// </summary>
        public bool PartialSuccess => ConfirmedChunkCount > 0 && FailedChunkCount > 0;

        /// <summary>Per-chunk failure messages when multi-chunk removal partially fails.</summary>
        public IList<string> ChunkErrors { get; set; } = new List<string>();

        /// <summary>Confirmation token expiration (epoch ms), when preview succeeded.</summary>
        public long? TokenExpiresAt { get; set; }

        /// <summary>
        /// Per-chunk confirmation tokens from a dry-run folder preview.
        /// One token per chunk, in preview order. Confirm must use the same removals list
        /// (same UIDs, operations, and order) so tokens still line up.
        /// </summary>
        public IList<byte[]> ChunkConfirmationTokens { get; set; } = new List<byte[]>();

        /// <summary>
        /// Fingerprint of the validated folder removals used for preview
        /// (order + UID + operation + chunk size). Confirm checks this and rejects mismatches.
        /// </summary>
        public string PreviewRemovalsFingerprint { get; set; }

        /// <summary>Folder count used when the preview fingerprint was built.</summary>
        public int PreviewItemCount { get; set; }

        /// <summary>Chunk size used for the preview (folders: 100).</summary>
        public int PreviewChunkSize { get; set; }
    }

    /// <summary>
    /// A single record or folder entry in the Keeper NSF trash.
    /// </summary>
    public class KeeperNSFTrashItem
    {
        /// <summary>Record or folder UID.</summary>
        public string Uid { get; set; }

        /// <summary>True when this entry is a folder; false when it is a record.</summary>
        public bool IsFolder { get; set; }

        /// <summary>Record or folder name, when it could be resolved.</summary>
        public string Title { get; set; }

        /// <summary>Record type (e.g. "login"), when known. Always empty for folders.</summary>
        public string RecordType { get; set; }

        /// <summary>Deletion timestamp (epoch ms).</summary>
        public long DateDeleted { get; set; }
    }

    /// <summary>
    /// Result of <see cref="IVault.GetKeeperNSFTrash"/>.
    /// </summary>
    public class KeeperNSFTrashListResult
    {
        /// <summary>Deleted and orphaned records currently in trash.</summary>
        public IReadOnlyList<KeeperNSFTrashItem> Records { get; set; } = new List<KeeperNSFTrashItem>();

        /// <summary>Deleted shared folders currently in trash.</summary>
        public IReadOnlyList<KeeperNSFTrashItem> Folders { get; set; } = new List<KeeperNSFTrashItem>();
    }

    /// <summary>
    /// Result of <see cref="IVault.GetKeeperNSFTrashItem"/>.
    /// </summary>
    public class KeeperNSFTrashGetResult
    {
        /// <summary>Record or folder UID.</summary>
        public string Uid { get; set; }

        /// <summary>True when this is a folder; false when it's a record.</summary>
        public bool IsFolder { get; set; }

        /// <summary>Record or folder name, when it could be read.</summary>
        public string Title { get; set; }

        /// <summary>Record type (e.g. "login"), when known. Always empty for folders.</summary>
        public string RecordType { get; set; }

        /// <summary>A short label describing where this item came from: "Record", "Share", or "Folder".</summary>
        public string Status { get; set; }

        /// <summary>Deletion timestamp (epoch ms).</summary>
        public long DateDeleted { get; set; }

        /// <summary>Decrypted record fields when a trashed record and its key are accessible.</summary>
        public KeeperNSFRecord Record { get; set; }
    }

    /// <summary>
    /// Result of <see cref="IVault.RestoreKeeperNSFTrash"/>.
    /// </summary>
    public class KeeperNSFTrashRestoreResult
    {
        /// <summary>True when at least one item was restored and no errors occurred.</summary>
        public bool Success { get; set; }

        /// <summary>UIDs of records that were successfully restored.</summary>
        public IReadOnlyList<string> RestoredRecordUids { get; set; } = new List<string>();

        /// <summary>UIDs of folders that were successfully restored.</summary>
        public IReadOnlyList<string> RestoredFolderUids { get; set; } = new List<string>();

        /// <summary>Per-item or request-level error messages.</summary>
        public IReadOnlyList<string> Errors { get; set; } = new List<string>();
    }

    /// <summary>
    /// Keeper NSF record removal operation (maps to Folder v3 remove API).
    /// </summary>
    public enum KeeperNSFRecordRemoveOperation
    {
        /// <summary>Remove from all folders and move to the owner's trash.</summary>
        OwnerTrash,
        /// <summary>Remove from the context folder and move to that folder's trash.</summary>
        FolderTrash,
        /// <summary>Remove the folder-record link only; record remains in other folders.</summary>
        Unlink,
    }

    /// <summary>
    /// Specifies a Keeper NSF record to remove.
    /// </summary>
    public class KeeperNSFRecordRemoval
    {
        /// <summary>Record UID.</summary>
        public string RecordUid { get; set; }

        /// <summary>Context folder UID (required for <see cref="KeeperNSFRecordRemoveOperation.Unlink"/>).</summary>
        public string FolderUid { get; set; }

        /// <summary>Removal operation.</summary>
        public KeeperNSFRecordRemoveOperation Operation { get; set; }
    }

    /// <summary>
    /// Keeper NSF folder removal operation (maps to Folder v3 remove API).
    /// Owner-trash (<c>FOLDER_MOVE_TO_OWNER_TRASH</c>) is not supported by the server yet.
    /// </summary>
    public enum KeeperNSFFolderRemoveOperation
    {
        /// <summary>Move folder to parent's trash (recoverable).</summary>
        FolderTrash,
        /// <summary>Permanent cascade delete (irreversible).</summary>
        DeletePermanent,
    }

    /// <summary>
    /// Specifies a Keeper NSF folder to remove.
    /// </summary>
    public class KeeperNSFFolderRemoval
    {
        /// <summary>Folder UID.</summary>
        public string FolderUid { get; set; }

        /// <summary>Removal operation.</summary>
        public KeeperNSFFolderRemoveOperation Operation { get; set; }
    }

    /// <summary>
    /// Payload for creating a Keeper NSF folder in a batch request.
    /// </summary>
    public class KeeperNSFFolderCreateRequest
    {
        /// <summary>Folder name (required; stored in encrypted FolderData.Data).</summary>
        public string Name { get; set; }

        /// <summary>Optional parent folder UID. Null creates at Keeper NSF root.</summary>
        public string ParentFolderUid { get; set; }

        /// <summary>Optional folder color.</summary>
        public string Color { get; set; }

        /// <summary>Whether to inherit permissions from the parent. Default is true.</summary>
        public bool InheritPermissions { get; set; } = true;
    }

    /// <summary>
    /// Result of creating a Keeper NSF folder in a batch request.
    /// </summary>
    public class KeeperNSFFolderCreateResult
    {
        /// <summary>Assigned folder UID on success (client-generated UID used in the request).</summary>
        public string FolderUid { get; set; }

        /// <summary>Folder name from the request.</summary>
        public string Name { get; set; }

        /// <summary>Parent folder UID from the request (when set).</summary>
        public string ParentFolderUid { get; set; }

        /// <summary>Server status code.</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>True when the folder was created successfully.</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Payload for updating a Keeper NSF folder in a batch request.
    /// Null name/color/inherit leave existing values unchanged.
    /// </summary>
    public class KeeperNSFFolderUpdateRequest
    {
        /// <summary>Folder UID (or resolvable name) to update.</summary>
        public string FolderUid { get; set; }

        /// <summary>New folder name (null to keep existing).</summary>
        public string Name { get; set; }

        /// <summary>New folder color, or "none" to clear (null to keep existing).</summary>
        public string Color { get; set; }

        /// <summary>
        /// When set to <c>false</c>, disables inheriting parent permissions.
        /// Setting <c>true</c> is not supported on update (same as single-folder update).
        /// Null leaves the existing value unchanged.
        /// </summary>
        public bool? InheritPermissions { get; set; }
    }

    /// <summary>
    /// Result of updating a Keeper NSF folder in a batch request.
    /// </summary>
    public class KeeperNSFFolderUpdateResult
    {
        /// <summary>Resolved folder UID from the request.</summary>
        public string FolderUid { get; set; }

        /// <summary>Folder name after preparing the update (when available).</summary>
        public string Name { get; set; }

        /// <summary>Server status code.</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>True when the folder was updated successfully.</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Payload for granting Keeper NSF folder access in a batch request.
    /// </summary>
    public class KeeperNSFFolderAccessGrantRequest
    {
        /// <summary>Folder UID to share.</summary>
        public string FolderUid { get; set; }

        /// <summary>User email, team name, or team UID.</summary>
        public string Accessor { get; set; }

        /// <summary>Access role: viewer, share-manager, content-manager, content-share-manager, full-manager. Default is viewer.</summary>
        public string Role { get; set; } = "viewer";

        /// <summary>
        /// When set, forces recipient classification as team (<c>true</c>) or user (<c>false</c>).
        /// When null, the accessor is auto-classified.
        /// </summary>
        public bool? AsTeam { get; set; }

        /// <summary>Optional share options such as expiration.</summary>
        public SharedFolderUserOptions Options { get; set; }
    }

    /// <summary>
    /// Payload for updating existing Keeper NSF folder access in a batch request.
    /// </summary>
    public class KeeperNSFFolderAccessUpdateRequest
    {
        /// <summary>Folder UID whose access to update.</summary>
        public string FolderUid { get; set; }

        /// <summary>User email, team name, or team UID that already has access.</summary>
        public string Accessor { get; set; }

        /// <summary>
        /// New access role (required unless <see cref="Options"/> supplies an expiration change).
        /// When omitted for inherited access, the inherited role is preserved while access becomes explicit.
        /// </summary>
        public string Role { get; set; }

        /// <summary>
        /// When set, forces recipient classification as team (<c>true</c>) or user (<c>false</c>).
        /// When null, the accessor is auto-classified.
        /// </summary>
        public bool? AsTeam { get; set; }

        /// <summary>Optional share options such as expiration.</summary>
        public SharedFolderUserOptions Options { get; set; }
    }

    /// <summary>
    /// Payload for revoking Keeper NSF folder access in a batch request.
    /// </summary>
    public class KeeperNSFFolderAccessRevokeRequest
    {
        /// <summary>Folder UID to revoke access from.</summary>
        public string FolderUid { get; set; }

        /// <summary>User email, team name, or team UID to revoke.</summary>
        public string Accessor { get; set; }

        /// <summary>
        /// When set, forces recipient classification as team (<c>true</c>) or user (<c>false</c>).
        /// When null, the accessor is auto-classified.
        /// </summary>
        public bool? AsTeam { get; set; }
    }

    /// <summary>
    /// Result of a Keeper NSF folder access grant, update, or revoke in a batch request.
    /// </summary>
    public class KeeperNSFFolderAccessResult
    {
        /// <summary>Folder UID from the request.</summary>
        public string FolderUid { get; set; }

        /// <summary>Accessor (email / team name or UID) from the request.</summary>
        public string Accessor { get; set; }

        /// <summary>Resolved access type: <c>user</c> or <c>team</c> when known.</summary>
        public string AccessType { get; set; }

        /// <summary>Role from the request (grant/update).</summary>
        public string Role { get; set; }

        /// <summary>
        /// Server or client status code. Client-side statuses include <c>missing_key</c>,
        /// <c>invalid_key</c>, <c>team_key_error</c>, <c>user_not_found</c>, and <c>lookup_failed</c>.
        /// A repeated revoke of inherited access reports successful <c>already_denied</c> without
        /// sending another access update.
        /// </summary>
        public string Status { get; set; }

        /// <summary>Server or client message.</summary>
        public string Message { get; set; }

        /// <summary>True when the access change succeeded.</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Payload for linking a Keeper NSF record into a folder in a batch request.
    /// </summary>
    public class KeeperNSFFolderRecordLinkRequest
    {
        /// <summary>Destination folder UID (or resolvable name; empty/"/" for NSF root).</summary>
        public string FolderUid { get; set; }

        /// <summary>Record UID (or resolvable title) to link.</summary>
        public string RecordUid { get; set; }
    }

    /// <summary>
    /// Payload for unlinking a Keeper NSF record from a folder in a batch request.
    /// </summary>
    public class KeeperNSFFolderRecordUnlinkRequest
    {
        /// <summary>Folder UID to unlink from (or resolvable name; empty/"/" for NSF root).</summary>
        public string FolderUid { get; set; }

        /// <summary>Record UID to unlink.</summary>
        public string RecordUid { get; set; }
    }

    /// <summary>
    /// Result of a Keeper NSF folder-record link or unlink in a batch request.
    /// </summary>
    public class KeeperNSFFolderRecordResult
    {
        /// <summary>Resolved folder UID from the request.</summary>
        public string FolderUid { get; set; }

        /// <summary>Resolved record UID from the request.</summary>
        public string RecordUid { get; set; }

        /// <summary>Server or client status code.</summary>
        public string Status { get; set; }

        /// <summary>Server or client message.</summary>
        public string Message { get; set; }

        /// <summary>True when the operation succeeded.</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Payload for creating a Keeper NSF record in a batch request.
    /// </summary>
    public class KeeperNSFRecordCreateRequest
    {
        /// <summary>Record title.</summary>
        public string Title { get; set; }

        /// <summary>Record type of the record. Default is "login".</summary>
        public string RecordType { get; set; } = "login";

        /// <summary>Optional folder UID. When null, the record is created at the vault root.</summary>
        public string FolderUid { get; set; }

        /// <summary>Optional notes.</summary>
        public string Notes { get; set; }

        /// <summary>Optional fields as key-value pairs.</summary>
        public IDictionary<string, object> Fields { get; set; }
    }

    /// <summary>
    /// Per-record outcome from a batch create (<see cref="IVault.CreateKeeperNSFRecords"/>).
    /// </summary>
    public class KeeperNSFRecordCreateResult
    {
        /// <summary>Assigned record UID on success.</summary>
        public string RecordUid { get; set; }

        /// <summary>Record title from the request.</summary>
        public string Title { get; set; }

        /// <summary>Server status code.</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>True when the record was created successfully.</summary>
        public bool Success { get; set; }
    }

    /// <summary>Per-record outcome from <see cref="IVault.ConvertClassicRecordsToKeeperNSF"/>.</summary>
    public class KeeperNSFRecordConversionResult
    {
        /// <summary>Classic record UID from the conversion request.</summary>
        public string RecordUid { get; internal set; }

        /// <summary>Protocol status, or a synthetic response status when the server outcome cannot be determined.</summary>
        public string Status { get; internal set; }

        /// <summary>Human-readable explanation of the conversion status.</summary>
        public string Message { get; internal set; }

        /// <summary>Whether the record was converted to the Keeper NSF permission model.</summary>
        public bool Success { get; internal set; }

        /// <summary>Whether this input was skipped before sending a conversion request.</summary>
        public bool Skipped { get; internal set; }

        /// <summary>
        /// Whether the response cannot establish success or failure. Refresh the vault and check the record's
        /// current permission model before retrying a permanent conversion.
        /// </summary>
        public bool OutcomeUncertain => ServerOutcomeUncertain;

        /// <summary>A vault refresh warning after the conversion response was received, if sync-down failed.</summary>
        public string RefreshWarning { get; internal set; }

        // A missing, duplicate, unspecified, or unrecognized response may conceal a completed conversion.
        // Refresh the vault before the caller relies on cached record state.
        internal bool ServerOutcomeUncertain { get; set; }
    }

    /// <summary>
    /// Payload for updating a Keeper NSF record in a batch request.
    /// Null title/type/notes/fields leave the existing values unchanged.
    /// Empty strings clear title/notes (and field values when supplied via <see cref="Fields"/>).
    /// </summary>
    public class KeeperNSFRecordUpdateRequest
    {
        /// <summary>Record UID to update.</summary>
        public string RecordUid { get; set; }

        /// <summary>New title (null to keep existing; empty string to clear).</summary>
        public string Title { get; set; }

        /// <summary>New record type (null to keep existing).</summary>
        public string RecordType { get; set; }

        /// <summary>New notes (null to keep existing; empty string to clear).</summary>
        public string Notes { get; set; }

        /// <summary>Fields to add or update (null to leave fields unchanged; empty string values clear).</summary>
        public IDictionary<string, object> Fields { get; set; }
    }

    /// <summary>
    /// Per-record outcome from a batch update (<see cref="IVault.UpdateKeeperNSFRecords"/>).
    /// </summary>
    public class KeeperNSFRecordUpdateResult
    {
        /// <summary>Record UID from the request.</summary>
        public string RecordUid { get; set; }

        /// <summary>Record title after preparing the update (when available).</summary>
        public string Title { get; set; }

        /// <summary>Server status code.</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>
        /// True when the record was updated successfully.
        /// </summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Payload for granting Keeper NSF record access in a batch share request.
    /// </summary>
    public class KeeperNSFRecordShareRequest
    {
        /// <summary>Record UID to share.</summary>
        public string RecordUid { get; set; }

        /// <summary>Email of the user to grant access.</summary>
        public string UserEmail { get; set; }

        /// <summary>Access role: viewer, share-manager, content-manager, content-share-manager, full-manager. Default is viewer.</summary>
        public string Role { get; set; } = "viewer";

        /// <summary>Optional share options such as expiration.</summary>
        public SharedFolderRecordOptions Options { get; set; }
    }

    /// <summary>
    /// Result of granting Keeper NSF record access in a batch share request.
    /// </summary>
    public class KeeperNSFRecordShareResult
    {
        /// <summary>Record UID from the request.</summary>
        public string RecordUid { get; set; }

        /// <summary>User email from the request.</summary>
        public string UserEmail { get; set; }

        /// <summary>Role that was requested.</summary>
        public string Role { get; set; }

        /// <summary>Server status code.</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>True when the share succeeded (including pending-accept).</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Payload for revoking Keeper NSF record access in a batch unshare request.
    /// </summary>
    public class KeeperNSFRecordUnshareRequest
    {
        /// <summary>Record UID to unshare.</summary>
        public string RecordUid { get; set; }

        /// <summary>Email of the user to revoke access from.</summary>
        public string UserEmail { get; set; }
    }

    /// <summary>
    /// Result of revoking Keeper NSF record access in a batch unshare request.
    /// </summary>
    public class KeeperNSFRecordUnshareResult
    {
        /// <summary>Record UID from the request.</summary>
        public string RecordUid { get; set; }

        /// <summary>User email from the request.</summary>
        public string UserEmail { get; set; }

        /// <summary>Server status code.</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>True when the unshare/revoke succeeded.</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Result of transferring Keeper NSF record ownership.
    /// </summary>
    public class KeeperNSFRecordTransferResult
    {
        /// <summary>Record UID.</summary>
        public string RecordUid { get; set; }

        /// <summary>New owner email.</summary>
        public string Username { get; set; }

        /// <summary>Server status code.</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>True when transfer succeeded.</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Payload for moving a Keeper NSF record between folders in a batch request.
    /// </summary>
    public class KeeperNSFRecordMoveRequest
    {
        /// <summary>Source folder UID.</summary>
        public string SourceFolderUid { get; set; }

        /// <summary>Target folder UID.</summary>
        public string TargetFolderUid { get; set; }

        /// <summary>Record UID to move.</summary>
        public string RecordUid { get; set; }
    }

    /// <summary>
    /// Result of moving a Keeper NSF record between folders.
    /// </summary>
    public class KeeperNSFRecordMoveResult
    {
        /// <summary>Source folder UID from the request.</summary>
        public string SourceFolderUid { get; set; }

        /// <summary>Target folder UID from the request.</summary>
        public string TargetFolderUid { get; set; }

        /// <summary>Record UID from the request.</summary>
        public string RecordUid { get; set; }

        /// <summary>Server status code (FolderModifyStatus).</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>Move-specific status (Moved, TargetAlreadyPresent, SourceNotFound, InvalidMove, CycleDetected).</summary>
        public string MoveResultStatus { get; set; }

        /// <summary>True when the record was moved successfully.</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Payload for moving a Keeper NSF folder to a new parent folder in a batch request.
    /// </summary>
    public class KeeperNSFFolderMoveRequest
    {
        /// <summary>Folder UID to move.</summary>
        public string FolderUid { get; set; }

        /// <summary>Target parent folder UID.</summary>
        public string TargetParentUid { get; set; }
    }

    /// <summary>
    /// Result of moving a Keeper NSF folder to a new parent folder.
    /// </summary>
    public class KeeperNSFFolderMoveResult
    {
        /// <summary>Folder UID from the request.</summary>
        public string FolderUid { get; set; }

        /// <summary>Target parent folder UID from the request.</summary>
        public string TargetParentUid { get; set; }

        /// <summary>Server status code (FolderModifyStatus).</summary>
        public string Status { get; set; }

        /// <summary>Server message.</summary>
        public string Message { get; set; }

        /// <summary>Move-specific status (Moved, TargetAlreadyPresent, SourceNotFound, InvalidMove, CycleDetected).</summary>
        public string MoveResultStatus { get; set; }

        /// <summary>True when the folder was moved successfully.</summary>
        public bool Success { get; set; }
    }

    /// <summary>
    /// Defines methods to manipulate Shared Folders.
    /// </summary>
    /// <seealso cref="VaultOnline"/>
    public interface IVaultSharedFolder
    {
        /// <summary>
        /// Adds (if needed) user or team to the shared folder and set user access permissions.
        /// </summary>
        /// <param name="sharedFolderUid">Shared Folder UID.</param>
        /// <param name="userId">User email or Team UID.</param>
        /// <param name="userType">Type of userId parameter.</param>
        /// <param name="options">Shared Folder User Permissions.</param>
        /// <returns>Awaitable task.</returns>
        /// <remarks>
        /// If <c>options</c>c> parameter is <c>null</c> then user gets default user permissions when added./>
        /// </remarks>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        /// <exception cref="NoActiveShareWithUserException" />
        /// <seealso cref="SharedFolderUserOptions"/>
        Task PutUserToSharedFolder(string sharedFolderUid, string userId, UserType userType,
            IUserShareOptions options = null);

        /// <summary>
        /// Removes user or team from shared folder.
        /// </summary>
        /// <param name="sharedFolderUid">Shared Folder UID.</param>
        /// <param name="userId">User email or Team UID.</param>
        /// <param name="userType">Type of userId parameter.</param>
        /// <returns>Awaitable task.</returns>
        /// <exception cref="Authentication.KeeperApiException"></exception>
        Task RemoveUserFromSharedFolder(string sharedFolderUid, string userId, UserType userType);

        /// <summary>
        /// Changes record permissions in shared folder.
        /// </summary>
        /// <param name="sharedFolderUid">Shared Folder UID.</param>
        /// <param name="recordUid">Record UID.</param>
        /// <param name="options">Record permissions.</param>
        /// <returns></returns>
        /// <remarks>
        /// This method does not add a record to shared folder.
        /// Use <see cref="IVault.CreateRecord"/> or <see cref="IVault.MoveRecords"/>.
        /// </remarks>
        /// <seealso cref="SharedFolderRecordOptions"/>
        Task ChangeRecordInSharedFolder(string sharedFolderUid, string recordUid, IRecordShareOptions options);
    }

    /// <summary>
    /// Defines properties of thumbnail upload task.
    /// </summary>
    public interface IThumbnailUploadTask
    {
        /// <summary>
        /// Thumbnail MIME type.
        /// </summary>
        string MimeType { get; }

        /// <summary>
        /// Thumbnail size in pixels.
        /// </summary>
        int Size { get; }

        /// <summary>
        /// Thumbnail read stream.
        /// </summary>
        Stream Stream { get; }
    }

    /// <summary>
    /// Defines properties of file upload task.
    /// </summary>
    public interface IAttachmentUploadTask
    {
        /// <summary>
        /// Attachment name.
        /// </summary>
        string Name { get; }

        /// <summary>
        /// Attachment title.
        /// </summary>
        string Title { get; }

        /// <summary>
        /// Attachment MIME type.
        /// </summary>
        string MimeType { get; }

        /// <summary>
        /// Attachment read stream.
        /// </summary>
        Stream Stream { get; }

        /// <summary>
        /// Thumbnail upload task. Optional.
        /// </summary>
        IThumbnailUploadTask Thumbnail { get; }
    }

    /// <summary>
    /// Defines methods to manipulate file attachments.
    /// </summary>
    public interface IVaultFileAttachment
    {
        /// <summary>
        /// Returns Record attachments
        /// </summary>
        /// <param name="record">Keeper record</param>
        /// <returns>List od attachments</returns>
        IEnumerable<IAttachment> RecordAttachments(KeeperRecord record);

        /// <summary>
        /// Downloads and decrypts file attachment.
        /// </summary>
        /// <param name="record">Keeper record.</param>
        /// <param name="attachment">Attachment name, title, or ID.</param>
        /// <param name="destination">Writable stream.</param>
        /// <returns>Awaitable task.</returns>
        Task DownloadAttachment(KeeperRecord record, string attachment, Stream destination);

        /// <summary>
        /// Encrypts and uploads file attachment.
        /// </summary>
        /// <param name="record">Keeper record</param>
        /// <param name="uploadTask">Upload task</param>
        /// <returns>Awaitable task.</returns>
        Task UploadAttachment(KeeperRecord record, IAttachmentUploadTask uploadTask);

        /// <summary>
        /// Deletes file attachment.
        /// </summary>
        /// <param name="record">Keeper record.</param>
        /// <param name="attachmentId">Attachment ID</param>
        /// <returns>Awaitable task.</returns>
        Task<bool> DeleteAttachment(KeeperRecord record, string attachmentId);
    }

    /// <summary>
    /// The exception that is thrown by the Vault module.
    /// </summary>
    public class VaultException : Exception
    {
        /// <exclude/>
        public VaultException(string message) : base(message)
        {
        }
    }

    /// <summary>
    /// Base type for exceptions thrown when an identifier (name/title) matches more than one object,
    /// instead of silently resolving to the first match.
    /// </summary>
    public abstract class AmbiguousIdentifierException : VaultException
    {
        /// <summary>The ambiguous identifier that was searched for.</summary>
        public string Identifier { get; }

        /// <exclude/>
        protected AmbiguousIdentifierException(string identifier, string message) : base(message)
        {
            Identifier = identifier;
        }

        /// <exclude/>
        protected static string BuildMessage(
            string kind, string identifier, string uidLabel, IEnumerable<(string Uid, string Name)> matches)
        {
            var list = matches.ToList();
            var details = string.Join(Environment.NewLine, list.Select(m => $"  UID: {m.Uid}, Name: {m.Name}"));
            return $"There are {list.Count} {kind} with name \"{identifier}\". Use {uidLabel} to specify the correct one:{Environment.NewLine}{details}";
        }
    }

    /// <summary>
    /// Thrown when a folder identifier (name) matches more than one folder - classic or Nested Shared Folder.
    /// </summary>
    /// <remarks>
    /// Raised instead of silently resolving to the first match, e.g. by
    /// <see cref="VaultOnline.ResolveKeeperNSFFolderStrict"/> for Nested Shared Folders.
    /// </remarks>
    public class AmbiguousFolderException : AmbiguousIdentifierException
    {
        /// <summary>All folders whose name matched <see cref="AmbiguousIdentifierException.Identifier"/>.</summary>
        public IReadOnlyList<FolderNode> Matches { get; }

        /// <exclude/>
        public AmbiguousFolderException(string identifier, IReadOnlyList<FolderNode> matches, string kind = "folders")
            : base(identifier, BuildMessage(kind, identifier, "Folder UID", matches.Select(m => (m.FolderUid, m.Name))))
        {
            Matches = matches;
        }
    }

    /// <summary>
    /// Thrown when a classic shared folder identifier (name) matches more than one shared folder.
    /// </summary>
    public class AmbiguousSharedFolderException : AmbiguousIdentifierException
    {
        /// <summary>All shared folders whose name matched <see cref="AmbiguousIdentifierException.Identifier"/>.</summary>
        public IReadOnlyList<SharedFolder> Matches { get; }

        /// <exclude/>
        public AmbiguousSharedFolderException(string identifier, IReadOnlyList<SharedFolder> matches)
            : base(identifier, BuildMessage("shared folders", identifier, "Shared Folder UID", matches.Select(m => (m.Uid, m.Name))))
        {
            Matches = matches;
        }
    }

    /// <summary>
    /// Thrown when a Nested Shared Folder record identifier (title) matches more than one record.
    /// </summary>
    /// <remarks>
    /// Raised by the "Strict" NSF record resolvers (e.g. <see cref="VaultOnline.ResolveKeeperNSFRecordStrict"/>)
    /// instead of silently resolving to the first match.
    /// </remarks>
    public class AmbiguousNsfRecordException : AmbiguousIdentifierException
    {
        /// <summary>All Nested Shared Folder records whose title matched <see cref="AmbiguousIdentifierException.Identifier"/>.</summary>
        public IReadOnlyList<KeeperNSFRecord> Matches { get; }

        /// <exclude/>
        public AmbiguousNsfRecordException(string identifier, IReadOnlyList<KeeperNSFRecord> matches)
            : base(identifier, BuildMessage("Nested Shared Folder records", identifier, "Record UID", matches.Select(m => (m.RecordUid, m.Title))))
        {
            Matches = matches;
        }
    }

    /// <summary>
    /// Result of <see cref="IVault.TryUpdateRecord"/>.
    /// </summary>
    public sealed class TryUpdateRecordResult
    {
        /// <exclude/>
        public TryUpdateRecordResult(bool success, KeeperRecord record, string reason)
        {
            Success = success;
            Record = record;
            Reason = reason;
        }

        /// <summary><c>true</c> when the record was updated successfully.</summary>
        public bool Success { get; }

        /// <summary>Updated record when <see cref="Success"/> is <c>true</c>.</summary>
        public KeeperRecord Record { get; }

        /// <summary>Error reason when <see cref="Success"/> is <c>false</c>.</summary>
        public string Reason { get; }
    }

    /// <summary>
    /// Result of <see cref="IVault.TryUpdateKeeperNSFRecord"/>.
    /// </summary>
    public sealed class TryUpdateKeeperNSFRecordResult
    {
        /// <exclude/>
        public TryUpdateKeeperNSFRecordResult(bool success, string recordUid, string reason)
        {
            Success = success;
            RecordUid = recordUid;
            Reason = reason;
        }

        /// <summary><c>true</c> when the record was updated successfully.</summary>
        public bool Success { get; }

        /// <summary>Updated record UID when <see cref="Success"/> is <c>true</c>.</summary>
        public string RecordUid { get; }

        /// <summary>Error reason when <see cref="Success"/> is <c>false</c>.</summary>
        public string Reason { get; }
    }

    /// <summary>
    /// Result of <see cref="RecordSkipSyncDown.GetOwnedRecordsAsync"/> or <see cref="RecordSkipSyncDown.GetSharedFolderRecordsAsync"/> (both call <c>vault/get_records_details</c>).
    /// </summary>
    public sealed class RecordDetailsSkipSyncResult
    {
        /// <exclude/>
        public RecordDetailsSkipSyncResult(
            IReadOnlyList<KeeperRecord> records,
            IReadOnlyList<string> noPermissionRecordUids,
            IReadOnlyList<string> failedRecordUids,
            IReadOnlyList<string> invalidRecordUids = null)
        {
            Records = records ?? Array.Empty<KeeperRecord>();
            NoPermissionRecordUids = noPermissionRecordUids ?? Array.Empty<string>();
            FailedRecordUids = failedRecordUids ?? Array.Empty<string>();
            InvalidRecordUids = invalidRecordUids ?? Array.Empty<string>();
        }

        /// <summary>Decrypted records (from <c>recordDataWithAccessInfo</c>).</summary>
        public IReadOnlyList<KeeperRecord> Records { get; }

        /// <summary>UIDs from <c>noPermissionRecordUid</c> in the response.</summary>
        public IReadOnlyList<string> NoPermissionRecordUids { get; }

        /// <summary>
        /// UIDs from returned rows that could not be decrypted or loaded.
        /// For <see cref="RecordSkipSyncDown.GetOwnedRecordsAsync"/>, includes unsupported <c>recordKeyType</c> or bad <see cref="RecordData"/> keys.
        /// For <see cref="RecordSkipSyncDown.GetSharedFolderRecordsAsync(IAuthentication, string, RecordDetailsInclude)"/> and the subset overload, includes UIDs missing from the shared-folder key map or ciphertext load failures.
        /// </summary>
        public IReadOnlyList<string> FailedRecordUids { get; }

        /// <summary>
        /// Caller-supplied UID strings that could not be decoded to binary record UIDs and were omitted from the request.
        /// </summary>
        public IReadOnlyList<string> InvalidRecordUids { get; }
    }

    /// <summary>
    /// Represents generic Keeper Record
    /// </summary>
    public abstract class KeeperRecord
    {
        /// <summary>
        /// Record UID.
        /// </summary>
        public string Uid { get; set; }

        /// <summary>
        /// Record version
        /// </summary>
        public int Version { get; set; }

        /// <summary>
        /// Record revision
        /// </summary>
        public long Revision { get; set; }

        /// <summary>
        /// Title.
        /// </summary>
        public string Title { get; set; }

        /// <summary>
        /// Last modification time.
        /// </summary>
        public DateTimeOffset ClientModified { get; internal set; }

        /// <summary>
        /// Is user Owner?
        /// </summary>
        public bool Owner { get; set; }

        /// <summary>
        /// Is record Shared?
        /// </summary>
        public bool Shared { get; set; }

        /// <summary>
        /// Record key.
        /// </summary>
        public byte[] RecordKey { get; set; }
    }

    /// <exclude />
    public interface ICustomField
    {
        string Type { get; }
        string Name { get; }
        string Value { get; set; }
    }

    /// <summary>
    /// Defines properties for typed record field
    /// </summary>
    public interface ITypedField : IRecordTypeField
    {
        /// <summary>
        /// Gets or sets the first field value
        /// </summary>
        object ObjectValue { get; set; }

        /// <summary>
        /// Gets default field value.
        /// </summary>
        /// <returns></returns>
        object AppendValue();

        /// <summary>
        /// Deletes value at index.
        /// </summary>
        /// <param name="index">Index</param>
        void DeleteValueAt(int index);

        /// <summary>
        /// Gets value at index
        /// </summary>
        /// <param name="index">Index</param>
        /// <returns></returns>
        object GetValueAt(int index);

        /// <summary>
        /// Sets value at index.
        /// </summary>
        /// <param name="index">Index</param>
        /// <param name="value">Value</param>
        void SetValueAt(int index, object value);

        /// <summary>
        /// Gets the number of values
        /// </summary>
        int Count { get; }

        /// <summary>
        /// Gets required flag
        /// </summary>
        bool Required { get; set; }
    }

    /// <summary>
    /// Represents a Typed Record 
    /// </summary>
    /// <seealso cref="ITypedField"/>
    public class TypedRecord : KeeperRecord
    {
        /// <summary>
        /// Record notes
        /// </summary>
        public string Notes { get; set; }

        /// <summary>
        /// Record type name.
        /// </summary>
        public string TypeName { get; set; }

        /// <exclude/>
        public TypedRecord(string typeName)
        {
            TypeName = typeName;
        }

        /// <summary>
        /// Record mandatory fields.
        /// </summary>
        public List<ITypedField> Fields { get; } = new();

        /// <summary>
        /// Record custom data.
        /// </summary>
        public List<ITypedField> Custom { get; } = new();

        internal Dictionary<string, byte[]> LinkedKeys;
    }

    internal interface IToRecordTypeDataField
    {
        RecordTypeDataFieldBase ToRecordTypeDataField();
    }

    /// <exclude />
    public class UnsupportedField : ITypedField, IToRecordTypeDataField
    {
        private readonly RecordTypeDataFieldBase _dataField;

        internal UnsupportedField(RecordTypeDataFieldBase dataField)
        {
            _dataField = dataField;
            Required = dataField.Required;
        }

        RecordTypeDataFieldBase IToRecordTypeDataField.ToRecordTypeDataField()
        {
            return _dataField;
        }

        object ITypedField.ObjectValue
        {
            get => null;
            set { }
        }

        object ITypedField.AppendValue()
        {
            return null;
        }

        object ITypedField.GetValueAt(int index)
        {
            return null;
        }

        void ITypedField.SetValueAt(int index, object value)
        {
        }

        void ITypedField.DeleteValueAt(int index)
        {
        }

        int ITypedField.Count => 0;

        string IRecordTypeField.FieldName => _dataField.Type;
        string IRecordTypeField.FieldLabel => _dataField.Label;

        public bool Required { get; set; }
    }

    /// <summary>
    /// Defines methods for typed field serialization
    /// </summary>
    public interface ISerializeTypedField
    {
        /// <summary>
        /// Imports the content of typed field from text
        /// </summary>
        /// <param name="text">external field representation</param>
        void ImportTypedField(string text);

        /// <summary>
        /// Exports typed field to text
        /// </summary>
        /// <returns>external field representation</returns>
        string ExportTypedField();
    }



    /// <summary>
    /// Represents a typed field.
    /// </summary>
    /// <typeparam name="T">Field Data Type</typeparam>
    public class TypedField<T> : ITypedField, IToRecordTypeDataField, ISerializeTypedField
    {
        internal TypedField(RecordTypeDataField<T> dataField)
        {
            FieldName = dataField.Type;
            FieldLabel = dataField.Label;
            if (dataField.Value != null)
            {
                Values.AddRange(dataField.Value);
            }
        }

        /// <exclude/>
        public TypedField() : this("")
        {
        }

        /// <exclude/>
        public TypedField(string fieldType, string fieldLabel = null)
        {
            FieldName = string.IsNullOrEmpty(fieldType) ? "text" : fieldType;
            FieldLabel = fieldLabel ?? "";
        }

        /// <summary>
        /// Field type name.
        /// </summary>
        public string FieldName { get; }

        /// <summary>
        /// Field Label.
        /// </summary>
        public string FieldLabel { get; set; }

        /// <summary>
        /// Field values.
        /// </summary>
        public List<T> Values { get; } = new();

        /// <inheritdoc />
        public bool Required { get; set; }

        public T AppendTypedValue()
        {
            switch (Values)
            {
                case List<string> ls:
                    ls.Add("");
                    break;
                case List<long> ll:
                    ll.Add(0);
                    break;
                case List<bool> lf:
                    lf.Add(false);
                    break;
                default:
                    Values.Add((T) Activator.CreateInstance(typeof(T)));
                    break;
            }

            return Values.Last();
        }

        /// <summary>
        /// Default field value.
        /// </summary>
        public T TypedValue
        {
            get
            {
                if (Values.Count == 0)
                {
                    return AppendTypedValue();
                }

                return Values[0];
            }
            set
            {
                if (Values.Count == 0)
                {
                    Values.Add(value);
                }
                else
                {
                    Values[0] = value;
                }
            }
        }

        /// <exclude />
        public object ObjectValue
        {
            get => TypedValue;
            set
            {
                if (value is T tv)
                {
                    TypedValue = tv;
                }
                else if (value is string sv)
                {
                    var o = (object) TypedValue;
                    if (o is IFieldTypeSerialize fts)
                    {
                        fts.SetValueAsString(sv);
                    }
                    else
                    {
                        if (o is long)
                        {
                            if (sv.All(char.IsDigit))
                            {
                                o = long.Parse(sv);
                            }
                            else if (FieldName == "date")
                            {
                                var dt = DateTimeOffset.Parse(sv);
                                o = dt.ToUnixTimeMilliseconds();
                            }
                        }
                        else if (o is bool)
                        {
                            o = new[] { "1", "on", "true" }.Any(y =>
                                string.Equals(y, sv, StringComparison.InvariantCultureIgnoreCase));
                        }

                        TypedValue = (T) o;
                    }
                }
                else if (value is IDictionary dv)
                {
                    var o = TypedValue;
                    if (o is IFieldTypeSerialize fts)
                    {
                        foreach (var key in dv.Keys)
                        {
                            if (key is not string skey)
                            {
                                continue;
                            }

                            var fv = dv[key];
                            string sfv;
                            if (fv is IDictionary nestedDict && fv is not string)
                            {
                                sfv = Encoding.UTF8.GetString(Utils.JsonUtils.DumpJson(nestedDict));
                            }
                            else
                            {
                                // Accept non-string primitives (e.g. JSON numbers from parsers).
                                sfv = fv?.ToString();
                            }

                            if (!string.IsNullOrEmpty(sfv))
                            {
                                fts.SetElementValue(skey, sfv);
                            }
                        }
                    }

                    TypedValue = o;
                }
                else
                {
                    TypedValue = (T) value;
                }
            }
        }

        /// <summary>
        /// Gets field value at index
        /// </summary>
        /// <param name="index">value index</param>
        /// <returns></returns>
        public object GetValueAt(int index)
        {
            if (index >= 0 && index < Values.Count)
            {
                return Values[index];
            }

            return default(T);
        }

        /// <summary>
        /// Deletes field value at index
        /// </summary>
        /// <param name="index">Value index</param>
        public void DeleteValueAt(int index)
        {
            if (index >= 0 && index < Values.Count)
            {
                Values.RemoveAt(index);
            }
        }

        /// <summary>
        /// Sets field value at index
        /// </summary>
        /// <param name="index">Value index</param>
        /// <param name="value">Value</param>
        public void SetValueAt(int index, object value)
        {
            if (index >= 0 && index < Values.Count)
            {
                if (value is T tv)
                {
                    Values[index] = tv;
                }
            }
        }

        /// <summary>
        /// Value Count
        /// </summary>
        public int Count => Values.Count;

        RecordTypeDataFieldBase IToRecordTypeDataField.ToRecordTypeDataField()
        {
            return new RecordTypeDataField<T>(this);
        }

        /// <summary>
        /// Appends a value.
        /// </summary>
        /// <returns>Default value</returns>
        object ITypedField.AppendValue()
        {
            return AppendTypedValue();
        }

        void ISerializeTypedField.ImportTypedField(string text)
        {
            Values.Clear();
            if (string.IsNullOrEmpty(text))
            {
                return;
            }

            switch (Values)
            {
                case List<string> ls:
                    ls.AddRange(text.Split('\n').Select(x => x.Replace("\\n", "\n").Trim()));
                    break;
                case List<long> ll:
                {
                    ll.AddRange(text.Split('\n').Select(x => x.Trim()).Select(x =>
                    {
                        if (x.All(char.IsDigit))
                        {
                            return long.Parse(x);
                        }
                        else if (FieldName == "date")
                        {
                            var dt = DateTimeOffset.Parse(x);
                            return dt.ToUnixTimeMilliseconds();
                        }

                        return 0;
                    }).Where(x => x > 0));
                }
                break;
                case List<bool> lb:
                    lb.AddRange(text.Split('\n').Select(x =>
                    {
                        return (new[] { "1", "on", "true" }).Any(y =>
                            string.Equals(y, "on", StringComparison.InvariantCultureIgnoreCase));
                    }));
                    break;

                default:
                    if (typeof(IFieldTypeSerialize).IsAssignableFrom(typeof(T)))
                    {
                        Values.AddRange(text.Split('\n').Select(x =>
                        {
                            var v = Activator.CreateInstance<T>();
                            ((IFieldTypeSerialize) v).SetValueAsString(x);
                            return v;
                        }));
                    }
                    else
                    {
                        throw new Exception($"Field type {typeof(T).Name} does not support serialization.");
                    }

                    break;
            }
        }

        string ISerializeTypedField.ExportTypedField()
        {
            if (Values.Count == 0)
            {
                return "";
            }

            switch (Values)
            {
                case List<string> ls:
                    return string.Join("\n",
                        ls.Where(x => !string.IsNullOrEmpty(x)).Select(x => x.Replace("\n", "\\n")));

                case List<long> ll:
                {
                    return string.Join("\n", ll.Where(x => x > 0).Select(x =>
                    {
                        if (FieldName == "date")
                        {
                            var dt = DateTimeOffsetExtensions.FromUnixTimeMilliseconds(x).Date;
                            return dt.ToString("yyyy-MM-dd");
                        }

                        return x.ToString();
                    }));
                }
                case List<bool> lb:
                    return string.Join("\n", lb.Select(x => x ? "1" : "0"));

                default:
                    if (typeof(IFieldTypeSerialize).IsAssignableFrom(typeof(T)))
                    {
                        return string.Join("\n",
                            Values.OfType<IFieldTypeSerialize>().Select(x => x.GetValueAsString())
                                .Where(x => !string.IsNullOrEmpty(x)));
                    }

                    Trace.WriteLine($"Field type {typeof(T).Name} does not support serialization.");
                    return null;
            }
        }
    }

    /// <summary>
    /// Represents a Legacy Keeper Record.
    /// </summary>
    public class PasswordRecord : KeeperRecord
    {
        /// <summary>
        /// Notes.
        /// </summary>
        public string Notes { get; set; }

        /// <summary>
        /// Login or Username.
        /// </summary>
        public string Login { get; set; }

        /// <summary>
        /// Password.
        /// </summary>
        public string Password { get; set; }

        /// <summary>
        /// Web URL.
        /// </summary>
        public string Link { get; set; }

        /// <summary>
        /// TOTP URL.
        /// </summary>
        public string Totp { get; set; }

        /// <summary>
        /// A list of Custom Fields.
        /// </summary>
        public IList<CustomField> Custom { get; } = new List<CustomField>();

        /// <summary>
        /// A list of Attachments.
        /// </summary>
        public IList<AttachmentFile> Attachments { get; } = new List<AttachmentFile>();

        /// <summary>
        /// Gets a custom field.
        /// </summary>
        /// <param name="name">Custom field Name.</param>
        /// <returns>Returns custom field or <c>null</c> is it was not found.</returns>
        public ICustomField GetCustomField(string name)
        {
            return Custom.FirstOrDefault(x => string.Equals(name, x.Name, StringComparison.CurrentCultureIgnoreCase));
        }

        /// <summary>
        /// Deletes a custom field.
        /// </summary>
        /// <param name="name">Custom field Name.</param>
        /// <returns>Deleted custom field or <c>null</c> is it was not found.</returns>
        public ICustomField DeleteCustomField(string name)
        {
            var cf = Custom.FirstOrDefault(x => string.Equals(name, x.Name, StringComparison.CurrentCultureIgnoreCase));
            if (cf != null)
            {
                if (Custom.Remove(cf))
                {
                    return cf;
                }
            }

            return null;
        }

        /// <summary>
        /// Adds or Changes custom field.
        /// </summary>
        /// <param name="name">Name.</param>
        /// <param name="value">Value.</param>
        /// <returns>Added or modified custom field.</returns>
        public ICustomField SetCustomField(string name, string value)
        {
            var cf = Custom.FirstOrDefault(x => string.Equals(name, x.Name, StringComparison.CurrentCultureIgnoreCase));
            if (cf == null)
            {
                cf = new CustomField
                {
                    Name = name
                };
                Custom.Add(cf);
            }

            cf.Value = value ?? "";
            return cf;
        }
    }

    /// <summary>
    /// Represents a custom field.
    /// </summary>
    public class CustomField : ICustomField
    {
        /// <summary>
        /// Custom field name.
        /// </summary>
        public string Name { get; set; }

        /// <summary>
        /// Custom field value.
        /// </summary>
        public string Value { get; set; }

        /// <summary>
        /// Custom field type.
        /// </summary>
        public string Type { get; set; }
    }

    /// <summary>
    /// Represents an extra field.
    /// </summary>
    public class ExtraField
    {
        /// <summary>
        /// Extra field ID.
        /// </summary>
        public string Id { get; set; }

        /// <summary>
        /// Extra field type.
        /// </summary>
        public string FieldType { get; set; }

        /// <summary>
        /// Extra field title.
        /// </summary>
        public string FieldTitle { get; set; }

        /// <summary>
        /// Additional extra field values.
        /// </summary>
        public Dictionary<string, object> Custom { get; } = new();
    }

    /// <summary>
    /// Represents a thumbnail of attachment.
    /// </summary>
    /// <remarks>It usually is used for large image thumbnails.</remarks>
    public class AttachmentFileThumb
    {
        /// <summary>
        /// Thumbnail ID.
        /// </summary>
        public string Id { get; internal set; }

        /// <summary>
        /// Thumbnail MIME type.
        /// </summary>
        public string Type { get; internal set; }

        /// <summary>
        /// Thumbnail size. pixels.
        /// </summary>
        public int Size { get; internal set; }
    }

    /// <summary>
    /// Defines property for file attachment
    /// </summary>
    public interface IAttachment
    {
        /// <summary>
        /// Attachment ID.
        /// </summary>
        string Id { get; }

        /// <summary>
        /// Attachment name.
        /// </summary>
        /// <remarks>Usually it is an original file name.</remarks>
        string Name { get; }

        /// <summary>
        /// Attachment title.
        /// </summary>
        string Title { get; }

        /// <summary>
        /// Attachment MIME type.
        /// </summary>
        string MimeType { get; }

        /// <summary>
        /// Attachment size in bytes.
        /// </summary>
        long Size { get; }

        /// <summary>
        /// Last time modified.
        /// </summary>
        DateTimeOffset LastModified { get; }

        /// <summary>
        /// Attachment encryption key.
        /// </summary>
        byte[] AttachmentKey { get; }
    }

    /// <summary>
    /// Represents attachment file.
    /// </summary>
    public class AttachmentFile : IAttachment
    {
        /// <summary>
        /// Attachment ID.
        /// </summary>
        public string Id { get; set; }

        /// <summary>
        /// Attachment encryption key.
        /// </summary>
        public string Key { get; set; }

        /// <summary>
        /// Attachment name.
        /// </summary>
        /// <remarks>Usually it is an original file name.</remarks>
        public string Name { get; set; }

        /// <summary>
        /// Attachment title.
        /// </summary>
        public string Title { get; set; }

        /// <summary>
        /// Attachment MIME type.
        /// </summary>
        public string MimeType { get; set; }

        /// <summary>
        /// Attachment size in bytes.
        /// </summary>
        public long Size { get; set; }

        /// <summary>
        /// Last time modified.
        /// </summary>
        public DateTimeOffset LastModified { get; set; }

        /// <summary>
        /// A list of thumbnails.
        /// </summary>
        public AttachmentFileThumb[] Thumbnails { get; internal set; }

        byte[] IAttachment.AttachmentKey => string.IsNullOrEmpty(Key) ? null : Key.Base64UrlDecode();
    }

    /// <summary>
    /// Represents a Keeper File Record.
    /// </summary>
    public class FileRecord : KeeperRecord, IAttachment
    {
        /// <summary>
        /// File Name.
        /// </summary>
        public string Name { get; set; }

        /// <summary>
        /// File MIME type.
        /// </summary>
        public string MimeType { get; set; }

        /// <summary>
        /// File size in bytes.
        /// </summary>
        public long FileSize { get; set; }

        /// <summary>
        /// File size in bytes.
        /// </summary>
        public long ThumbnailSize { get; set; }

        /// <summary>
        /// Last time modified.
        /// </summary>
        public DateTimeOffset LastModified { get; set; }

        /// <summary>
        /// On storage file size in bytes.
        /// </summary>
        public long? StorageFileSize { get; internal set; }

        /// <summary>
        /// On storage thumbnail size in bytes.
        /// </summary>
        public long? StorageThumbnailSize { get; internal set; }

        string IAttachment.Id => Uid;
        long IAttachment.Size => FileSize;
        byte[] IAttachment.AttachmentKey => RecordKey;
    }

    /// <summary>
    /// Represents a Keeper Secret Manager Application Record.
    /// </summary>
    public class ApplicationRecord : KeeperRecord
    {
        /// <summary>
        /// Application Type.
        /// </summary>
        public string Type { get; set; }
    }

    /// <exclude/>
    public class SecretsManagerDevice
    {
        public string Name { get; internal set; }
        public string DeviceId { get; internal set; }
        public DateTimeOffset CreatedOn { get; internal set; }
        public DateTimeOffset? FirstAccess { get; internal set; }
        public DateTimeOffset? LastAccess { get; internal set; }
        public byte[] PublicKey { get; internal set; }
        public bool LockIp { get; internal set; }
        public string IpAddress { get; internal set; }
        public DateTimeOffset? FirstAccessExpireOn { get; internal set; }
        public DateTimeOffset? AccessExpireOn { get; internal set; }
    }

    /// <exclude/>
    public enum SecretManagerSecretType
    {
        Record = 0,
        Folder = 1,
    }

    /// <exclude/>
    public class SecretManagerShare
    {
        public string SecretUid { get; internal set; }
        public SecretManagerSecretType SecretType { get; internal set; }
        public bool Editable { get; internal set; }
        public DateTimeOffset CreatedOn { get; internal set; }
    }

    /// <exclude/>
    public class SecretsManagerApplication : ApplicationRecord
    {
        public SecretsManagerDevice[] Devices { get; internal set; }
        public SecretManagerShare[] Shares { get; internal set; }
        public bool IsExternalShare { get; internal set; }
    }

    /// <summary>
    /// Represents record permissions for user.
    /// </summary>
    public class UserRecordPermissions
    {
        /// <summary>
        /// Keeper username.
        /// </summary>
        public string Username { get; internal set; }

        /// <summary>
        /// Flag indicating if the user has share permissions.
        /// </summary>
        public bool CanShare { get; internal set; }

        /// <summary>
        /// Flag indicating if the user has rights to edit the record
        /// </summary>
        public bool CanEdit { get; internal set; }

        /// <summary>
        /// Flag indicating if the user is record owner.
        /// </summary>
        public bool Owner { get; internal set; }

        /// <summary>
        /// Flag indicating if the user has pending invitation.
        /// </summary>
        public bool AwaitingApproval { get; internal set; }

        /// <summary>
        /// Share expiration time.
        /// </summary>
        public DateTimeOffset? Expiration { get; internal set; }
    }

    /// <summary>
    /// Represents record permissions in shared folder.
    /// </summary>
    public class SharedFolderRecordPermissions
    {
        /// <summary>
        /// Shared Folder UID.
        /// </summary>
        public string SharedFolderUid { get; internal set; }

        /// <summary>
        /// Flag indicating if the shared folder has share permissions.
        /// </summary>
        public bool CanShare { get; internal set; }

        /// <summary>
        /// Flag indicating if the shared folder has rights to edit the record
        /// </summary>
        public bool CanEdit { get; internal set; }

        /// <summary>
        /// Share expiration time.
        /// </summary>
        public DateTimeOffset? Expiration { get; internal set; }
    }

    /// <summary>
    /// Represent record sharing information
    /// </summary>
    public class RecordSharePermissions
    {
        /// <summary>
        /// Record UID
        /// </summary>
        public string RecordUid { get; internal set; }

        /// <summary>
        /// List of direct record share permissions
        /// </summary>
        public UserRecordPermissions[] UserPermissions { get; internal set; }

        /// <summary>
        /// List of shared folder permissions
        /// </summary>
        public SharedFolderRecordPermissions[] SharedFolderPermissions { get; internal set; }
    }

    /// <summary>
    /// Represent user list available for sharing
    /// </summary>
    public class ShareWithUsers
    {
        /// <summary>
        /// Array of users shared from
        /// </summary>
        public string[] SharesFrom { get; internal set; }

        /// <summary>
        /// Array of users shared to
        /// </summary>
        public string[] SharesWith { get; internal set; }

        /// <summary>
        /// Array of users in the enterprise
        /// </summary>
        public string[] GroupUsers { get; internal set; }
    }

    /// <summary>
    /// Specifies shared folder user type.
    /// </summary>
    public enum UserType
    {
        /// <summary>
        /// Regular user.
        /// </summary>
        User = 1,

        /// <summary>
        /// Enterprise Team.
        /// </summary>
        Team = 2
    }

    /// <summary>
    /// Represents shared folder user permissions.
    /// </summary>
    public class SharedFolderPermission
    {
        /// <summary>
        /// AccountUid or TeamUid.
        /// </summary>
        public string Uid { get; internal set; }

        /// <summary>
        /// Email or Team Name.
        /// </summary>
        public string Name { get; internal set; }

        /// <summary>
        /// The type of <see cref="Uid"/> property.
        /// </summary>
        public UserType UserType { get; internal set; }

        /// <summary>
        /// Can Manage Records?
        /// </summary>
        public bool ManageRecords { get; internal set; }

        /// <summary>
        /// Is the user the owner of the shared folder?
        /// </summary>
        public bool Owner { get; internal set; }

        /// <summary>
        /// Can Manage Users?
        /// </summary>
        public bool ManageUsers { get; internal set; }

        /// <summary>
        /// Share expiration time.
        /// </summary>
        public DateTimeOffset? Expiration { get; internal set; }
    }

    /// <summary>
    /// Represents shared folder record permissions.
    /// </summary>
    public class SharedFolderRecord
    {
        /// <summary>
        /// Record UID.
        /// </summary>
        public string RecordUid { get; internal set; }

        /// <summary>
        /// Can be re-shared?
        /// </summary>
        public bool CanShare { get; internal set; }

        /// <summary>
        /// Can be edited?
        /// </summary>
        public bool CanEdit { get; internal set; }

        /// <summary>
        /// Share expiration time.
        /// </summary>
        public DateTimeOffset? Expiration { get; internal set; }
    }

    /// <summary>
    /// Represents Shared Folder.
    /// </summary>
    public class SharedFolder
    {
        /// <summary>
        /// Shared folder UID.
        /// </summary>
        public string Uid { get; set; }

        /// <summary>
        /// Shared folder name.
        /// </summary>
        public string Name { get; set; }

        /// <summary>
        /// Default manage records permission.
        /// </summary>
        public bool DefaultManageRecords { get; set; }

        /// <summary>
        /// Default manage users permission.
        /// </summary>
        public bool DefaultManageUsers { get; set; }

        /// <summary>
        /// Default record can be re-shared permission.
        /// </summary>
        public bool DefaultCanEdit { get; set; }

        /// <summary>
        /// Default record can be edited permission.
        /// </summary>
        public bool DefaultCanShare { get; set; }

        /// <summary>
        /// A list of user permissions.
        /// </summary>
        public List<SharedFolderPermission> UsersPermissions { get; } = new();

        /// <summary>
        /// A list of record permissions.
        /// </summary>
        public List<SharedFolderRecord> RecordPermissions { get; } = new();

        /// <summary>
        /// Shared Folder key.
        /// </summary>
        public byte[] SharedFolderKey { get; set; }
    }

    /// <summary>
    /// Team member details returned.
    /// </summary>
    public class TeamMemberInfo
    {
        /// <summary>
        /// Enterprise user ID.
        /// </summary>
        public long EnterpriseUserId { get; set; }

        /// <summary>
        /// Team member email.
        /// </summary>
        public string Email { get; set; }

        /// <summary>
        /// Enterprise username in plain text.
        /// </summary>
        public string EnterpriseUsername { get; set; }

        /// <summary>
        /// Whether the user is a share admin.
        /// </summary>
        public bool IsShareAdmin { get; set; }
    }

    /// <summary>
    /// Represents basic team properties.
    /// </summary>
    public class TeamInfo
    {
        /// <summary>
        /// Team UID.
        /// </summary>
        public string TeamUid { get; set; }

        /// <summary>
        /// Team Name.
        /// </summary>
        public string Name { get; set; }
    }

    /// <summary>
    /// Represents team properties that user is member of.
    /// </summary>
    public class Team : TeamInfo
    {
        /// <summary>
        /// Team restricts record edit.
        /// </summary>
        public bool RestrictEdit { get; set; }

        /// <summary>
        /// Team restricts record re-share.
        /// </summary>
        public bool RestrictShare { get; set; }

        /// <summary>
        /// Team restricts record view.
        /// </summary>
        public bool RestrictView { get; set; }

        /// <summary>
        /// Team key.
        /// </summary>
        public byte[] TeamKey { get; set; }

        /// <summary>
        /// Team RSA private key.
        /// </summary>
        public RsaPrivateKey TeamRsaPrivateKey { get; internal set; }

        /// <summary>
        /// Team EC private key.
        /// </summary>
        public EcPrivateKey TeamEcPrivateKey { get; internal set; }
    }
  
    /// <summary>
    /// Represents BreachWatch scan result info for a record.
    /// </summary>
    public class BreachWatchInfo
    {
        /// <summary>
        /// The UID of the record.
        /// </summary>
        public string RecordUid { get; set; }

        /// <summary>
        /// The current BreachWatch status.
        /// </summary>
        public Tokens.BWStatus Status { get; set; }

        /// <summary>
        /// The number of resolved issues.
        /// </summary>
        public ulong Resolved { get; set; }

        /// <summary>
        /// The total number of issues detected.
        /// </summary>
        public int Total { get; set; }
    }

    /// <summary>
    /// Specifies folder types.
    /// </summary>
    public enum FolderType
    {
        /// <summary>
        /// User folder.
        /// </summary>
        UserFolder,

        /// <summary>
        /// Shared folder.
        /// </summary>
        SharedFolder,

        /// <summary>
        /// Subfolder of shared folder.
        /// </summary>
        /// <remarks><see cref="SharedFolderFolder"/> inherits user and record permissions from the parent shared folder.</remarks>
        SharedFolderFolder
    }

    /// <summary>
    /// Represents folder.
    /// </summary>
    public class FolderNode
    {
        /// <summary>
        /// Folder UID.
        /// </summary>
        public string FolderUid { get; internal set; }

        /// <summary>
        /// Parent folder UID.
        /// </summary>
        public string ParentUid { get; internal set; }

        /// <summary>
        /// Shared Folder UID. 
        /// </summary>
        /// <remarks>Populated for <c>SharedFolderFolder</c> <see cref="FolderType"/></remarks>
        public string SharedFolderUid { get; internal set; }

        /// <summary>
        /// Folder type.
        /// </summary>
        public FolderType FolderType { get; internal set; } = FolderType.UserFolder;

        /// <summary>
        /// Folder name.
        /// </summary>
        public string Name { get; internal set; }

        /// <summary>
        /// A UID list of subfolders
        /// </summary>
        public IList<string> Subfolders { get; } = new List<string>();

        /// <summary>
        /// A UID list of records.
        /// </summary>
        public IList<string> Records { get; } = new List<string>();

        /// <summary>
        /// Folder key
        /// </summary>
        public byte[] FolderKey { get; internal set; }
    }

    /// <summary>
    /// Defines record access path properties.
    /// </summary>
    /// <remarks>
    /// Access to the record can be granted through:
    /// <list type="number">
    /// <item><description>Record is owned by user.</description></item>
    /// <item><description>Record is directly shared with user.</description></item>
    /// <item><description>Record is added to shared folder and user is a member of that shared folder.</description></item>
    /// <item><description>Record is added to shared folder and user is a member of team that is added that shared folder.</description></item>
    /// </list>
    /// </remarks>
    public interface IRecordAccessPath
    {
        /// <summary>
        /// Record UID.
        /// </summary>
        string RecordUid { get; }

        /// <summary>
        /// Shared Folder UID.
        /// </summary>
        string SharedFolderUid { get; set; }

        /// <summary>
        /// Team UID.
        /// </summary>
        string TeamUid { get; set; }
    }

    /// <summary>
    /// Defines shared folder access path properties.
    /// </summary>
    /// <remarks>
    /// Access to the shared folder can be granted through:
    /// <list type="number">
    /// <item><description>User is member of shared folder.</description></item>
    /// <item><description>User is member of team that is member of shared folder.</description></item>
    /// </list>
    /// </remarks>
    public interface ISharedFolderAccessPath
    {
        /// <summary>
        /// Shared Folder UID.
        /// </summary>
        string SharedFolderUid { get; set; }

        /// <summary>
        /// Team UID.
        /// </summary>
        string TeamUid { get; set; }
    }

    internal static class VaultTypeExtensions
    {
        private static readonly IDictionary<FolderType, string> FolderTypes = new Dictionary<FolderType, string>
        {
            { FolderType.UserFolder, "user_folder" },
            { FolderType.SharedFolder, "shared_folder" },
            { FolderType.SharedFolderFolder, "shared_folder_folder" },
        };

        public static string GetFolderTypeText(this FolderType folderType)
        {
            return FolderTypes[folderType];
        }
    }

    [DataContract]
    public class FolderData
    {
        [DataMember(Name = "name")] public string name;
    }
}
