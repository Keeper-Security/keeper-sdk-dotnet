using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Utils;
using Records;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AuthProto = Authentication;
using EnterpriseProto = Enterprise;

#if NETSTANDARD2_0_OR_GREATER
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
#endif

namespace KeeperSecurity.Vault
{
    public partial class VaultOnline : ISecretManager
    {
        /// <inheritdoc/>
        public async Task<SecretsManagerApplication> GetSecretManagerApplication(string recordUid, bool force = false)
        {
            if (!TryGetKeeperRecord(recordUid, out var r))
            {
                return null;
            }
            var ar = r as ApplicationRecord;
            if (ar == null)
            {
                return null;
            }

            if (!force && ar is SecretsManagerApplication ksma)
            {
                return ksma;
            }

            var applicationUid = ar.Uid.Base64UrlDecode();
            var request = new AuthProto.GetAppInfoRequest();
            request.AppRecordUid.Add(ByteString.CopyFrom(applicationUid));
            var response = await Auth.ExecuteAuthRest<AuthProto.GetAppInfoRequest, AuthProto.GetAppInfoResponse>(
                "vault/get_app_info", request).ConfigureAwait(false);
            var appInfo = response.AppInfo.FirstOrDefault(x => x.AppRecordUid.SequenceEqual(applicationUid));
            return appInfo == null ? null : CacheSecretManagerApplication(ar, appInfo);
        }

        internal async Task<IReadOnlyDictionary<string, SecretsManagerApplication>> GetSecretManagerApplicationsBatch(
            IReadOnlyList<ApplicationRecord> records)
        {
            var applications = new Dictionary<string, SecretsManagerApplication>(StringComparer.Ordinal);
            for (var offset = 0; offset < records.Count; offset += 100)
            {
                var batch = records.Skip(offset).Take(100).ToArray();
                var byUid = batch.ToDictionary(x => x.Uid, StringComparer.Ordinal);
                var request = new AuthProto.GetAppInfoRequest();
                foreach (var record in batch)
                    request.AppRecordUid.Add(ByteString.CopyFrom(record.Uid.Base64UrlDecode()));
                AuthProto.GetAppInfoResponse response;
                try
                {
                    response = await Auth.ExecuteAuthRest<AuthProto.GetAppInfoRequest, AuthProto.GetAppInfoResponse>(
                        "vault/get_app_info", request).ConfigureAwait(false);
                }
                catch (KeeperApiException) when (batch.Length > 1)
                {
                    // Isolate an inaccessible application without hiding the other
                    // applications returned by a successful request.
                    foreach (var record in batch)
                        foreach (var item in await GetSecretManagerApplicationsBatch(new[] { record }).ConfigureAwait(false))
                            applications[item.Key] = item.Value;
                    continue;
                }
                catch (KeeperApiException ex)
                {
                    Trace.TraceWarning($"KSM application {batch[0].Uid} could not be inspected: {ex.Message}");
                    continue;
                }
                foreach (var appInfo in response.AppInfo)
                {
                    var uid = appInfo.AppRecordUid.ToByteArray().Base64UrlEncode();
                    if (!byUid.TryGetValue(uid, out var ar)) continue;
                    var application = CacheSecretManagerApplication(ar, appInfo);
                    applications[uid] = application;
                }
                foreach (var missing in batch.Where(x => !applications.ContainsKey(x.Uid)))
                    Trace.TraceWarning($"KSM application {missing.Uid} returned no details and could not be inspected.");
            }
            return applications;
        }

        private SecretsManagerApplication CacheSecretManagerApplication(ApplicationRecord record, AuthProto.AppInfo appInfo)
        {
            var application = new SecretsManagerApplication
            {
                Uid = record.Uid,
                Revision = record.Revision,
                ClientModified = record.ClientModified,
                Title = record.Title,
                Type = record.Type,
                Version = record.Version,
                Owner = record.Owner,
                Shared = record.Shared,
                RecordKey = record.RecordKey,
                IsExternalShare = appInfo.IsExternalShare,
                Devices = appInfo.Clients.Select(x => new SecretsManagerDevice
                {
                    Name = x.Id,
                    DeviceId = x.ClientId.ToByteArray().Base64UrlEncode(),
                    CreatedOn = DateTimeOffsetExtensions.FromUnixTimeMilliseconds(x.CreatedOn),
                    FirstAccess = x.FirstAccess > 0 ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(x.FirstAccess) : (DateTimeOffset?)null,
                    LastAccess = x.LastAccess > 0 ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(x.LastAccess) : (DateTimeOffset?)null,
                    LockIp = x.LockIp,
                    IpAddress = x.IpAddress,
                    PublicKey = x.PublicKey.ToByteArray(),
                    FirstAccessExpireOn = x.FirstAccessExpireOn > 0 ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(x.FirstAccessExpireOn) : (DateTimeOffset?)null,
                    AccessExpireOn = x.AccessExpireOn > 0 ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(x.AccessExpireOn) : (DateTimeOffset?)null,
                }).ToArray(),
                Shares = appInfo.Shares.Select(x => new SecretManagerShare
                {
                    SecretUid = x.SecretUid.ToByteArray().Base64UrlEncode(),
                    SecretType = (SecretManagerSecretType)x.ShareType,
                    Editable = x.Editable,
                    CreatedOn = DateTimeOffsetExtensions.FromUnixTimeMilliseconds(x.CreatedOn)
                }).ToArray()
            };
            _keeperRecords.TryAdd(application.Uid, application);
            return application;
        }

        /// <inheritdoc/>
        public async Task<ApplicationRecord> CreateSecretManagerApplication(string title)
        {
            if (string.IsNullOrEmpty(title))
            {
                throw new KeeperInvalidParameter("CreateSecretManagerApplication", "title", "", "Application Title cannot be empty");
            }
            var data = new RecordApplicationData
            {
                Title = title,
                Type = "app"
            };
            var appUid = CryptoUtils.GenerateUid();
            var appKey = CryptoUtils.GenerateEncryptionKey();
            var dataBytes = JsonUtils.DumpJson(data);
            var rq = new ApplicationAddRequest
            {
                AppUid = ByteString.CopyFrom(appUid.Base64UrlDecode()),
                RecordKey = ByteString.CopyFrom(CryptoUtils.EncryptAesV2(appKey, Auth.AuthContext.DataKey)),
                Data = ByteString.CopyFrom(CryptoUtils.EncryptAesV2(dataBytes, appKey)),
                ClientModifiedTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            };
            await Auth.ExecuteAuthRest("vault/application_add", rq);
            await SyncDown();
            if (TryGetKeeperRecord(appUid, out var r))
            {
                return r as ApplicationRecord;
            }
            return null;
        }

        /// <inheritdoc/>
        public async Task<ApplicationRecord> UpdateSecretManagerApplication(string applicationId, string newTitle)
        {
            if (string.IsNullOrEmpty(newTitle))
            {
                throw new KeeperInvalidParameter("UpdateSecretManagerApplication", "newTitle", "", "New application title cannot be empty");
            }

            var application = KeeperRecords
            .OfType<ApplicationRecord>()
            .FirstOrDefault(x => x.Uid == applicationId);

            if (application == null)
            {
                var byName = KeeperRecords
                .OfType<ApplicationRecord>()
                .Where(x => string.Equals(x.Title, applicationId, StringComparison.InvariantCultureIgnoreCase))
                .ToList();

                if (byName.Count > 1)
                {
                    throw new KeeperInvalidParameter("UpdateSecretManagerApplication", "applicationId", applicationId,
                    $"More than one application found with the name \"{applicationId}\". Please use the UID instead.");
                }

                application = byName.FirstOrDefault();
            }

            if (application == null)
            {
                throw new KeeperInvalidParameter("UpdateSecretManagerApplication", "applicationId", applicationId, "Application not found");
            }

            var data = new RecordApplicationData
            {
                Title = newTitle,
                Type = application.Type
            };

            var dataBytes = JsonUtils.DumpJson(data);
            dataBytes = VaultExtensions.PadRecordData(dataBytes);
            var encryptedData = CryptoUtils.EncryptAesV2(dataBytes, application.RecordKey);

            var rq = new RecordsUpdateRequest
            {
                ClientTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
            };
            rq.Records.Add(new RecordUpdate
            {
                RecordUid = ByteString.CopyFrom(application.Uid.Base64UrlDecode()),
                ClientModifiedTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                Revision = application.Revision,
                Data = ByteString.CopyFrom(encryptedData),
            });

            var rs = await Auth.ExecuteAuthRest<RecordsUpdateRequest, RecordsModifyResponse>(
            "vault/records_update", rq);

            var recordUidBytes = application.Uid.Base64UrlDecode();
            var status = rs.Records.FirstOrDefault(x => x.RecordUid.ToByteArray().SequenceEqual(recordUidBytes));
            if (status != null && status.Status != RecordModifyResult.RsSuccess)
            {
                throw new KeeperApiException(status.Status.ToString(), status.Message);
            }

            await SyncDown();

            if (TryGetKeeperRecord(application.Uid, out var updated))
            {
                return updated as ApplicationRecord;
            }
            return null;
        }
        /// <inheritdoc/>
        public async Task DeleteSecretManagerApplication(string applicationId)
        {
            await this.DeleteVaultObjects(new[] { new RecordPath { RecordUid = applicationId } }, true);
        }

        private enum SecretManagerShareChannel
        {
            Classic,
            NsfRecord,
            NsfFolder,
        }

        private bool TryResolveClassicSharedFolderSecret(
            string input,
            out string resolvedUid,
            out byte[] secretKey)
        {
            resolvedUid = null;
            secretKey = null;
            if (!TryGetSharedFolder(input, out var sf) || sf.SharedFolderKey == null)
            {
                return false;
            }
            resolvedUid = sf.Uid;
            secretKey = sf.SharedFolderKey;
            return true;
        }

        private bool TryResolveClassicRecordSecret(
            string input,
            out string resolvedUid,
            out byte[] secretKey)
        {
            resolvedUid = null;
            secretKey = null;
            if (!TryGetKeeperRecord(input, out var classicRecord))
            {
                return false;
            }

            if (!(classicRecord is PasswordRecord || classicRecord is TypedRecord)
                || classicRecord.RecordKey == null)
            {
                return false;
            }

            resolvedUid = classicRecord.Uid;
            secretKey = classicRecord.RecordKey;
            return true;
        }

        private bool TryResolveNsfFolderSecret(
            string input,
            out string resolvedUid,
            out byte[] secretKey)
        {
            resolvedUid = null;
            secretKey = null;
            if (!TryResolveKeeperNSFFolder(input, out var nsfFolder) || nsfFolder == null
                || string.IsNullOrEmpty(nsfFolder.FolderUid))
            {
                return false;
            }
            resolvedUid = nsfFolder.FolderUid;
            secretKey = nsfFolder.FolderKey;
            return true;
        }

        private bool TryResolveNsfRecordSecret(
            string input,
            out string resolvedUid,
            out byte[] secretKey)
        {
            resolvedUid = null;
            secretKey = null;
            if (!TryResolveKeeperNSFRecord(input, out var nsfRecord) || nsfRecord == null
                || nsfRecord.RecordKey == null || string.IsNullOrEmpty(nsfRecord.RecordUid))
            {
                return false;
            }
            resolvedUid = nsfRecord.RecordUid;
            secretKey = nsfRecord.RecordKey;
            return true;
        }

        /// <summary>
        /// Classify a secret for KSM share operations.
        /// </summary>
        private bool TryClassifySecretManagerSecret(
            string secretUidOrName,
            string callerName,
            out SecretManagerShareChannel channel,
            out string resolvedUid,
            out byte[] secretKey,
            out AuthProto.ApplicationShareType shareType)
        {
            channel = SecretManagerShareChannel.Classic;
            resolvedUid = null;
            secretKey = null;
            shareType = AuthProto.ApplicationShareType.ShareTypeRecord;

            if (string.IsNullOrWhiteSpace(secretUidOrName))
            {
                throw new KeeperInvalidParameter(
                    callerName,
                    "sharedFolderOrRecordUid",
                    secretUidOrName ?? "",
                    "Shared folder or Record UID cannot be empty");
            }

            var input = secretUidOrName.Trim();

            if (TryResolveClassicSharedFolderSecret(input, out resolvedUid, out secretKey))
            {
                channel = SecretManagerShareChannel.Classic;
                shareType = AuthProto.ApplicationShareType.ShareTypeFolder;
                return true;
            }

            if (TryResolveClassicRecordSecret(input, out resolvedUid, out secretKey))
            {
                channel = SecretManagerShareChannel.Classic;
                shareType = AuthProto.ApplicationShareType.ShareTypeRecord;
                return true;
            }

            // Found a classic vault record that is not shareable as a KSM secret.
            if (TryGetKeeperRecord(input, out _))
            {
                return false;
            }

            if (TryResolveNsfFolderSecret(input, out resolvedUid, out secretKey))
            {
                channel = SecretManagerShareChannel.NsfFolder;
                shareType = AuthProto.ApplicationShareType.ShareTypeFolder;
                return true;
            }

            if (TryResolveNsfRecordSecret(input, out resolvedUid, out secretKey))
            {
                channel = SecretManagerShareChannel.NsfRecord;
                shareType = AuthProto.ApplicationShareType.ShareTypeRecord;
                return true;
            }

            return false;
        }

        private void ThrowIfSecretNotClassified(string callerName, string sharedFolderOrRecordUid)
        {
            if (TryGetKeeperRecord(sharedFolderOrRecordUid?.Trim(), out var record)
                && !(record is PasswordRecord || record is TypedRecord))
            {
                throw new KeeperInvalidParameter(
                    callerName,
                    "sharedFolderOrRecordUid",
                    sharedFolderOrRecordUid,
                    "Invalid record type");
            }

            throw new KeeperInvalidParameter(
                callerName,
                "sharedFolderOrRecordUid",
                sharedFolderOrRecordUid,
                "Shared folder or Record do not exist");
        }

        private async Task AddClassicAppShare(
            ApplicationRecord application, string resolvedUid, byte[] secretKey,
            AuthProto.ApplicationShareType shareType, bool editable)
        {
            var addRq = new AuthProto.AppShareAdd
            {
                SecretUid = ByteString.CopyFrom(resolvedUid.Base64UrlDecode()),
                ShareType = shareType,
                EncryptedSecretKey = ByteString.CopyFrom(CryptoUtils.EncryptAesV2(secretKey, application.RecordKey)),
                Editable = editable,
            };
            var rq = new AuthProto.AddAppSharesRequest
            {
                AppRecordUid = ByteString.CopyFrom(application.Uid.Base64UrlDecode())
            };
            rq.Shares.Add(addRq);
            await Auth.ExecuteAuthRest("vault/app_share_add", rq);
        }

        private async Task RemoveClassicAppShares(ApplicationRecord application, params string[] secretUids)
        {
            var rq = new AuthProto.RemoveAppSharesRequest
            {
                AppRecordUid = ByteString.CopyFrom(application.Uid.Base64UrlDecode())
            };
            foreach (var uid in secretUids)
            {
                if (string.IsNullOrEmpty(uid)) continue;
                var uidBytes = uid.Base64UrlDecode();
                if (uidBytes.Length > 0)
                {
                    rq.Shares.Add(ByteString.CopyFrom(uidBytes));
                }
            }
            if (rq.Shares.Count == 0)
            {
                return;
            }
            await Auth.ExecuteAuthRest("vault/app_share_remove", rq);
        }

        /// <inheritdoc/>
        public async Task<SecretsManagerApplication> ShareToSecretManagerApplication(string applicationId, string sharedFolderOrRecordUid, bool editable)
        {
            if (!TryGetKeeperRecord(applicationId, out var record))
            {
                throw new KeeperInvalidParameter("ShareToSecretManagerApplication", "applicationId", applicationId, "Application not found");
            }
            var application = record as ApplicationRecord;
            if (application == null)
            {
                throw new KeeperInvalidParameter("ShareToSecretManagerApplication", "applicationId", applicationId, "Application not found");
            }

            if (!TryClassifySecretManagerSecret(
                    sharedFolderOrRecordUid,
                    "ShareToSecretManagerApplication",
                    out var channel,
                    out var resolvedUid,
                    out var secretKey,
                    out var shareType))
            {
                ThrowIfSecretNotClassified("ShareToSecretManagerApplication", sharedFolderOrRecordUid);
            }

            switch (channel)
            {
                case SecretManagerShareChannel.NsfFolder:
                    await this.GrantKeeperNSFFolderToApplicationInternal(resolvedUid, application.Uid, editable);
                    break;
                case SecretManagerShareChannel.NsfRecord:
                    await this.GrantKeeperNSFRecordToApplicationInternal(resolvedUid, application.Uid, editable);
                    break;
                case SecretManagerShareChannel.Classic:
                    if (secretKey == null)
                    {
                        throw new KeeperInvalidParameter("ShareToSecretManagerApplication", "sharedFolderOrRecordUid", resolvedUid, "Secret key is not available");
                    }
                    await AddClassicAppShare(application, resolvedUid, secretKey, shareType, editable);
                    break;
                default:
                    throw new KeeperInvalidParameter(
                        "ShareToSecretManagerApplication",
                        "sharedFolderOrRecordUid",
                        sharedFolderOrRecordUid,
                        "Unsupported secret share channel");
            }

            await SyncDown();
            return await GetSecretManagerApplication(application.Uid, true);
        }

        /// <inheritdoc/>
        public async Task<SecretsManagerApplication> UpdateSecretManagerApplicationShare(string applicationId, string sharedFolderOrRecordUid, bool editable)
        {
            if (!TryGetKeeperRecord(applicationId, out var record))
            {
                throw new KeeperInvalidParameter("UpdateSecretManagerApplicationShare", "applicationId", applicationId, "Application not found");
            }
            var application = record as ApplicationRecord;
            if (application == null)
            {
                throw new KeeperInvalidParameter("UpdateSecretManagerApplicationShare", "applicationId", applicationId, "Application not found");
            }

            if (!TryClassifySecretManagerSecret(
                    sharedFolderOrRecordUid,
                    "UpdateSecretManagerApplicationShare",
                    out var channel,
                    out var resolvedUid,
                    out var secretKey,
                    out var shareType))
            {
                ThrowIfSecretNotClassified("UpdateSecretManagerApplicationShare", sharedFolderOrRecordUid);
            }

            switch (channel)
            {
                case SecretManagerShareChannel.NsfFolder:
                    await this.UpdateKeeperNSFFolderApplicationAccessInternal(resolvedUid, application.Uid, editable);
                    await SyncDown();
                    return await GetSecretManagerApplication(application.Uid, true);

                case SecretManagerShareChannel.NsfRecord:
                    await this.UpdateKeeperNSFRecordApplicationAccessInternal(resolvedUid, application.Uid, editable);
                    await SyncDown();
                    return await GetSecretManagerApplication(application.Uid, true);

                case SecretManagerShareChannel.Classic:
                    {
                        var app = await GetSecretManagerApplication(application.Uid, true);
                        var existing = app?.Shares?.FirstOrDefault(x => x.SecretUid == resolvedUid);
                        if (existing == null)
                        {
                            throw new KeeperInvalidParameter(
                                "UpdateSecretManagerApplicationShare",
                                "sharedFolderOrRecordUid",
                                resolvedUid,
                                "Secret is not currently shared with this application. Use ShareToSecretManagerApplication first.");
                        }
                        if (existing.Editable == editable)
                        {
                            return app;
                        }

                        if (secretKey == null)
                        {
                            throw new KeeperInvalidParameter("UpdateSecretManagerApplicationShare", "sharedFolderOrRecordUid", resolvedUid, "Secret key is not available");
                        }

                        await RemoveClassicAppShares(application, resolvedUid);
                        await AddClassicAppShare(application, resolvedUid, secretKey, shareType, editable);
                        return await GetSecretManagerApplication(application.Uid, true);
                    }

                default:
                    throw new KeeperInvalidParameter(
                        "UpdateSecretManagerApplicationShare",
                        "sharedFolderOrRecordUid",
                        sharedFolderOrRecordUid,
                        "Unsupported secret share channel");
            }
        }

        /// <inheritdoc/>
        public async Task<SecretsManagerApplication> UnshareFromSecretManagerApplication(string applicationId, string sharedFolderOrRecordUid)
        {
            if (!TryGetKeeperRecord(applicationId, out var record))
            {
                throw new KeeperInvalidParameter("UnshareFromSecretManagerApplication", "applicationId", applicationId, "Application not found");
            }
            var application = record as ApplicationRecord;
            if (application == null)
            {
                throw new KeeperInvalidParameter("UnshareFromSecretManagerApplication", "applicationId", applicationId, "Application not found");
            }

            if (TryClassifySecretManagerSecret(
                    sharedFolderOrRecordUid,
                    "UnshareFromSecretManagerApplication",
                    out var channel,
                    out var resolvedUid,
                    out _,
                    out _))
            {
                switch (channel)
                {
                    case SecretManagerShareChannel.NsfFolder:
                        await this.RevokeKeeperNSFFolderFromApplicationInternal(resolvedUid, application.Uid);
                        break;
                    case SecretManagerShareChannel.NsfRecord:
                        await this.RevokeKeeperNSFRecordFromApplicationInternal(resolvedUid, application.Uid);
                        break;
                    case SecretManagerShareChannel.Classic:
                        await RemoveClassicAppShares(application, resolvedUid);
                        break;
                    default:
                        await RemoveClassicAppShares(application, resolvedUid ?? sharedFolderOrRecordUid?.Trim());
                        break;
                }
            }
            else
            {
                // Classic shares can be revoked by UID even if the secret is no longer in local cache.
                var uid = sharedFolderOrRecordUid?.Trim();
                await RemoveClassicAppShares(application, uid);
            }

            await SyncDown();
            return await GetSecretManagerApplication(application.Uid, true);
        }


        /// <inheritdoc/>
        public async Task<Tuple<SecretsManagerDevice, string>> AddSecretManagerClient(
            string applicationId, bool? unlockIp = null, int? firstAccessExpireInMinutes = null,
            int? accessExpiresInMinutes = null, string name = null, EnterpriseProto.AppClientType? appClientType = null)
        {
            if (!TryGetKeeperRecord(applicationId, out var record))
            {
                throw new KeeperInvalidParameter("AddSecretManagerClient", "applicationId", applicationId, "Application not found");
            }
            var application = record as ApplicationRecord;
            if (application == null)
            {
                throw new KeeperInvalidParameter("AddSecretManagerClient", "applicationId", applicationId, "Application not found");
            }

            var clientKey = CryptoUtils.GenerateEncryptionKey();
            var hash = new HMACSHA512(clientKey);
            var clientId = hash.ComputeHash(Encoding.UTF8.GetBytes("KEEPER_SECRETS_MANAGER_CLIENT_ID"));

            var encryptedAppKey = CryptoUtils.EncryptAesV2(application.RecordKey, clientKey);

            var rq = new AuthProto.AddAppClientRequest
            {
                AppRecordUid = ByteString.CopyFrom(application.Uid.Base64UrlDecode()),
                EncryptedAppKey = ByteString.CopyFrom(encryptedAppKey),
                ClientId = ByteString.CopyFrom(clientId),
                LockIp = !unlockIp ?? true,
                FirstAccessExpireOn = DateTimeOffset.UtcNow.AddMinutes(
                    firstAccessExpireInMinutes ?? 60).ToUnixTimeMilliseconds(),
                AppClientType = appClientType ?? EnterpriseProto.AppClientType.General,
            };
            if (accessExpiresInMinutes.HasValue)
            {
                rq.AccessExpireOn = DateTimeOffset.UtcNow.AddMinutes(accessExpiresInMinutes.Value).ToUnixTimeMilliseconds();
            }
            if (!string.IsNullOrEmpty(name))
            {
                rq.Id = name;
            }

            await Auth.ExecuteAuthRest("vault/app_client_add", rq);
            var appDetails = await GetSecretManagerApplication(application.Uid, true);
            var client = clientId.Base64UrlEncode();
            var device = appDetails.Devices.FirstOrDefault(x => x.DeviceId == client);
            if (device == null)
            {
                throw new Exception("Client Error");
            }

            var host = Auth.Endpoint.Server;
            switch (host)
            {
                case "keepersecurity.com":
                    host = "US";
                    break;
                case "keepersecurity.eu":
                    host = "EU";
                    break;
                case "keepersecurity.com.au":
                    host = "AU";
                    break;
                case "keepersecurity.jp":
                    host = "JP";
                    break;
                case "keepersecurity.ca":
                    host = "CA";
                    break;
                case "govcloud.keepersecurity.us":
                    host = "GOV";
                    break;
            }
            return Tuple.Create(device, $"{host}:{clientKey.Base64UrlEncode()}");
        }

        private const string ClientIdHashTag = "KEEPER_SECRETS_MANAGER_CLIENT_ID"; // Tag for hashing the client key to client id
        private const string KsmClientVersion = "mn16.6.4";

        [DataContract]
        internal class KsmPayload
        {
            [DataMember(Name = "clientVersion", EmitDefaultValue = false)]
            public string ClientVersion { get; set; }
            [DataMember(Name = "clientId", EmitDefaultValue = false)]
            public string ClientId { get; set; }
            [DataMember(Name = "publicKey", EmitDefaultValue = false)]
            public string PublicKey { get; set; }
            [DataMember(Name = "appKey", EmitDefaultValue = false)]
            public string AppKey { get; set; }
            [DataMember(Name = "requestedRecords", EmitDefaultValue = false)]
            public string[] RequestedRecords { get; set; }
        }

        [DataContract]
        internal class KsmResponseFile
        {
            [DataMember(Name = "fileUid", EmitDefaultValue = false)]
            public string FileUid { get; set; }
            [DataMember(Name = "fileKey", EmitDefaultValue = false)]
            public string FileKey { get; set; }
            [DataMember(Name = "data", EmitDefaultValue = false)]
            public string Data { get; set; }
            [DataMember(Name = "url", EmitDefaultValue = false)]
            public string Url { get; set; }
            [DataMember(Name = "thumbnailUrl", EmitDefaultValue = false)]
            public string ThumbnailUrl { get; set; }
        }

        [DataContract]
        internal class KsmResponseRecord
        {
            [DataMember(Name = "recordUid", EmitDefaultValue = false)]
            public string RecordUid { get; set; }
            [DataMember(Name = "recordKey", EmitDefaultValue = false)]
            public string RecordKey { get; set; }
            [DataMember(Name = "data", EmitDefaultValue = false)]
            public string Data { get; set; }
            [DataMember(Name = "revision", EmitDefaultValue = false)]
            public long Revision { get; set; }
            [DataMember(Name = "isEditable", EmitDefaultValue = false)]
            public bool IsEditable { get; set; }
            [DataMember(Name = "files", EmitDefaultValue = false)]
            public KsmResponseFile[] Files { get; set; }
            [DataMember(Name = "innerFolderUid", EmitDefaultValue = false)]
            public string InnerFolderUid { get; set; }
        }

        [DataContract]
        internal class KsmResponseFolder
        {
            [DataMember(Name = "folderUid", EmitDefaultValue = false)]
            public string FolderUid { get; set; }
            [DataMember(Name = "folderKey", EmitDefaultValue = false)]
            public string FolderKey { get; set; }
            [DataMember(Name = "data", EmitDefaultValue = false)]
            public string Data { get; set; }
            [DataMember(Name = "parent", EmitDefaultValue = false)]
            public string Parent { get; set; }
            [DataMember(Name = "records", EmitDefaultValue = false)]
            public KsmResponseRecord[] Records { get; set; }
        }

        [DataContract]
        internal class KsmResponse
        {
            [DataMember(Name = "appData", EmitDefaultValue = false)]
            public string AppData { get; set; }
            [DataMember(Name = "encryptedAppKey", EmitDefaultValue = false)]
            public string EncryptedAppKey { get; set; }
            [DataMember(Name = "appOwnerPublicKey", EmitDefaultValue = false)]
            public string AppOwnerPublicKey { get; set; }
            [DataMember(Name = "folders", EmitDefaultValue = false)]
            public KsmResponseFolder[] Folders { get; set; }
            [DataMember(Name = "records", EmitDefaultValue = false)]
            public KsmResponseRecord[] Records { get; set; }
            [DataMember(Name = "expiresOn", EmitDefaultValue = false)]
            public long ExpiresOn { get; set; }
            [DataMember(Name = "warnings", EmitDefaultValue = false)]
            public string[] Warnings { get; set; }
        }

        [DataContract]
        internal class KsmError
        {
            [DataMember(Name = "key_id", EmitDefaultValue = false)]
            public int KeyId { get; set; }
            [DataMember(Name = "error", EmitDefaultValue = false)]
            public string Error { get; set; }
        }

        [DataContract]
        public class SecretManagerConfiguration : ISecretManagerConfiguration
        {
            [DataMember(Name = "hostname", EmitDefaultValue = false)]
            public string Hostname { get; set; }
            [DataMember(Name = "clientId", EmitDefaultValue = false)]
            public string ClientId { get; set; }
            [DataMember(Name = "appKey", EmitDefaultValue = false)]
            public string AppKey { get; set; }
            [DataMember(Name = "privateKey", EmitDefaultValue = false)]
            public string PrivateKey { get; set; }
            [DataMember(Name = "serverPublicKeyId", EmitDefaultValue = false)]
            public string ServerPublicKeyId { get; set; }
            [DataMember(Name = "appOwnerPublicKey", EmitDefaultValue = false)]
            public string AppOwnerPublicKey { get; set; }
        }

        private EcPrivateKey LoadKsmPrivateKey(byte[] data)
        {
#if NET8_0_OR_GREATER
            var ecKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            ecKey.ImportPkcs8PrivateKey(data, out _);
            return ecKey;
#elif NETSTANDARD2_0_OR_GREATER
            var privateKeyInfo = PrivateKeyInfo.GetInstance(data);
            var privateKeyStructure = ECPrivateKeyStructure.GetInstance(privateKeyInfo.ParsePrivateKey());
            var privateKeyValue = privateKeyStructure.GetKey();
            return new ECPrivateKeyParameters(privateKeyValue, CryptoUtils.EcParameters);
#endif
        }

        private byte[] UnloadKsmPrivateKey(EcPrivateKey privateKey)
        {
#if NET8_0_OR_GREATER
            return privateKey.ExportPkcs8PrivateKey();
#elif NETSTANDARD2_0_OR_GREATER
            var publicKey = CryptoUtils.GetEcPublicKey(privateKey);
            var publicKeyDer = new DerBitString(publicKey.Q.GetEncoded(false));
            var dp = privateKey.Parameters;
            var orderBitLength = dp.N.BitLength;
            var x962 = new X962Parameters(X9ObjectIdentifiers.Prime256v1);
            var ec = new ECPrivateKeyStructure(orderBitLength, privateKey.D, publicKeyDer, x962);
            var algId = new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, x962);
            var privateKeyInfo = new PrivateKeyInfo(algId, ec);
            return privateKeyInfo.GetDerEncoded();
#endif
        }

        private async Task<TRs> ExecuteKsm<TRq, TRs>(SecretManagerConfiguration configuration, string endpoint, TRq payload)
            where TRq : class
        {

            var payloadBytes = JsonUtils.DumpJson(payload);
#if DEBUG
            var rq = Encoding.UTF8.GetString(payloadBytes);
            Debug.WriteLine($"[KSM RQ]: {endpoint}: {rq}");
#endif
            var privateKeyDer = Convert.FromBase64String(configuration.PrivateKey);
            var privateKey = LoadKsmPrivateKey(privateKeyDer);

            var transmissionKey = CryptoUtils.GenerateEncryptionKey();
            var encryptedPayload = CryptoUtils.EncryptAesV2(payloadBytes, transmissionKey);

            var handler = new HttpClientHandler();
            using var httpClient = new HttpClient(handler, disposeHandler: true);
            httpClient.Timeout = TimeSpan.FromMinutes(5);
            if (Auth.Endpoint.WebProxy != null)
            {
                handler.Proxy = Auth.Endpoint.WebProxy;
            }

            var attempt = 0;
            var keyId = Auth.Endpoint.ServerKeyId;
            if (!string.IsNullOrEmpty(configuration.ServerPublicKeyId))
            {
                if (int.TryParse(configuration.ServerPublicKeyId, out keyId))
                {
                }
            }
            if (!KeeperSettings.KeeperEcPublicKeys.ContainsKey(keyId))
            {
                keyId = 7;
            }
            var url = $"https://{configuration.Hostname}/api/rest/sm/v1/{endpoint}";

            while (attempt < 2)
            {
                attempt++;
                var encTransmissionKey = Auth.Endpoint.EncryptWithKeeperKey(transmissionKey, keyId);
                byte[] signature;
#if NET8_0_OR_GREATER
                byte[] hash;
                using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    hasher.AppendData(encTransmissionKey);
                    hasher.AppendData(encryptedPayload);
                    hash = hasher.GetHashAndReset();
                }

                var parameters = privateKey.ExportParameters(includePrivateParameters: true);
                using (var signer = ECDsa.Create(parameters))
                {
                    signature = signer.SignHash(hash, DSASignatureFormat.Rfc3279DerSequence);
                }
#elif NETSTANDARD2_0_OR_GREATER
                var signatureBase = encTransmissionKey.Concat(encryptedPayload).ToArray();
                var signer = SignerUtilities.GetSigner("SHA256withECDSA");

                signer.Init(true, privateKey);
                signer.BlockUpdate(signatureBase, 0, signatureBase.Length);
                signature = signer.GenerateSignature();
#endif
                var request = new HttpRequestMessage(HttpMethod.Post, new Uri(url));
                request.Headers.Authorization = new AuthenticationHeaderValue("Signature", Convert.ToBase64String(signature));
                request.Headers.Add("User-Agent", $"KSM.Net/{KsmClientVersion}");
                request.Headers.Add("PublicKeyId", keyId.ToString());
                request.Headers.Add("Signature", Convert.ToBase64String(signature));
                request.Headers.Add("TransmissionKey", Convert.ToBase64String(encTransmissionKey));
                request.Content = new ByteArrayContent(encryptedPayload);

                var response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseContentRead);
                var contentTypes = Array.Empty<string>();
                if (response.Content.Headers.TryGetValues("Content-Type", out var values))
                {
                    contentTypes = values.ToArray();
                }
                if (response.IsSuccessStatusCode)
                {
                    configuration.ServerPublicKeyId = keyId.ToString();
                    if (contentTypes.Any(x => x.StartsWith("application/octet-stream", StringComparison.InvariantCultureIgnoreCase)))
                    {
                        var data = await response.Content.ReadAsByteArrayAsync();
                        var decryptedRs = CryptoUtils.DecryptAesV2(data, transmissionKey);
#if DEBUG
                        var rs = Encoding.UTF8.GetString(decryptedRs);
                        Debug.WriteLine($"[KSM RS]: {endpoint}: {rs}");
#endif
                        return JsonUtils.ParseJson<TRs>(decryptedRs);
                    }
                    return default;
                }
                if (contentTypes.Any(x => x.StartsWith("application/octet-stream", StringComparison.InvariantCultureIgnoreCase)))
                {
                    var data = await response.Content.ReadAsByteArrayAsync();
#if DEBUG
                    var rs = Encoding.UTF8.GetString(data);
                    Debug.WriteLine($"[KSM Error RS]: {endpoint}: {rs}");
#endif
                    var errorRs = JsonUtils.ParseJson<KsmError>(data);
                    if (errorRs.Error == "key")
                    {
                        keyId = errorRs.KeyId;
                        continue;
                    }
                    throw new KeeperApiException("ksm_error", errorRs.Error);
                }
                throw new Exception("KSM API Http error: " + response.StatusCode);
            }
            throw new Exception("KSM API error");
        }

        /// <inheritdoc/>
        public async Task<ISecretManagerConfiguration> GetConfiguration(string oneTimeToken)
        {
            var tokenParts = oneTimeToken.Split(':');
            string host;
            string clientKey;
            if (tokenParts.Length == 1)
            {
                host = Auth.Endpoint.Server;
                clientKey = oneTimeToken;
            }
            else
            {
                switch (tokenParts[0].ToUpper())
                {
                    case "US":
                        host = "keepersecurity.com";
                        break;
                    case "EU":
                        host = "keepersecurity.eu";
                        break;
                    case "AU":
                        host = "keepersecurity.com.au";
                        break;
                    case "GOV":
                        host = "govcloud.keepersecurity.us";
                        break;
                    case "JP":
                        host = "keepersecurity.jp";
                        break;
                    case "CA":
                        host = "keepersecurity.ca";
                        break;
                    default:
                        host = Auth.Endpoint.Server;
                        break;
                }
                clientKey = tokenParts[1];
            }

            var clientKeyBytes = clientKey.Base64UrlDecode();
            var hmac = new HMACSHA512(clientKeyBytes);
            var clientKeyHash = hmac.ComputeHash(Encoding.UTF8.GetBytes(ClientIdHashTag));
            var clientId = Convert.ToBase64String(clientKeyHash);

            CryptoUtils.GenerateEcKey(out var privateKey, out var publicKey);
            var privateKeyBytes = UnloadKsmPrivateKey(privateKey);

            var configuration = new SecretManagerConfiguration
            {
                Hostname = host,
                ClientId = clientId,
                PrivateKey = Convert.ToBase64String(privateKeyBytes),
                ServerPublicKeyId = Auth.Endpoint.ServerKeyId.ToString(),
            };

            var ksmPayload = new KsmPayload
            {
                ClientVersion = KsmClientVersion,
                ClientId = clientId,
                PublicKey = CryptoUtils.UnloadEcPublicKey(publicKey).Base64UrlEncode(),
                RequestedRecords = new[] { "NON-EXISTING-RECORD-UID" },
            };

            var rs = await ExecuteKsm<KsmPayload, KsmResponse>(configuration, "get_secret", ksmPayload);
            if (!string.IsNullOrEmpty(rs.EncryptedAppKey))
            {
                configuration.AppKey = Convert.ToBase64String(CryptoUtils.DecryptAesV2(rs.EncryptedAppKey.Base64UrlDecode(), clientKeyBytes));
                ksmPayload.PublicKey = null;
                if (!string.IsNullOrEmpty(rs.AppOwnerPublicKey))
                {
                    configuration.AppOwnerPublicKey = rs.AppOwnerPublicKey;
                }
                _ = await ExecuteKsm<KsmPayload, KsmResponse>(configuration, "get_secret", ksmPayload);
            }

            return configuration;
        }

        /// <inheritdoc/>
        public async Task DeleteSecretManagerClient(string applicationId, string deviceId)
        {
            if (!TryGetKeeperRecord(applicationId, out var record))
            {
                throw new KeeperInvalidParameter("RemoveSecretManagerClient", "applicationId", applicationId, "Application not found");
            }
            var application = record as ApplicationRecord;
            if (application == null)
            {
                throw new KeeperInvalidParameter("RemoveSecretManagerClient", "applicationId", applicationId, "Application not found");
            }

            var rq = new AuthProto.RemoveAppClientsRequest
            {
                AppRecordUid = ByteString.CopyFrom(application.Uid.Base64UrlDecode()),
            };
            var clientBytes = deviceId.Base64UrlDecode();
            if (clientBytes.Length > 0)
            {
                rq.Clients.Add(ByteString.CopyFrom(clientBytes));
            }

            await Auth.ExecuteAuthRest("vault/app_client_remove", rq);
            await GetSecretManagerApplication(application.Uid, true);
        }
    }
}
