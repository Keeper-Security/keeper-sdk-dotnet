using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using KeeperSecurity.Commands;
using KeeperSecurity.Utils;
using KeeperSecurity.BreachWatch;
using Tokens;

namespace KeeperSecurity.Vault
{
    /// <exclude/>
    public static class VaultExtensions
    {
        public static byte[] PadRecordData(byte[] data)
        {
            if (data == null)
            {
                return null;
            }

            int padBytes;
            if (data.Length < 384)
            {
                padBytes = 384 - data.Length;
            }
            else
            {
                padBytes = data.Length % 16;
                if (padBytes > 0)
                {
                    padBytes = 16 - padBytes;
                }
            }

            if (padBytes > 0)
            {
                return data.Concat(Enumerable.Repeat((byte) 0x20, padBytes)).ToArray();
            }

            return data;
        }

        public static IStorageRecordKey ResolveRecordAccessPath(this IVault vault, IRecordAccessPath path,
            bool forEdit = false,
            bool forShare = false, bool forView = false)
        {
            if (string.IsNullOrEmpty(path.RecordUid))
            {
                return null;
            }

            foreach (var rmd in vault.Storage.RecordKeys.GetLinksForSubject(path.RecordUid))
            {
                if (forEdit && !rmd.CanEdit) continue;
                if (forShare && !rmd.CanShare) continue;
                if (string.IsNullOrEmpty(rmd.SharedFolderUid) || rmd.SharedFolderUid == vault.Storage.PersonalScopeUid)
                {
                    return rmd;
                }

                foreach (var sfmd in vault.Storage.SharedFolderKeys.GetLinksForSubject(rmd.SharedFolderUid))
                {
                    if (string.IsNullOrEmpty(sfmd.TeamUid) || sfmd.TeamUid == vault.Storage.PersonalScopeUid)
                    {
                        path.SharedFolderUid = sfmd.SharedFolderUid;
                        return rmd;
                    }

                    if (!forEdit && !forShare && !forView)
                    {
                        path.SharedFolderUid = sfmd.SharedFolderUid;
                        path.TeamUid = sfmd.TeamUid;
                        return rmd;
                    }

                    if (!vault.TryGetTeam(sfmd.TeamUid, out var team)) continue;
                    if (forEdit && team.RestrictEdit) continue;
                    if (forShare && team.RestrictShare) continue;
                    if (forView && team.RestrictView) continue;

                    path.SharedFolderUid = sfmd.SharedFolderUid;
                    path.TeamUid = sfmd.TeamUid;
                    return rmd;
                }
            }

            return null;
        }

        public static SharedFolderPermission ResolveSharedFolderAccessPath(this IVault vault, string username,
            string sharedFolderUid, bool forManageUsers = false, bool forManageRecords = false)
        {
            if (string.IsNullOrEmpty(sharedFolderUid)) return null;
            if (!vault.TryGetSharedFolder(sharedFolderUid, out var sf)) return null;

            var permissions = sf.UsersPermissions
                .Where(x => x.Uid == username ||
                            string.Equals(x.Name, username, StringComparison.InvariantCultureIgnoreCase))
                .Where(x => (!forManageUsers || x.ManageUsers) && (!forManageRecords || x.ManageRecords))
                .ToArray();

            if (permissions.Length <= 0) return null;
            return permissions.FirstOrDefault(x => x.UserType == UserType.User) ?? permissions[0];
        }

        internal static Records.RecordUpdate ExtractTypedRecordForUpdate(this VaultOnline vault, TypedRecord typed,
            IStorageRecord existingRecordData)
        {
            vault.AdjustTypedRecord(typed);
            var recordUpdate = new Records.RecordUpdate
            {
                RecordUid = ByteString.CopyFrom(typed.Uid.Base64UrlDecode()),
                ClientModifiedTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                Revision = existingRecordData.Revision,
            };

            var recordData = typed.ExtractRecordV3Data();
            var jsonData = JsonUtils.DumpJson(recordData);
            jsonData = PadRecordData(jsonData);
            recordUpdate.Data =
                ByteString.CopyFrom(CryptoUtils.EncryptAesV2(jsonData, typed.RecordKey));

            var existingRefs = new HashSet<string>();
            if (existingRecordData.Load(typed.RecordKey) is TypedRecord existingRecord)
            {
                existingRefs.UnionWith(existingRecord.ExtractTypedRecordRefs());
            }

            var currentRefs = typed.ExtractTypedRecordRefs();

            foreach (var newRef in currentRefs.Except(existingRefs))
            {
                byte[] refKey = null;
                typed.LinkedKeys?.TryGetValue(newRef, out refKey);
                if (refKey == null)
                {
                    if (vault.TryGetKeeperRecord(newRef, out var xr))
                    {
                        refKey = xr.RecordKey;
                    }
                }

                if (refKey != null)
                {
                    var recordLink = new Records.RecordLink
                    {
                        RecordUid = ByteString.CopyFrom(newRef.Base64UrlDecode()),
                        RecordKey = ByteString.CopyFrom(CryptoUtils.EncryptAesV2(refKey, typed.RecordKey))
                    };
                    recordUpdate.RecordLinksAdd.Add(recordLink);
                }
                else
                {
                    Trace.TraceError($"Lost record reference: record UID: \"{newRef}\"");
                }
            }

            recordUpdate.RecordLinksRemove.AddRange(existingRefs.Except(currentRefs)
                .Select(x => ByteString.CopyFrom(x.Base64UrlDecode())));

            if (vault.Auth.AuthContext.EnterprisePublicEcKey != null)
            {
                var rad = typed.ExtractRecordAuditData();
                recordUpdate.Audit = new Records.RecordAudit
                {
                    Version = 0,
                    Data = ByteString.CopyFrom(CryptoUtils.EncryptEc(JsonUtils.DumpJson(rad),
                        vault.Auth.AuthContext.EnterprisePublicEcKey))
                };
            }

            return recordUpdate;
        }

        internal static RecordUpdateRecord ExtractPasswordRecordForUpdate(this IVault vault, PasswordRecord password,
            IStorageRecord existingRecordData)
        {
            var pru = new RecordUpdateRecord
            {
                RecordUid = password.Uid,
                Revision = existingRecordData.Revision,
            };
            vault.ResolveRecordAccessPath(pru, forEdit: true);
            var data = password.ExtractRecordData();
            var unencryptedData = JsonUtils.DumpJson(data);
            pru.Data = CryptoUtils.EncryptAesV1(unencryptedData, password.RecordKey).Base64UrlEncode();

            RecordExtra existingExtra = null;
            if (!string.IsNullOrEmpty(existingRecordData.Extra))
            {
                try
                {
                    var unencryptedExtra =
                        CryptoUtils.DecryptAesV1(existingRecordData.Extra.Base64UrlDecode(), password.RecordKey);
                    existingExtra = JsonUtils.ParseJson<RecordExtra>(unencryptedExtra);
                }
                catch (Exception e)
                {
                    Trace.TraceError("Decrypt Record: UID: {0}, {1}: \"{2}\"",
                        existingRecordData.RecordUid,
                        e.GetType().Name,
                        e.Message);
                }
            }

            var extra = password.ExtractRecordExtra(existingExtra);
            var extraBytes = JsonUtils.DumpJson(extra);
            pru.Extra = CryptoUtils.EncryptAesV1(extraBytes, password.RecordKey).Base64UrlEncode();

            var udata = new RecordUpdateUData();
            var ids = new HashSet<string>();
            if (password.Attachments != null)
            {
                foreach (var atta in password.Attachments)
                {
                    ids.Add(atta.Id);
                    if (atta.Thumbnails != null)
                    {
                        foreach (var thumb in atta.Thumbnails)
                        {
                            ids.Add(thumb.Id);
                        }
                    }
                }
            }

            udata.FileIds = ids.ToArray();
            pru.Udata = udata;

            return pru;
        }

        internal static RecordData ExtractRecordData(this PasswordRecord record)
        {
            return new RecordData
            {
                Title = record.Title ?? "",
                Secret1 = record.Login ?? "",
                Secret2 = record.Password ?? "",
                Link = record.Link ?? "",
                Notes = record.Notes ?? "",
                Custom = record.Custom?.Select(x => new RecordDataCustom
                {
                    Name = x.Name ?? "Custom Field",
                    Value = x.Value,
                    Type = x.Type ?? "text",
                }).ToArray(),
            };
        }

        internal static RecordExtra ExtractRecordExtra(this PasswordRecord record, RecordExtra existingExtra = null)
        {
            IDictionary<string, RecordExtraFile> extraFiles = null;
            if (existingExtra?.Files != null && existingExtra.Files.Length > 0)
            {
                extraFiles = new Dictionary<string, RecordExtraFile>();
                foreach (var f in existingExtra.Files)
                {
                    extraFiles.Add(f.Id, f);
                }
            }

            List<Dictionary<string, object>> extraFields = new List<Dictionary<string, object>>();
            if (existingExtra?.Fields != null && existingExtra.Fields.Length > 0)
            {
                extraFields.AddRange(existingExtra.Fields);
            }

            Dictionary<string, object> totpField = null;
            foreach (var objects in extraFields.Where(x =>
                     {
                         if (x.TryGetValue("field_type", out var value))
                         {
                             if (value is string fieldType)
                             {
                                 return string.Equals(fieldType, "totp", StringComparison.InvariantCultureIgnoreCase);
                             }
                         }

                         return false;
                     }))
            {
                totpField = objects;
                break;
            }

            if (string.IsNullOrEmpty(record.Totp))
            {
                if (totpField != null)
                {
                    extraFields.Remove(totpField);
                }
            }
            else
            {
                if (totpField == null)
                {
                    totpField = new Dictionary<string, object>
                    {
                        ["id"] = CryptoUtils.GetRandomBytes(8).Base64UrlEncode(),
                        ["field_type"] = "totp",
                        ["field_title"] = "",
                        ["data"] = record.Totp,
                    };
                    extraFields.Add(totpField);
                }
            }

            return new RecordExtra
            {
                Files = record.Attachments?.Select(x =>
                {
                    RecordExtraFile extraFile;
                    if (extraFiles != null)
                    {
                        if (extraFiles.TryGetValue(x.Id, out extraFile))
                        {
                            return extraFile;
                        }
                    }

                    extraFile = new RecordExtraFile
                    {
                        Id = x.Id,
                        Key = x.Key,
                        Name = x.Name,
                        Title = x.Title ?? x.Name,
                        Size = x.Size,
                        Type = x.MimeType
                    };
                    if (x.Thumbnails != null && x.Thumbnails.Length > 0)
                    {
                        extraFile.Thumbs = x.Thumbnails.Select(y =>
                                new RecordExtraFileThumb
                                {
                                    Id = y.Id,
                                    Size = y.Size,
                                    Type = y.Type
                                })
                            .ToArray();
                    }

                    return extraFile;
                }).ToArray(),
                Fields = extraFields.ToArray(),
                ExtensionData = existingExtra?.ExtensionData
            };
        }

        internal static IEnumerable<string> ExtractRecordRefs(this TypedRecord typedRecord)
        {
            foreach (var field in typedRecord.Fields.Concat(typedRecord.Custom))
            {
                if (!(field is TypedField<string> tfs)) continue;
                if (!RecordTypesConstants.TryGetRecordField(tfs.FieldName, out var rf)) continue;
                switch (rf.Type.Name)
                {
                    case "fileRef":
                    case "addressRef":
                    case "cardRef":
                    {
                        foreach (var value in tfs.Values)
                        {
                            yield return value;
                        }

                        break;
                    }
                }
            }
        }

        internal static RecordAuditData ExtractRecordAuditData(this KeeperRecord record)
        {
            var auditData = new RecordAuditData
            {
                Title = record.Title,
            };
            string url = null;
            if (record is PasswordRecord password)
            {
                url = password.Link;
            }
            else if (record is TypedRecord typed)
            {
                auditData.RecordType = typed.TypeName;
                var urlField = typed.Fields.OfType<TypedField<string>>().FirstOrDefault(x => x.FieldName == "url") ??
                               typed.Custom.OfType<TypedField<string>>().FirstOrDefault(x => x.FieldName == "url");
                url = urlField?.TypedValue;
            }

            if (!string.IsNullOrEmpty(url))
            {
                auditData.Url = url.StripUrl();
            }

            return auditData;
        }

        internal static HashSet<string> ExtractTypedRecordRefs(this TypedRecord record)
        {
            var refs = new HashSet<string>();
            foreach (var field in record.Fields.Concat(record.Custom))
            {
                if (field.FieldName.EndsWith("Ref") && field is TypedField<string> refField)
                {
                    foreach (var refUid in refField.Values)
                    {
                        if (!string.IsNullOrEmpty(refUid))
                        {
                            refs.Add(refUid);
                        }
                    }
                }
                else if (field.FieldName == "script" && field is TypedField<FieldScript> scriptField)
                {
                    foreach (var script in scriptField.Values)
                    {
                        if (!string.IsNullOrEmpty(script?.FileRef))
                        {
                            refs.Add(script.FileRef);
                        }
                    }
                }
            }

            return refs;
        }

        internal static RecordTypeData ExtractRecordV3Data(this TypedRecord typedRecord)
        {
            return new RecordTypeData
            {
                Type = typedRecord.TypeName ?? "login",
                Title = typedRecord.Title ?? "",
                Notes = typedRecord.Notes ?? "",
                Fields = typedRecord.Fields
                    .OfType<IToRecordTypeDataField>()
                    .Select(x => x.ToRecordTypeDataField())
                    .ToArray(),
                Custom = typedRecord.Custom
                    .OfType<IToRecordTypeDataField>()
                    .Select(x => x.ToRecordTypeDataField())
                    .ToArray()
            };
        }

        internal static KeeperRecord Load(this IStorageRecord r, byte[] key)
        {
            KeeperRecord record = null;
            switch (r.Version)
            {
                case 0:
                case 1:
                case 2:
                    record = r.LoadV2(key);
                    break;
                case 3:
                case 6:
                    record = r.LoadV3(key);
                    break;
                case 4:
                    record = r.LoadV4(key);
                    break;
                case 5:
                    record = r.LoadV5(key);
                    break;
            }

            return record;
        }

        public static PasswordRecord LoadV2(this IStorageRecord r, byte[] key)
        {
            var record = new PasswordRecord()
            {
                RecordKey = key,
                Uid = r.RecordUid,
                Version = 2,
                Shared = r.Shared,
                ClientModified = r.ClientModifiedTime != 0
                    ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(r.ClientModifiedTime)
                    : DateTimeOffset.Now,
            };

            var data = r.Data.Base64UrlDecode();
            data = CryptoUtils.DecryptAesV1(data, key);
            var parsedData = JsonUtils.ParseJson<RecordData>(data);
            record.Title = parsedData.Title;
            record.Login = parsedData.Secret1;
            record.Password = parsedData.Secret2;
            record.Link = parsedData.Link;
            record.Notes = parsedData.Notes;
            if (parsedData.Custom != null)
            {
                foreach (var cr in parsedData.Custom.Where(x => x != null))
                {
                    record.Custom.Add(new CustomField
                    {
                        Name = cr.Name,
                        Value = cr.Value,
                        Type = cr.Type
                    });
                }
            }

            if (string.IsNullOrEmpty(r.Extra)) return record;

            var extra = CryptoUtils.DecryptAesV1(r.Extra.Base64UrlDecode(), key);
            var parsedExtra = JsonUtils.ParseJson<RecordExtra>(extra);
            if (parsedExtra.Files != null && parsedExtra.Files.Length > 0)
            {
                foreach (var file in parsedExtra.Files.Where(x => x != null))
                {
                    var atta = new AttachmentFile
                    {
                        Id = file.Id,
                        Key = file.Key,
                        Name = file.Name,
                        Title = file.Title ?? "",
                        MimeType = file.Type ?? "",
                        Size = file.Size ?? 0,
                        LastModified = file.LastModified != null
                            ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(file.LastModified.Value)
                            : DateTimeOffset.Now
                    };
                    if (file.Thumbs != null)
                    {
                        atta.Thumbnails = file.Thumbs
                            .Where(x => x != null)
                            .Select(t => new AttachmentFileThumb
                            {
                                Id = t.Id,
                                Type = t.Type,
                                Size = t.Size ?? 0
                            })
                            .ToArray();
                    }

                    record.Attachments.Add(atta);
                }
            }

            if (parsedExtra.Fields == null) return record;

            var totpField = parsedExtra.Fields.FirstOrDefault(x =>
            {
                if (!x.TryGetValue("field_type", out var totp)) return false;
                if (totp is string fieldType)
                {
                    return string.Equals(fieldType, "totp", StringComparison.InvariantCultureIgnoreCase);
                }

                return false;
            });
            if (totpField == null) return record;

            if (!totpField.TryGetValue("data", out var value)) return record;
            if (value is string totpUrl)
            {
                record.Totp = totpUrl;
            }

            return record;
        }

        private static ITypedField ConvertToTypedField(this RecordTypeDataFieldBase field)
        {
            try
            {
                if (string.IsNullOrEmpty(field.Type))
                {
                    field.Type = "text";
                }

                var xb = JsonUtils.DumpJson(field);
                var dataType = RecordTypesConstants.TryGetRecordField(field.Type, out var rf) ? rf.Type.Type : typeof(AnyComplexField);

                if (rf != null && RecordTypesConstants.GetJsonParser(dataType, out var serializer))
                {
                    using var ms = new MemoryStream(xb);
                    var f = (RecordTypeDataFieldBase) serializer.ReadObject(ms);
                    var typedField = f?.CreateTypedField();
                    NormalizeLegacyKeyValuePairs(typedField);
                    return typedField;
                }

                Debug.WriteLine($"Unsupported field type: {field.Type}");
            }
            catch (Exception e)
            {
                Debug.WriteLine(e);
            }

            return new UnsupportedField(field);
        }

        /// <summary>
        /// Converts legacy propertyFile values (flat {key,value,notes} objects) into the
        /// unnamed group format used by current records. Unknown legacy object properties
        /// are preserved by DataContractJsonSerializer as extension data.
        /// </summary>
        private static void NormalizeLegacyKeyValuePairs(ITypedField field)
        {
            if (field is not TypedField<FieldTypeKeyValuePairs> keyValuePairs
                || keyValuePairs.Values == null
                || keyValuePairs.Values.Count == 0)
            {
                return;
            }

            var groups = new List<FieldTypeKeyValuePairs>();
            var legacyPairs = new List<KeyValuePairEntry>();
            var legacyGroupIndex = -1;
            foreach (var group in keyValuePairs.Values)
            {
                if (group == null || group.Pairs?.Count > 0)
                {
                    groups.Add(group);
                    continue;
                }

                // Legacy flat pair properties live in ExtensionData. Serialize the value
                // so the JSON reader can inspect them without depending on serializer internals.
                var raw = JsonUtils.ParseJson<Dictionary<string, object>>(JsonUtils.DumpJson(group));
                if (raw == null || !raw.TryGetValue("key", out var keyValue))
                {
                    groups.Add(group);
                    continue;
                }

                var key = Convert.ToString(keyValue, System.Globalization.CultureInfo.InvariantCulture)?.Trim();
                if (string.IsNullOrEmpty(key))
                {
                    groups.Add(group);
                    continue;
                }

                raw.TryGetValue("value", out var pairValue);
                raw.TryGetValue("notes", out var pairNotes);
                legacyPairs.Add(KeyValuePairsUtils.NewPair(
                    key,
                    Convert.ToString(pairValue, System.Globalization.CultureInfo.InvariantCulture),
                    Convert.ToString(pairNotes, System.Globalization.CultureInfo.InvariantCulture)));

                if (legacyGroupIndex < 0)
                {
                    legacyGroupIndex = groups.Count;
                    groups.Add(null);
                }
            }

            if (legacyGroupIndex < 0)
            {
                return;
            }

            var unnamedGroup = KeyValuePairsUtils.NewGroup(legacyPairs);
            groups[legacyGroupIndex] = unnamedGroup;
            keyValuePairs.Values.Clear();
            keyValuePairs.Values.AddRange(groups);
        }

        public static TypedRecord LoadV3(this IStorageRecord r, byte[] key)
        {
            var data = CryptoUtils.DecryptAesV2(r.Data.Base64UrlDecode(), key);
            var rtd = JsonUtils.ParseJson<RecordTypeData>(data);
            return CreateTypedRecordFromData(rtd, r.RecordUid, r.Version, key, r.Shared, r.ClientModifiedTime);
        }

        /// <summary>
        /// Converts a synced Keeper NSF record into a <see cref="TypedRecord"/>.
        /// Uses raw <see cref="KeeperNSFRecord.DataJson"/> when available so complex fields
        /// (pamResources, schedule) are not collapsed by object[] deserialization.
        /// </summary>
        public static bool TryConvertKeeperNSFRecordToTypedRecord(KeeperNSFRecord nsf, out TypedRecord typed)
        {
            typed = null;
            if (nsf == null || string.IsNullOrEmpty(nsf.RecordUid) || nsf.RecordKey == null || nsf.RecordKey.Length == 0)
            {
                return false;
            }

            try
            {
                typed = CreateTypedRecordFromData(
                    ResolveNsfRecordTypeData(nsf),
                    nsf.RecordUid,
                    nsf.Version > 0 ? nsf.Version : 3,
                    nsf.RecordKey,
                    nsf.Shared,
                    nsf.ClientModifiedTime);
                return typed != null;
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.TraceWarning(
                    "PAM: failed to convert NSF record to TypedRecord: {0}", ex.Message);
                typed = null;
                return false;
            }
        }

        private static RecordTypeData ResolveNsfRecordTypeData(KeeperNSFRecord nsf)
        {
            if (nsf.DataJson != null && nsf.DataJson.Length > 0)
            {
                return JsonUtils.ParseJson<RecordTypeData>(nsf.DataJson);
            }

            if (nsf.Data != null)
            {
                return JsonUtils.ParseJson<RecordTypeData>(JsonUtils.DumpJson(nsf.Data, indent: false));
            }

            return new RecordTypeData
            {
                Type = nsf.Type ?? "",
                Title = nsf.Title ?? "",
                Notes = nsf.Notes ?? "",
            };
        }

        private static TypedRecord CreateTypedRecordFromData(
            RecordTypeData rtd,
            string recordUid,
            int version,
            byte[] key,
            bool shared,
            long clientModifiedTime)
        {
            if (rtd == null)
            {
                return null;
            }

            var typedRecord = new TypedRecord(rtd.Type ?? "")
            {
                Uid = recordUid,
                Version = version,
                RecordKey = key,
                Shared = shared,
                ClientModified = clientModifiedTime != 0
                    ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(clientModifiedTime)
                    : DateTimeOffset.Now,
                Title = rtd.Title,
                Notes = rtd.Notes,
            };

            if (rtd.Fields != null)
            {
                typedRecord.Fields.AddRange(rtd.Fields.Select(ConvertToTypedField));
            }

            if (rtd.Custom != null)
            {
                typedRecord.Custom.AddRange(rtd.Custom.Select(ConvertToTypedField));
            }

            return typedRecord;
        }

        public static FileRecord LoadV4(this IStorageRecord r, byte[] key)
        {
            var data = CryptoUtils.DecryptAesV2(r.Data.Base64UrlDecode(), key);
            var rfd = JsonUtils.ParseJson<RecordFileData>(data);
            var fileRecord = new FileRecord()
            {
                RecordKey = key,
                Uid = r.RecordUid,
                Version = 4,
                Shared = r.Shared,
                ClientModified = r.ClientModifiedTime != 0
                    ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(r.ClientModifiedTime)
                    : DateTimeOffset.Now,
                Title = rfd.Title,
                Name = rfd.Name,
                FileSize = rfd.Size ?? 0,
                MimeType = rfd.Type,
                LastModified = rfd.LastModified != null
                    ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds((long) rfd.LastModified.Value)
                    : DateTimeOffset.Now
            };
            if (!string.IsNullOrEmpty(r.Udata))
            {
                var uData = JsonUtils.ParseJson<SyncDownRecordUData>(r.Udata.Base64UrlDecode());
                fileRecord.StorageFileSize = uData.FileSize;
                fileRecord.StorageThumbnailSize = uData.ThumbnailSize;
            }

            return fileRecord;
        }

        public static ApplicationRecord LoadV5(this IStorageRecord r, byte[] key)
        {
            var data = CryptoUtils.DecryptAesV2(r.Data.Base64UrlDecode(), key);
            var rad = JsonUtils.ParseJson<RecordApplicationData>(data);
            var applicationRecord = new ApplicationRecord()
            {
                RecordKey = key,
                Uid = r.RecordUid,
                Version = 5,
                Shared = r.Shared,
                ClientModified = r.ClientModifiedTime != 0
                    ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(r.ClientModifiedTime)
                    : DateTimeOffset.Now,
                Title = rad.Title,
                Type = rad.Type,
            };
            return applicationRecord;
        }

        public static SharedFolder Load(this IStorageSharedFolder sf, IKeeperStorage storage, byte[] sharedFolderKey)
        {
            var sharedFolder = new SharedFolder
            {
                Uid = sf.SharedFolderUid,
                Name = Encoding.UTF8.GetString(CryptoUtils.DecryptAesV1(sf.Name.Base64UrlDecode(), sharedFolderKey)),
                DefaultManageRecords = sf.DefaultManageRecords,
                DefaultManageUsers = sf.DefaultManageUsers,
                DefaultCanEdit = sf.DefaultCanEdit,
                DefaultCanShare = sf.DefaultCanShare,
                SharedFolderKey = sharedFolderKey,
            };

            var users = storage.SharedFolderPermissions.GetLinksForSubject(sf.SharedFolderUid).ToArray();
            foreach (var u in users)
            {
                string name = "";
                if (u.UserType == (int) UserType.User)
                {
                    var e = storage.UserEmails.GetLinksForSubject(u.UserId).FirstOrDefault();
                    if (e != null)
                    {
                        name = e.Email;
                    }
                }
                else
                {
                    var t = storage.Teams.GetEntity(u.UserId);
                    if (t != null)
                    {
                        name = t.Name;
                    }
                }
                DateTimeOffset? expiration = u.Expiration > 0 ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(u.Expiration) : null;
                sharedFolder.UsersPermissions.Add(new SharedFolderPermission
                {
                    Uid = u.UserId,
                    Name = name,
                    UserType = (UserType) u.UserType,
                    Owner = u.UserType == (int) UserType.User &&
                            string.Equals(u.UserId, sf.OwnerAccountUid, StringComparison.Ordinal),
                    ManageRecords = u.ManageRecords,
                    ManageUsers = u.ManageUsers,
                    Expiration = expiration,
                });
            }

            foreach (var r in storage.RecordKeys.GetLinksForObject(sf.SharedFolderUid))
            {
                DateTimeOffset? expiration = r.Expiration > 0 ? DateTimeOffsetExtensions.FromUnixTimeMilliseconds(r.Expiration) : null;
                sharedFolder.RecordPermissions.Add(new SharedFolderRecord
                {
                    RecordUid = r.RecordUid,
                    CanEdit = r.CanEdit,
                    CanShare = r.CanShare,
                    Expiration = expiration,
                });
            }

            return sharedFolder;
        }

        public static Team Load(this IStorageTeam team, byte[] teamKey)
        {
            var t = new Team
            {
                TeamUid = team.TeamUid,
                Name = team.Name,
                TeamKey = teamKey,
                RestrictEdit = team.RestrictEdit,
                RestrictShare = team.RestrictShare,
                RestrictView = team.RestrictView,
            };

            if (!string.IsNullOrEmpty(team.TeamRsaPrivateKey))
            {
                try
                {
                    var rsaPk = CryptoUtils.DecryptAesV1(team.TeamRsaPrivateKey.Base64UrlDecode(), teamKey);
                    t.TeamRsaPrivateKey = CryptoUtils.LoadRsaPrivateKey(rsaPk);
                }
                catch (Exception e)
                {
                    Trace.TraceError($"Decrypt team \"{t.TeamUid}\" RSA private key error:  {e.Message}");
                }
            }

            if (!string.IsNullOrEmpty(team.TeamEcPrivateKey))
            {
                try
                {
                    var ecPk = CryptoUtils.DecryptAesV2(team.TeamEcPrivateKey.Base64UrlDecode(), teamKey);
                    t.TeamEcPrivateKey = CryptoUtils.LoadEcPrivateKey(ecPk);
                }
                catch (Exception e)
                {
                    Trace.TraceError($"Decrypt team \"{t.TeamUid}\" EC private key error:  {e.Message}");
                }
            }

            return t;
        }


        private static async Task EnsureBreachWatchInitializedAsync(VaultOnline vault)
        {
            if (BreachWatch.BreachWatch.PasswordToken?.Length > 0)
            {
                return;
            }

            await BreachWatch.BreachWatch.InitializeBreachWatch(vault.Auth);
            if (BreachWatch.BreachWatch.PasswordToken?.Length == 0)
            {
                throw new BreachWatchException("BreachWatch not properly initialized.");
            }
        }


        /// <summary>
        /// Scans and stores breach watch status for a single record with specific password.
        /// This method is similar to the Python scan_and_store_record_status function.
        /// </summary>
        /// <param name="vault">The vault instance</param>
        /// <param name="recordUid">The record UID to scan</param>
        /// <param name="recordKey">The record key for encryption/decryption</param>
        /// <param name="password">The password to scan</param>
        /// <returns>The breach watch password object, or null if scanning failed</returns>
        public static async Task<BWPassword> ScanAndStoreRecordStatusAsync(
            this VaultOnline vault,
            string recordUid,
            byte[] recordKey,
            string password)
        {
            if (string.IsNullOrEmpty(password))
            {
                return null;
            }

            try
            {
                await EnsureBreachWatchInitializedAsync(vault);

                var existingBwRecord = vault.Storage.BreachWatchRecords.GetEntity(recordUid);

                byte[] euid = null;
                if (recordKey != null && existingBwRecord != null)
                {
                    try
                    {
                        var decryptedData = CryptoUtils.DecryptAesV2(existingBwRecord.Data.Base64UrlDecode(), recordKey);
                        var existingBreachWatchData = BreachWatchData.Parser.ParseFrom(decryptedData);

                        if (existingBreachWatchData.Passwords.Count > 0)
                        {
                            var existingPassword = existingBreachWatchData.Passwords
                                .FirstOrDefault(x => x.Value == password);

                            if (existingPassword != null)
                            {
                                return null;
                            }

                            var euidData = existingBreachWatchData.Passwords
                                .FirstOrDefault(x => x.Euid != null && x.Euid.Length > 0);
                            if (euidData != null)
                            {
                                euid = euidData.Euid.ToByteArray();
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Trace.TraceError($"BreachWatch data record \"{recordUid}\" decrypt error: {ex.Message}");
                    }
                }

                var scanResults = await BreachWatch.BreachWatch.ScanPasswordsAsync(
                    new List<(string Password, byte[] Euid)> { (password, euid) });

                if (scanResults.Count == 0)
                {
                    return null;
                }

                var (_, hashStatus) = scanResults[0];

                var bwPassword = new BWPassword
                {
                    Value = password,
                    Status = hashStatus.BreachDetected ? BWStatus.Breached : BWStatus.Good,
                    Euid = hashStatus.Euid ?? ByteString.Empty
                };

                var breachWatchData = new BreachWatchData();
                breachWatchData.Passwords.Add(bwPassword);

                var dataBytes = breachWatchData.ToByteArray();
                var encryptedData = CryptoUtils.EncryptAesV2(dataBytes, recordKey);

                var recordRequest = new BreachWatchRecordRequest
                {
                    RecordUid = ByteString.CopyFrom(recordUid.Base64UrlDecode()),
                    EncryptedData = ByteString.CopyFrom(encryptedData),
                    BreachWatchInfoType = BreachWatchInfoType.Record,
                    UpdateUserWhoScanned = true
                };

                var updateRequest = new BreachWatchUpdateRequest();
                updateRequest.BreachWatchRecordRequest.Add(recordRequest);

                var response = await vault.Auth.ExecuteAuthRest(
                    "breachwatch/update_record_data",
                    updateRequest,
                    typeof(global::BreachWatch.BreachWatchUpdateResponse));

                if (response is global::BreachWatch.BreachWatchUpdateResponse bwResponse && 
                    bwResponse.BreachWatchRecordStatus.Count > 0)
                {
                    var status = bwResponse.BreachWatchRecordStatus[0];
                    if (!string.IsNullOrEmpty(status.Reason))
                    {
                        throw new Exception(status.Reason);
                    }
                }

                return bwPassword;
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"BreachWatch: {ex.Message}");
                return null;
            }
        }

    }
}
