using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;
using KeeperSecurity.Utils;
using KeeperSecurity.Vault.Commands;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.Serialization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading.Tasks;
using KeeperSecurity.Storage;

namespace KeeperSecurity
{
    namespace Vault
    {
        public partial class VaultOnline
        {
            public RecordUidResolutionResult ResolveRecordHistoryUid(string uidOrTitle)
            {
                var reference = uidOrTitle?.Trim();
                if (string.IsNullOrEmpty(reference))
                {
                    return new RecordUidResolutionResult(RecordUidResolutionStatus.NotFound);
                }

                if (TryGetRecordHistoryTarget(reference, out _, out var isNsf))
                {
                    return new RecordUidResolutionResult(reference, isNsf);
                }

                var separator = reference.Replace('\\', '/').LastIndexOf('/');
                if (separator >= 0)
                {
                    return ResolveRecordHistoryPath(reference.Replace('\\', '/'), separator);
                }

                var records = KeeperRecords.Select(record =>
                        new RecordUidMatch(record.Title, record.Uid, false))
                    .Concat(KeeperNSFRecordEntries.Select(record =>
                        new RecordUidMatch(record.Title, record.RecordUid, true)))
                    .ToArray();

                return ResolveRecordHistoryMatches(records, reference, true);
            }

            private RecordUidResolutionResult ResolveRecordHistoryPath(string reference, int separator)
            {
                var folderPath = reference.Substring(0, separator).Trim('/');
                var title = reference.Substring(separator + 1);
                if (string.IsNullOrWhiteSpace(title))
                {
                    return new RecordUidResolutionResult(RecordUidResolutionStatus.NotFound);
                }

                var classicFolders = Folders.Where(folder => folder != null && !string.IsNullOrEmpty(folder.FolderUid)).ToArray();
                var classicByUid = classicFolders.ToDictionary(folder => folder.FolderUid, StringComparer.Ordinal);
                var nsfFolders = KeeperNSFFolderNodes.Where(folder => folder != null && !string.IsNullOrEmpty(folder.FolderUid)).ToArray();
                var nsfByUid = nsfFolders.ToDictionary(folder => folder.FolderUid, StringComparer.Ordinal);
                var matches = new List<RecordUidMatch>();
                foreach (var folder in classicFolders.Concat(new[] { RootFolder }))
                {
                    if (!FolderPathMatches(folder, folderPath, classicByUid)) continue;
                    foreach (var uid in folder.Records)
                    {
                        if (TryGetKeeperRecord(uid, out var record) &&
                            string.Equals(record.Title, title, StringComparison.OrdinalIgnoreCase))
                        {
                            matches.Add(new RecordUidMatch(record.Title, record.Uid, false));
                        }
                    }
                }
                foreach (var folder in nsfFolders)
                {
                    if (!FolderPathMatches(folder, folderPath, nsfByUid)) continue;
                    foreach (var uid in folder.Records)
                    {
                        if (TryGetKeeperNSFRecord(uid, out var record) &&
                            string.Equals(record.Title, title, StringComparison.OrdinalIgnoreCase))
                        {
                            matches.Add(new RecordUidMatch(record.Title, record.RecordUid, true));
                        }
                    }
                }
                if (folderPath.Length == 0)
                {
                    foreach (var record in KeeperNSFRecordEntries)
                    {
                        if (!GetKeeperNSFFoldersForRecord(record.RecordUid).Any() &&
                            string.Equals(record.Title, title, StringComparison.OrdinalIgnoreCase))
                        {
                            matches.Add(new RecordUidMatch(record.Title, record.RecordUid, true));
                        }
                    }
                }
                return ResolveRecordHistoryMatches(matches.Distinct(new RecordUidMatchComparer()), title, false);
            }

            private static bool FolderPathMatches(FolderNode folder, string path,
                IReadOnlyDictionary<string, FolderNode> byUid)
            {
                var parts = new List<string>();
                var visited = new HashSet<string>(StringComparer.Ordinal);
                for (var current = folder; current != null && visited.Add(current.FolderUid ?? "");)
                {
                    if (!string.IsNullOrEmpty(current.FolderUid)) parts.Add(current.Name);
                    current = !string.IsNullOrEmpty(current.ParentUid) && byUid.TryGetValue(current.ParentUid, out var parent)
                        ? parent : null;
                }
                parts.Reverse();
                return string.Equals(string.Join("/", parts), path, StringComparison.OrdinalIgnoreCase);
            }

            private static RecordUidResolutionResult ResolveRecordHistoryMatches(
                IEnumerable<RecordUidMatch> records, string reference, bool allowPartial)
            {
                var exact = records.Where(record =>
                    string.Equals(record.Title, reference, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (exact.Length == 1)
                {
                    return new RecordUidResolutionResult(exact[0].Uid, exact[0].IsNsf);
                }
                if (exact.Length > 1)
                {
                    return new RecordUidResolutionResult(RecordUidResolutionStatus.Ambiguous, exact);
                }

                if (!allowPartial) return new RecordUidResolutionResult(RecordUidResolutionStatus.NotFound);

                var partial = records.Where(record => record.Title?.IndexOf(
                    reference, StringComparison.OrdinalIgnoreCase) >= 0).ToArray();
                if (partial.Length == 1)
                {
                    return new RecordUidResolutionResult(partial[0].Uid, partial[0].IsNsf);
                }
                return partial.Length > 1
                    ? new RecordUidResolutionResult(RecordUidResolutionStatus.Ambiguous, partial)
                    : new RecordUidResolutionResult(RecordUidResolutionStatus.NotFound);
            }

            private sealed class RecordUidMatchComparer : IEqualityComparer<RecordUidMatch>
            {
                public bool Equals(RecordUidMatch x, RecordUidMatch y) =>
                    string.Equals(x?.Uid, y?.Uid, StringComparison.Ordinal);

                public int GetHashCode(RecordUidMatch value) =>
                    StringComparer.Ordinal.GetHashCode(value?.Uid ?? "");
            }

            private bool TryGetRecordHistoryTarget(string recordUid, out byte[] recordKey, out bool isNsf)
            {
                if (TryGetKeeperNSFRecord(recordUid, out var nsf))
                {
                    recordKey = nsf.RecordKey;
                    isNsf = true;
                    return true;
                }
                if (TryGetKeeperRecord(recordUid, out var classic))
                {
                    recordKey = classic.RecordKey;
                    isNsf = false;
                    return true;
                }
                recordKey = null;
                isNsf = false;
                return false;
            }

            public async Task<RecordHistory[]> GetRecordHistory(string recordUid)
            {
                var result = await TryGetRecordHistory(recordUid).ConfigureAwait(false);
                if (result.Error != null) throw new VaultException(result.Error);
                return result.History;
            }

            public async Task<RecordHistoryLoadResult> TryGetRecordHistory(string recordUid)
            {
                if (string.IsNullOrWhiteSpace(recordUid) ||
                    !TryGetRecordHistoryTarget(recordUid, out var recordKey, out _))
                {
                    return new RecordHistoryLoadResult($"Record UID {recordUid} not found");
                }
                if (recordKey == null || recordKey.Length == 0)
                {
                    return new RecordHistoryLoadResult($"Record key for UID {recordUid} is unavailable");
                }

                var rs = await FetchRecordHistoryResponseAsync(Auth, recordUid)
                .ConfigureAwait(false);

                var history = ParseRecordHistory(recordKey, rs.History);
                history.Reverse();
                return new RecordHistoryLoadResult(history.ToArray());
            }

            public async Task RestoreNsfRecordRevision(string recordUid, RecordHistory revision)
            {
                if (revision?.KeeperRecord is not TypedRecord typed ||
                    !string.Equals(typed.Uid, recordUid, StringComparison.Ordinal))
                {
                    throw new VaultException("NSF history revision does not match the current record");
                }
                if (!TryGetRecordHistoryTarget(recordUid, out var recordKey, out var isNsf) ||
                    !isNsf || recordKey == null || recordKey.Length == 0)
                {
                    throw new VaultException($"NSF record '{recordUid}' or its record key is unavailable");
                }

                // NSF restore writes historical typed content as a new revision.
                // Use the current record key even if the historical entry used an older key.
                typed.RecordKey = recordKey;
                await UpdateRecord(typed).ConfigureAwait(false);
                QueueRevisionRestored(recordUid);
            }

            public async Task RestoreClassicRecordRevision(string recordUid, RecordHistory revision)
            {
                if (revision?.KeeperRecord == null ||
                    !string.Equals(revision.KeeperRecord.Uid, recordUid, StringComparison.Ordinal))
                {
                    throw new VaultException("Record history revision does not match the current record");
                }
                if (!TryGetKeeperRecord(recordUid, out var current) ||
                    current.RecordKey == null || current.RecordKey.Length == 0)
                {
                    throw new VaultException($"Record '{recordUid}' or its record key is unavailable");
                }

                var record = revision.KeeperRecord;
                record.Revision = current.Revision;
                record.RecordKey = current.RecordKey;
                await UpdateRecord(record).ConfigureAwait(false);
                QueueRevisionRestored(recordUid);
            }

            private void QueueRevisionRestored(string recordUid)
            {
                Auth.ScheduleAuditEventLogging("revision_restored", new AuditEventInput { RecordUid = recordUid });
            }

            internal static async Task<GetRecordHistoryResponse> FetchRecordHistoryResponseAsync(
            IAuthentication auth,
            string recordUid)
            {
                var rq = new GetRecordHistoryCommand
                {
                    RecordUid = recordUid,
                };
                return await auth
                .ExecuteAuthCommand<GetRecordHistoryCommand, GetRecordHistoryResponse>(rq)
                .ConfigureAwait(false);
            }

            private static List<RecordHistory> ParseRecordHistory(byte[] recordKey, RecordHistoryStorage[] historyEntries)
            {
                var history = new List<RecordHistory>();
                foreach (var rh in historyEntries ?? Array.Empty<RecordHistoryStorage>())
                {
                    try
                    {
                        var record = rh?.Load(recordKey);
                        if (record == null)
                        {
                            Debug.WriteLine("Skipping unsupported record history revision.");
                            continue;
                        }
                        history.Add(new RecordHistory
                        {
                            KeeperRecord = record,
                            Username = rh.Username,
                            Revision = rh.Revision,
                        });
                    }
                    catch (Exception)
                    {
                        // A revision may use an older key or unsupported data format.
                        // Never log record data or exception details from secret-bearing history.
                        Debug.WriteLine("Skipping unreadable record history revision.");
                    }
                }
                for (var i = 1; i < history.Count; i++)
                {
                    var r1 = history[i].KeeperRecord;
                    var r2 = history[i - 1].KeeperRecord;
                    history[i].RecordChange = RecordHistoryUtils.GetRecordChanges(r1, r2);
                }

                return history;
            }
        }
        public enum RecordUidResolutionStatus
        {
            Found,
            NotFound,
            Ambiguous
        }

        public sealed class RecordHistoryLoadResult
        {
            internal RecordHistoryLoadResult(RecordHistory[] history)
            {
                History = history;
            }

            internal RecordHistoryLoadResult(string error)
            {
                Error = error;
                History = Array.Empty<RecordHistory>();
            }

            public RecordHistory[] History { get; }
            public string Error { get; }
        }

        public sealed class RecordUidMatch
        {
            internal RecordUidMatch(string title, string uid, bool isNsf)
            {
                Title = title;
                Uid = uid;
                IsNsf = isNsf;
            }

            public string Title { get; }
            public string Uid { get; }
            public bool IsNsf { get; }
        }

        public sealed class RecordUidResolutionResult
        {
            internal RecordUidResolutionResult(string uid, bool isNsf)
            {
                Status = RecordUidResolutionStatus.Found;
                Uid = uid;
                IsNsf = isNsf;
                Matches = Array.Empty<RecordUidMatch>();
            }

            internal RecordUidResolutionResult(RecordUidResolutionStatus status, IReadOnlyList<RecordUidMatch> matches = null)
            {
                Status = status;
                Matches = matches ?? Array.Empty<RecordUidMatch>();
            }

            public RecordUidResolutionStatus Status { get; }
            public string Uid { get; }
            public bool IsNsf { get; }
            public IReadOnlyList<RecordUidMatch> Matches { get; }
        }

        public static class RecordHistoryValueFormatter
        {
            private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
            {
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };

            public static string FieldToText(ITypedField field)
            {
                if (field == null) return "";
                var values = new List<string>();
                for (var i = 0; i < field.Count; i++)
                {
                    var value = field.GetValueAt(i);
                    if (value != null) values.Add(ValueToText(value));
                }
                return string.Join("\n", values);
            }

            public static string ValueToText(object value)
            {
                if (value == null) return "";
                if (value is string text) return text;
                if (value is IDictionary || value is IEnumerable)
                {
                    try
                    {
                        return JsonSerializer.Serialize(value, value.GetType(), JsonOptions);
                    }
                    catch (NotSupportedException)
                    {
                        return value.ToString();
                    }
                }
                return value.ToString();
            }
        }

        internal static class RecordHistoryUtils
        {
            internal static RecordChange GetRecordChanges(KeeperRecord r1, KeeperRecord r2)
            {
                RecordChange change = 0;
                if (!string.Equals(r1.ExtractType(), r2.ExtractType()))
                {
                    change |= RecordChange.RecordType;
                }
                if (!string.Equals(r1.ExtractTitle(), r2.ExtractTitle()))
                {
                    change |= RecordChange.Title;
                }
                if (!string.Equals(r1.ExtractLogin(), r2.ExtractLogin()))
                {
                    change |= RecordChange.Login;
                }
                if (!string.Equals(r1.ExtractPassword(), r2.ExtractPassword()))
                {
                    change |= RecordChange.Password;
                }
                if (!string.Equals(r1.ExtractUrl(), r2.ExtractUrl()))
                {
                    change |= RecordChange.Url;
                }
                if (!string.Equals(r1.ExtractNotes(), r2.ExtractNotes()))
                {
                    change |= RecordChange.Notes;
                }
                if (!string.Equals(r1.ExtractTotp(), r2.ExtractTotp()))
                {
                    change |= RecordChange.Totp;
                }
                if (!string.Equals(r1.ExtractHost(), r2.ExtractHost()))
                {
                    change |= RecordChange.Hostname;
                }
                if (!string.Equals(r1.ExtractAddress(), r2.ExtractAddress()))
                {
                    change |= RecordChange.Address;
                }
                if (!string.Equals(r1.ExtractCard(), r2.ExtractCard()))
                {
                    change |= RecordChange.PaymentCard;
                }
                if (!string.Equals(r1.ExtractCustomFields(), r2.ExtractCustomFields()))
                {
                    change |= RecordChange.CustomField;
                }
                if (!string.Equals(r1.ExtractAttachments(), r2.ExtractAttachments()))
                {
                    change |= RecordChange.File;
                }

                return change;
            }

            private static string ExtractType(this KeeperRecord record)
            {
                return record switch
                {
                    null => null,
                    PasswordRecord => "legacy",
                    TypedRecord tr => tr.TypeName,
                    ApplicationRecord => "app",
                    _ => "",
                };
            }
            private static string ExtractTitle(this KeeperRecord record)
            {
                return record?.Title;
            }



            private static string ExtractHost(this KeeperRecord record)
            {
                switch (record)
                {
                    case null:
                        return null;
                    case TypedRecord tr when tr.FindTypedField("host", null, out var rf):
                    {
                        var totp = rf.GetExternalValue();
                        if (!string.IsNullOrEmpty(totp))
                        {
                            Debug.WriteLine(totp);
                        }
                        return totp;
                    }
                    default:
                        return "";
                }
            }

            private static string ExtractAddress(this KeeperRecord record)
            {
                switch (record)
                {
                    case null:
                        return null;
                    case TypedRecord tr when tr.FindTypedField("address", null, out var rf):
                    {
                        var totp = rf.GetExternalValue();
                        if (!string.IsNullOrEmpty(totp))
                        {
                            Debug.WriteLine(totp);
                        }
                        return totp;
                    }
                    default:
                        return "";
                }
            }

            private static string ExtractCard(this KeeperRecord record)
            {
                switch (record)
                {
                    case null:
                        return null;
                    case TypedRecord tr when tr.FindTypedField("paymentCard", null, out var rf):
                    {
                        var totp = rf.GetExternalValue();
                        if (!string.IsNullOrEmpty(totp))
                        {
                            Debug.WriteLine(totp);
                        }
                        return totp;
                    }
                    default:
                        return "";
                }
            }

            private static string ExtractCustomFields(this KeeperRecord record)
            {
                if (record == null) return null;
                List<string> values = null;

                switch (record)
                {
                    case PasswordRecord pr:
                    {
                        if ((pr.Custom?.Count ?? 0) > 0)
                        {
                            values = new List<string>();
                            foreach (var cf in pr.Custom)
                            {
                                values.Add($"$text.{cf.Name}:{cf.Value}");
                            }
                        }

                        break;
                    }
                    case TypedRecord tr:
                    {
                        if ((tr.Custom?.Count ?? 0) > 0)
                        {
                            values = new List<string>();
                            foreach (var cf in tr.Custom)
                            {
                                values.Add($"${cf.FieldName}.{cf.FieldLabel ?? string.Empty}:{cf.GetExternalValue()}");
                            }
                        }

                        break;
                    }
                }

                if (values == null || values.Count <= 0) return "";

                values.Sort();
                return string.Join("\n", values);
            }

            private static string ExtractAttachments(this KeeperRecord record)
            {
                if (record == null) return null;
                List<string> values = null;

                switch (record)
                {
                    case PasswordRecord pr:
                    {
                        if ((pr.Attachments?.Count ?? 0) > 0)
                        {
                            values = new List<string>();
                            foreach (var atta in pr.Attachments)
                            {
                                values.Add(atta.Id);
                            }
                        }

                        break;
                    }
                    case TypedRecord tr:
                    {
                        if (tr.FindTypedField("fileRef", null, out var rf))
                        {
                            values = new List<string>();
                            for (int i = 0; i < rf.Count; i++)
                            {
                                var v = rf.GetValueAt(i);
                                if (v is string s)
                                {
                                    values.Add(s);
                                }
                            }
                        }

                        break;
                    }
                }

                if (values == null || values.Count <= 0) return "";
                values.Sort();
                return string.Join("\n", values);
            }
        }

        namespace Commands
        {
            [DataContract]
            internal class GetRecordHistoryCommand : AuthenticatedCommand
            {
                public GetRecordHistoryCommand() : base("get_record_history")
                {
                }

                [DataMember(Name = "record_uid")]
                public string RecordUid;

                [DataMember(Name = "client_time")]
                public long ClientTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            }

            [DataContract]
            public class RecordHistoryStorage : IStorageRecord
            {
                [DataMember(Name = "record_uid")]
                public string RecordUid { get; internal set; }
                [DataMember(Name = "user_name")]
                public string Username { get; internal set; }
                [DataMember(Name = "client_version")]
                public string ClientVersion;
                [DataMember(Name = "version")]
                public int Version { get; internal set; }
                [DataMember(Name = "revision")]
                public long Revision { get; internal set; }
                [DataMember(Name = "shared")]
                public bool Shared { get; set; }
                [DataMember(Name = "client_modified_time")]
                internal double _client_modified_time;
                public long ClientModifiedTime => (long) _client_modified_time;
                [DataMember(Name = "data")]
                public string Data { get; internal set; }
                [DataMember(Name = "extra")]
                public string Extra { get; internal set; }
                [DataMember(Name = "udata")]
                internal SyncDownRecordUData udata;
                public string Udata => udata != null ? Encoding.UTF8.GetString(JsonUtils.DumpJson(udata)) : null;

                public bool Owner { get; set; }
                string IUid.Uid => RecordUid;
            }

            [DataContract]
            internal class GetRecordHistoryResponse : KeeperApiResponse
            {
                [DataMember(Name = "history")]
                public RecordHistoryStorage[] History;
            }

        }
    }
}
