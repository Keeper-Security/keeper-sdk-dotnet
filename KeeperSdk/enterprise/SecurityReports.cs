using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Authentication;
using Enterprise;
using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Utils;

namespace KeeperSecurity.Enterprise
{
    public static class BreachWatchReportLicenseExtensions
    {
        public static bool IsBreachWatchReportEnabled(this IAuthentication auth)
        {
            var license = auth?.AuthContext?.License;
            return license?.BreachWatchEnabled == true && !license.BreachWatchFeatureDisable;
        }
    }

    /// <summary>Options for enterprise security and BreachWatch reports.</summary>
    public sealed class SecurityAuditReportRequest
    {
        public IReadOnlyCollection<long> NodeIds { get; set; }
        public IReadOnlyCollection<string> Nodes { get; set; }
        public bool ShowUpdated { get; set; }
        public bool Save { get; set; }
        public bool AttemptFix { get; set; }
        public bool RecordDetails { get; set; }
        public bool Debug { get; set; }
        public string ScoreType { get; set; } = "default";
    }

    /// <summary>Per-user security and BreachWatch summary.</summary>
    public sealed class SecurityAuditReportRow
    {
        public string Email { get; set; }
        public string Name { get; set; }
        public string SyncPending { get; set; }
        public int Weak { get; set; }
        public int Fair { get; set; }
        public int Medium { get; set; }
        public int Strong { get; set; }
        public int Reused { get; set; }
        public int Unique { get; set; }
        public int SecurityScore { get; set; }
        public string TwoFactorChannel { get; set; }
        public string Node { get; set; }
        public int AtRisk { get; set; }
        public int Passed { get; set; }
        public int Ignored { get; set; }
    }

    /// <summary>Password strength for one record in an enterprise vault.</summary>
    public sealed class SecurityAuditRecordDetailRow
    {
        public string Email { get; set; }
        public string Name { get; set; }
        public string RecordUid { get; set; }
        public int Strength { get; set; }
        public string StrengthCategory { get; set; }
        public string Node { get; set; }
    }

    /// <summary>Decrypted incremental changes for one vault owner.</summary>
    public sealed class SecurityAuditDebugRow
    {
        public string VaultOwner { get; set; }
        public IReadOnlyList<Dictionary<string, object>> OldIncrementalData { get; set; }
        public IReadOnlyList<Dictionary<string, object>> CurrentIncrementalData { get; set; }
    }

    /// <summary>A user security report that could not be decrypted.</summary>
    public sealed class SecurityAuditDecryptionError
    {
        public string Email { get; set; }
        public string Reason { get; set; }
    }

    /// <summary>Security report rows and any updates prepared for saving.</summary>
    public sealed class SecurityAuditReportResult
    {
        public IReadOnlyList<SecurityAuditReportRow> Rows { get; internal set; }
        public IReadOnlyList<SecurityAuditRecordDetailRow> RecordDetails { get; internal set; }
        public IReadOnlyList<SecurityAuditDebugRow> DebugRows { get; internal set; }
        public IReadOnlyList<long> InvalidUserIds { get; internal set; }
        public IReadOnlyList<SecurityAuditDecryptionError> DecryptionErrors { get; internal set; }
        public int SaveBuildFailures { get; internal set; }
        public bool IncrementalErrors { get; internal set; }
        internal IReadOnlyList<SecurityReport> UpdatedReports { get; set; }
    }

    [DataContract]
    internal sealed class DecryptedSecurityReport
    {
        [DataMember(Name = "securityAuditStats")] public SecurityStats SecurityAuditStats { get; set; }
        [DataMember(Name = "bwStats")] public BreachWatchStats BwStats { get; set; }
        [DataMember(Name = "weak_record_passwords")] public int WeakRecordPasswords { get; set; }
        [DataMember(Name = "fair_record_passwords")] public int FairRecordPasswords { get; set; }
        [DataMember(Name = "medium_record_passwords")] public int MediumRecordPasswords { get; set; }
        [DataMember(Name = "strong_record_passwords")] public int StrongRecordPasswords { get; set; }
        [DataMember(Name = "total_record_passwords")] public int TotalRecordPasswords { get; set; }
    }

    [DataContract]
    internal sealed class SecurityStats
    {
        [DataMember(Name = "weak_record_passwords")] public int WeakRecordPasswords { get; set; }
        [DataMember(Name = "fair_record_passwords")] public int FairRecordPasswords { get; set; }
        [DataMember(Name = "medium_record_passwords")] public int MediumRecordPasswords { get; set; }
        [DataMember(Name = "strong_record_passwords")] public int StrongRecordPasswords { get; set; }
        [DataMember(Name = "total_record_passwords")] public int TotalRecordPasswords { get; set; }
    }

    [DataContract]
    internal sealed class BreachWatchStats
    {
        [DataMember(Name = "passed_records")] public int PassedRecords { get; set; }
        [DataMember(Name = "at_risk_records")] public int AtRiskRecords { get; set; }
        [DataMember(Name = "ignored_records")] public int IgnoredRecords { get; set; }
    }

    /// <summary>Enterprise security audit report operations.</summary>
    public static class SecurityAuditReportExtensions
    {
        private static readonly string[] SecurityScoreKeys =
        {
            "weak_record_passwords", "fair_record_passwords", "medium_record_passwords",
            "strong_record_passwords", "total_record_passwords", "unique_record_passwords"
        };
        private static readonly string[] BreachWatchScoreKeys = { "passed_records", "at_risk_records", "ignored_records" };

        /// <summary>Get current or locally recalculated enterprise security scores.</summary>
        public static async Task<SecurityAuditReportResult> GetSecurityAuditReportAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, SecurityAuditReportRequest request = null)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (data == null) throw new ArgumentNullException(nameof(data));
            request ??= new SecurityAuditReportRequest();
            var scoreType = request.ScoreType ?? "default";
            if (!string.Equals(scoreType, "default", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(scoreType, "strong_passwords", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Score type must be default or strong_passwords.", nameof(request));
            var treeKey = enterprise.TreeKey;
            if (treeKey == null || treeKey.Length == 0) throw new EnterpriseException("Enterprise tree key is not available.");
            var selectedNodeIds = request.NodeIds == null ? null : new HashSet<long>(request.NodeIds);
            if (request.Nodes != null && request.Nodes.Count > 0)
            {
                selectedNodeIds ??= new HashSet<long>();
                var children = data.Nodes.GroupBy(x => x.ParentNodeId)
                    .ToDictionary(x => x.Key, x => x.Select(node => node.Id).ToArray());
                foreach (var name in request.Nodes.Where(x => !string.IsNullOrWhiteSpace(x)))
                {
                    var matches = long.TryParse(name.Trim(), out var nodeId)
                        ? data.Nodes.Where(x => x.Id == nodeId).ToArray()
                        : data.Nodes.Where(x => string.Equals(x.DisplayName, name.Trim(),
                            StringComparison.OrdinalIgnoreCase)).ToArray();
                    if (matches.Length != 1)
                        throw new ArgumentException(matches.Length == 0
                            ? $"Node '{name}' was not found." : $"Node '{name}' is ambiguous; use its ID.",
                            nameof(request));
                    var root = matches[0];
                    var pending = new Queue<long>();
                    var visited = new HashSet<long>();
                    pending.Enqueue(root.Id);
                    while (pending.Count > 0)
                    {
                        var id = pending.Dequeue();
                        if (!visited.Add(id)) continue;
                        selectedNodeIds.Add(id);
                        if (children.TryGetValue(id, out var descendants))
                            foreach (var childId in descendants) pending.Enqueue(childId);
                    }
                }
            }
            RsaPrivateKey rsaKey = null;
            EcPrivateKey ecKey = null;
            if (enterprise.RsaPrivateKey?.Length > 0) rsaKey = CryptoUtils.LoadRsaPrivateKey(enterprise.RsaPrivateKey);
            if (enterprise.EcPrivateKey?.Length > 0) ecKey = CryptoUtils.LoadEcPrivateKey(enterprise.EcPrivateKey);
            var rows = new List<SecurityAuditReportRow>();
            var debugRows = new List<SecurityAuditDebugRow>();
            var invalid = new List<long>();
            var decryptionErrors = new List<SecurityAuditDecryptionError>();
            var updates = new List<SecurityReport>();
            var saveFailures = 0;
            var incrementalErrors = false;
            var fromPage = 0L;
            var pages = new HashSet<long>();
            while (pages.Add(fromPage))
            {
                var response = await enterprise.Auth.ExecuteAuthRest<SecurityReportRequest, SecurityReportResponse>(
                    "enterprise/get_security_report_data", new SecurityReportRequest { FromPage = fromPage });
                if (response == null) throw new EnterpriseException("Security report request returned no response.");
                if (rsaKey == null && response.EnterprisePrivateKey?.Length > 0)
                    rsaKey = CryptoUtils.LoadRsaPrivateKey(CryptoUtils.DecryptAesV2(response.EnterprisePrivateKey.ToByteArray(), treeKey));
                if (ecKey == null && response.EnterpriseEccPrivateKey?.Length > 0)
                    ecKey = CryptoUtils.LoadEcPrivateKey(CryptoUtils.DecryptAesV2(response.EnterpriseEccPrivateKey.ToByteArray(), treeKey));
                foreach (var security in response.SecurityReport)
                {
                    if (!data.TryGetUserById(security.EnterpriseUserId, out var user)) continue;
                    if (selectedNodeIds != null && !selectedNodeIds.Contains(user.ParentNodeId)) continue;
                    Dictionary<string, int> values;
                    try
                    {
                        values = security.EncryptedReportData?.Length > 0
                            ? FlattenReportData(Encoding.UTF8.GetString(CryptoUtils.DecryptAesV2(security.EncryptedReportData.ToByteArray(), treeKey)),
                                security.NumberOfReusedPassword)
                            : SecurityScoreKeys.Concat(BreachWatchScoreKeys).ToDictionary(x => x, _ => 0);
                    }
                    catch (Exception error) when (error is CryptographicException || error is JsonException ||
                        error is ArgumentException || error is InvalidOperationException)
                    {
                        invalid.Add(security.EnterpriseUserId);
                        decryptionErrors.Add(new SecurityAuditDecryptionError
                        {
                            Email = user.Email ?? security.EnterpriseUserId.ToString(),
                            Reason = "Security report data could not be decrypted."
                        });
                        continue;
                    }
                    var userIncrementalErrors = false;
                    if ((request.ShowUpdated || request.Save || request.Debug) && security.SecurityReportIncrementalData.Count > 0)
                    {
                        var oldValues = new List<Dictionary<string, object>>();
                        var currentValues = new List<Dictionary<string, object>>();
                        try
                        {
                            values = ApplyIncrementalUpdates(values, security, rsaKey, ecKey, ref userIncrementalErrors,
                            request.Debug ? (oldData, currentData) =>
                            {
                                oldValues.Add(oldData);
                                currentValues.Add(currentData);
                            } : null);
                        }
                        catch (Exception error) when (error is CryptographicException || error is JsonException ||
                            error is ArgumentException || error is InvalidOperationException)
                        {
                            userIncrementalErrors = true;
                            decryptionErrors.Add(new SecurityAuditDecryptionError
                            {
                                Email = user.Email ?? security.EnterpriseUserId.ToString(),
                                Reason = "Incremental security data could not be applied."
                            });
                        }
                        if (request.Debug)
                            debugRows.Add(new SecurityAuditDebugRow
                            {
                                VaultOwner = user.Email, OldIncrementalData = oldValues,
                                CurrentIncrementalData = currentValues
                            });
                        if (userIncrementalErrors)
                        {
                            incrementalErrors = true;
                            invalid.Add(security.EnterpriseUserId);
                            continue;
                        }
                        values["unique_record_passwords"] = values["total_record_passwords"] - security.NumberOfReusedPassword;
                    }
                    var total = Get(values, "total_record_passwords");
                    var unique = Get(values, "unique_record_passwords");
                    if (request.AttemptFix && unique < 0 && total > 0)
                    {
                        invalid.Add(security.EnterpriseUserId);
                        continue;
                    }
                    var strong = Get(values, "strong_record_passwords");
                    var twoFactorOn = security.TwoFactor != "two_factor_disabled";
                    var score = string.Equals(scoreType, "strong_passwords", StringComparison.OrdinalIgnoreCase)
                        ? (int)(100 * GetStrongByTotal(total, strong))
                        : (int)(100 * Math.Round(GetSecurityScore(total, strong, unique, twoFactorOn), 2));
                    rows.Add(new SecurityAuditReportRow
                    {
                        Email = user.Email ?? security.EnterpriseUserId.ToString(), Name = user.DisplayName ?? user.Email,
                        SyncPending = total == 0 && security.NumberOfReusedPassword != 0 ? "True" : "",
                        Weak = Get(values, "weak_record_passwords"), Fair = Get(values, "fair_record_passwords"),
                        Medium = Get(values, "medium_record_passwords"), Strong = strong,
                        Reused = security.NumberOfReusedPassword, Unique = unique, SecurityScore = score,
                        TwoFactorChannel = twoFactorOn ? "On" : "Off", Node = NodePath(data, user.ParentNodeId),
                        AtRisk = Get(values, "at_risk_records"), Passed = Get(values, "passed_records"),
                        Ignored = Get(values, "ignored_records")
                    });
                    if (request.Save && !userIncrementalErrors)
                    {
                        try
                        {
                            updates.Add(new SecurityReport
                            {
                                Revision = response.AsOfRevision, EnterpriseUserId = security.EnterpriseUserId,
                                EncryptedReportData = ByteString.CopyFrom(CryptoUtils.EncryptAesV2(
                                    Encoding.UTF8.GetBytes(FormatReportData(values)), treeKey))
                            });
                        }
                        catch (Exception error) when (error is CryptographicException || error is JsonException ||
                            error is ArgumentException || error is InvalidOperationException)
                        {
                            saveFailures++;
                            decryptionErrors.Add(new SecurityAuditDecryptionError
                            {
                                Email = user.Email ?? security.EnterpriseUserId.ToString(),
                                Reason = "Security report data could not be encrypted."
                            });
                        }
                    }
                }
                if (response.Complete) break;
                var nextPage = response.ToPage + 1;
                if (nextPage <= fromPage) throw new EnterpriseException("Security report pagination did not advance.");
                fromPage = nextPage;
            }
            var details = new List<SecurityAuditRecordDetailRow>();
            if (request.RecordDetails)
            {
                var userRows = rows.Where(x => !string.IsNullOrEmpty(x.Email))
                    .GroupBy(x => x.Email, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(x => x.Key, x => x.First(), StringComparer.OrdinalIgnoreCase);
                var userById = data.Users.Where(x => userRows.ContainsKey(x.Email ?? ""))
                    .ToDictionary(x => x.Id, x => userRows[x.Email]);
                var token = ByteString.Empty;
                var seenTokens = new HashSet<string>();
                while (seenTokens.Add(token.ToBase64()))
                {
                    var detailResponse = await enterprise.Auth.ExecuteAuthRest<IncrementalSecurityDataRequest, IncrementalSecurityDataResponse>(
                        "enterprise/get_incremental_security_data", new IncrementalSecurityDataRequest { ContinuationToken = token });
                    if (detailResponse == null) throw new EnterpriseException("Incremental security data request returned no response.");
                    foreach (var entry in detailResponse.SecurityReportIncrementalData)
                    {
                        if (!userById.TryGetValue(entry.EnterpriseUserId, out var owner) || entry.RecordUid.IsEmpty) continue;
                        Dictionary<string, object> decrypted;
                        try
                        {
                            decrypted = DecryptSecurityData(entry.CurrentSecurityData, entry.CurrentDataEncryptionType, rsaKey, ecKey);
                        }
                        catch (Exception error) when (error is CryptographicException || error is JsonException ||
                            error is ArgumentException || error is InvalidOperationException)
                        {
                            decryptionErrors.Add(new SecurityAuditDecryptionError
                            {
                                Email = owner.Email, Reason = "Record security data could not be decrypted."
                            });
                            invalid.Add(entry.EnterpriseUserId);
                            updates.RemoveAll(x => x.EnterpriseUserId == entry.EnterpriseUserId);
                            continue;
                        }
                        if (decrypted == null || !decrypted.TryGetValue("strength", out var value) ||
                            !int.TryParse(value?.ToString(), out var strength)) continue;
                        details.Add(new SecurityAuditRecordDetailRow
                        {
                            Email = owner.Email, Name = owner.Name, RecordUid = entry.RecordUid.ToByteArray().Base64UrlEncode(),
                            Strength = strength, StrengthCategory = strength >= 80 ? "strong" : strength >= 60 ? "medium" : strength >= 40 ? "fair" : "weak",
                            Node = owner.Node
                        });
                    }
                    if (detailResponse.ContinuationToken.IsEmpty) break;
                    token = detailResponse.ContinuationToken;
                }
            }
            return new SecurityAuditReportResult
            {
                Rows = rows, RecordDetails = details, DebugRows = debugRows,
                InvalidUserIds = invalid, DecryptionErrors = decryptionErrors, UpdatedReports = updates,
                SaveBuildFailures = saveFailures, IncrementalErrors = incrementalErrors
            };
        }

        /// <summary>Save recalculated security scores returned by <see cref="GetSecurityAuditReportAsync"/>.</summary>
        public static async Task SyncSecurityDataAsync(this EnterpriseLoader enterprise, SecurityAuditReportResult report)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (report == null) throw new ArgumentNullException(nameof(report));
            if (report.IncrementalErrors || report.SaveBuildFailures > 0)
                throw new EnterpriseException("Security data contains errors; scores were not saved.");
            if (report.UpdatedReports == null || report.UpdatedReports.Count == 0) return;
            var command = new SecurityReportSaveRequest();
            command.SecurityReport.AddRange(report.UpdatedReports);
            await enterprise.Auth.ExecuteAuthRest("enterprise/save_summary_security_report", command);
        }

        /// <summary>Clear invalid security data in API-sized batches.</summary>
        public static async Task ClearSecurityDataAsync(this EnterpriseLoader enterprise,
            IEnumerable<long> userIds, ClearSecurityDataType clearType, bool allUsers = false)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (allUsers)
            {
                await enterprise.Auth.ExecuteAuthRest("enterprise/clear_security_data",
                    new ClearSecurityDataRequest { Type = clearType, AllUsers = true });
                return;
            }
            var ids = userIds?.Distinct().ToArray() ?? throw new ArgumentNullException(nameof(userIds));
            for (var offset = 0; offset < ids.Length; offset += 999)
            {
                var command = new ClearSecurityDataRequest { Type = clearType };
                command.EnterpriseUserId.AddRange(ids.Skip(offset).Take(999));
                await enterprise.Auth.ExecuteAuthRest("enterprise/clear_security_data", command);
            }
        }

        /// <summary>Request a security data sync for named enterprise vault owners.</summary>
        public static async Task<int> RunSecurityAuditSyncAsync(this EnterpriseLoader enterprise,
            EnterpriseData data, IReadOnlyCollection<string> emails, ClearSecurityDataType clearType)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (data == null) throw new ArgumentNullException(nameof(data));
            if (emails == null || emails.Count == 0)
                throw new ArgumentException("At least one vault owner email is required.", nameof(emails));
            var all = emails.Any(x => string.Equals(x, "@all", StringComparison.OrdinalIgnoreCase));
            if (all && emails.Count != 1)
                throw new ArgumentException("@all cannot be combined with email addresses.", nameof(emails));
            if (all)
            {
                await enterprise.ClearSecurityDataAsync(Array.Empty<long>(), clearType, allUsers: true);
                return data.Users.Count();
            }
            var ids = new HashSet<long>();
            foreach (var email in emails)
            {
                if (string.IsNullOrWhiteSpace(email) || !data.TryGetUserByEmail(email, out var user))
                    throw new ArgumentException($"Enterprise user '{email}' was not found.", nameof(emails));
                ids.Add(user.Id);
            }
            await enterprise.ClearSecurityDataAsync(ids, clearType);
            return ids.Count;
        }

        private static Dictionary<string, int> FlattenReportData(string json, int numReusedPws)
        {
            var parsed = JsonUtils.ParseJson<DecryptedSecurityReport>(Encoding.UTF8.GetBytes(json));
            var secStats = parsed?.SecurityAuditStats;
            var bwStats = parsed?.BwStats;
            bool hasSecStats = secStats != null;

            int GetVal(
                Func<DecryptedSecurityReport, int> fromTop,
                Func<SecurityStats, int> fromSec,
                Func<BreachWatchStats, int> fromBw)
            {
                var topVal = parsed != null ? fromTop(parsed) : 0;
                if (topVal != 0) return topVal;
                if (secStats != null)
                {
                    var secVal = fromSec(secStats);
                    if (secVal != 0) return secVal;
                }
                if (bwStats != null && fromBw != null)
                    return fromBw(bwStats);
                return 0;
            }

            var weak = GetVal(d => d.WeakRecordPasswords, s => s.WeakRecordPasswords, null);
            var fair = GetVal(d => d.FairRecordPasswords, s => s.FairRecordPasswords, null);
            var medium = GetVal(d => d.MediumRecordPasswords, s => s.MediumRecordPasswords, null);
            var strong = GetVal(d => d.StrongRecordPasswords, s => s.StrongRecordPasswords, null);
            var total = GetVal(d => d.TotalRecordPasswords, s => s.TotalRecordPasswords, null);
            var unique = total - numReusedPws;
            var passed = bwStats?.PassedRecords ?? 0;
            var atRisk = bwStats?.AtRiskRecords ?? 0;
            var ignored = bwStats?.IgnoredRecords ?? 0;

            if (!hasSecStats)
                medium = total - weak - strong;

            return new Dictionary<string, int>
            {
                ["weak_record_passwords"] = weak,
                ["fair_record_passwords"] = fair,
                ["medium_record_passwords"] = medium,
                ["strong_record_passwords"] = strong,
                ["total_record_passwords"] = total,
                ["unique_record_passwords"] = unique,
                ["passed_records"] = passed,
                ["at_risk_records"] = atRisk,
                ["ignored_records"] = ignored
            };
        }

        private static Dictionary<string, int> ApplyIncrementalUpdates(
            Dictionary<string, int> data,
            SecurityReport sr,
            RsaPrivateKey rsaKey,
            EcPrivateKey ecKey,
            ref bool hasErrors,
            Action<Dictionary<string, object>, Dictionary<string, object>> observe = null)
        {
            var updatedData = new Dictionary<string, int>(data);
            foreach (var incData in sr.SecurityReportIncrementalData)
            {
                var oldData = DecryptSecurityData(incData.OldSecurityData, incData.OldDataEncryptionType, rsaKey, ecKey);
                var currData = DecryptSecurityData(incData.CurrentSecurityData, incData.CurrentDataEncryptionType, rsaKey, ecKey);
                observe?.Invoke(oldData, currData);

                if ((oldData != null && !oldData.ContainsKey("strength")) ||
                    (currData != null && !currData.ContainsKey("strength")))
                {
                    hasErrors = true;
                    break;
                }

                if (oldData != null)
                {
                    var deltas = GetScoreDeltas(oldData, -1);
                    ApplyScoreDeltas(updatedData, deltas);
                }
                if (currData != null)
                {
                    var deltas = GetScoreDeltas(currData, 1);
                    ApplyScoreDeltas(updatedData, deltas);
                }
            }

            return hasErrors ? data : updatedData;
        }

        private static Dictionary<string, object> DecryptSecurityData(
            ByteString secData,
            global::Enterprise.EncryptedKeyType keyType,
            RsaPrivateKey rsaKey,
            EcPrivateKey ecKey)
        {
            if (secData == null || secData.IsEmpty) return null;
            var dataBytes = secData.ToByteArray();

            byte[] decryptedBytes;
            try
            {
                if (keyType == global::Enterprise.EncryptedKeyType.KtEncryptedByPublicKeyEcc)
                {
                    if (ecKey == null) throw new InvalidOperationException("Enterprise EC private key is unavailable.");
                    decryptedBytes = CryptoUtils.DecryptEc(dataBytes, ecKey);
                }
                else
                {
                    if (rsaKey == null) throw new InvalidOperationException("Enterprise RSA private key is unavailable.");
                    decryptedBytes = CryptoUtils.DecryptRsa(dataBytes, rsaKey);
                }
            }
            catch (Exception error) when (error is CryptographicException || error is ArgumentException ||
                error is InvalidOperationException)
            {
                throw new InvalidOperationException("Security data could not be decrypted.");
            }

            try
            {
                return JsonUtils.ParseJson<Dictionary<string, object>>(decryptedBytes);
            }
            catch (Exception error) when (error is JsonException || error is ArgumentException ||
                error is InvalidOperationException)
            {
                throw new InvalidOperationException("Decrypted security data is invalid.");
            }
            finally
            {
                Array.Clear(decryptedBytes, 0, decryptedBytes.Length);
            }
        }

        private static string GetStrengthCategory(int score)
        {
            if (score >= 4) return "strong";
            if (score == 2) return "fair";
            if (score <= 1) return "weak";
            return "medium";
        }

        private static Dictionary<string, int> GetScoreDeltas(Dictionary<string, object> recSecData, int delta)
        {
            var deltas = new Dictionary<string, int>();
            foreach (var k in SecurityScoreKeys) deltas[k] = 0;
            foreach (var k in BreachWatchScoreKeys) deltas[k] = 0;

            int pwStrength = 0;
            if (recSecData.TryGetValue("strength", out var strengthObj))
                int.TryParse(strengthObj?.ToString(), out pwStrength);

            var secKey = GetStrengthCategory(pwStrength) + "_record_passwords";
            if (deltas.ContainsKey(secKey))
                deltas[secKey] = delta;
            deltas["total_record_passwords"] = delta;

            int bwResult = 0;
            if (recSecData.TryGetValue("bw_result", out var bwObj))
                int.TryParse(bwObj?.ToString(), out bwResult);

            var bwKey = bwResult == 2 ? "at_risk_records"
                : bwResult == 1 ? "passed_records"
                : "ignored_records";
            deltas[bwKey] = delta;

            return deltas;
        }

        private static void ApplyScoreDeltas(Dictionary<string, int> data, Dictionary<string, int> deltas)
        {
            foreach (var kvp in deltas)
            {
                if (data.ContainsKey(kvp.Key))
                    data[kvp.Key] += kvp.Value;
                else
                    data[kvp.Key] = kvp.Value;
            }
        }

        private static string FormatReportData(Dictionary<string, int> data)
        {
            var secStats = new Dictionary<string, int>();
            foreach (var k in SecurityScoreKeys)
                secStats[k] = data.TryGetValue(k, out var v) ? v : 0;

            var bwStats = new Dictionary<string, int>();
            foreach (var k in BreachWatchScoreKeys)
                bwStats[k] = data.TryGetValue(k, out var v) ? v : 0;

            var report = new Dictionary<string, object>
            {
                ["securityAuditStats"] = secStats,
                ["bwStats"] = bwStats
            };

            return Encoding.UTF8.GetString(JsonUtils.DumpJson(report, false));
        }

        private static int Get(Dictionary<string, int> values, string key) => values.TryGetValue(key, out var value) ? value : 0;

        private static string NodePath(EnterpriseData data, long nodeId)
        {
            var names = new Stack<string>();
            var seen = new HashSet<long>();
            while (nodeId != 0 && seen.Add(nodeId) && data.TryGetNode(nodeId, out var node))
            {
                if (node.ParentNodeId != 0) names.Push(node.DisplayName ?? "");
                nodeId = node.ParentNodeId;
            }
            return string.Join("\\", names);
        }

        private static double GetStrongByTotal(int total, int strong) => total == 0 ? 0 : (double)strong / total;
        private static double GetSecurityScore(int total, int strong, int unique, bool twoFactorOn) =>
            (GetStrongByTotal(total, strong) + (total == 0 ? 0 : (double)unique / total) + 1 + (twoFactorOn ? 1 : 0)) / 4;
    }
}

namespace KeeperSecurity.Enterprise
{
    /// <summary>Selection for an enterprise BreachWatch report.</summary>
    public sealed class BreachWatchReportOptions
    {
        public IReadOnlyCollection<long> NodeIds { get; set; }
        public bool ShowUpdated { get; set; }
        public bool Save { get; set; }
        public bool AttemptFix { get; set; }
    }

    /// <summary>One enterprise user's BreachWatch totals.</summary>
    public sealed class BreachWatchReportRow
    {
        public string Email { get; set; }
        public string Name { get; set; }
        public string SyncPending { get; set; }
        public int AtRisk { get; set; }
        public int Passed { get; set; }
        public int Ignored { get; set; }
    }

    /// <summary>Read-only BreachWatch report data and any security data sync outcome.</summary>
    public sealed class BreachWatchReportResult
    {
        public IReadOnlyList<BreachWatchReportRow> Rows { get; internal set; }
        public SecurityAuditReportResult SecurityData { get; internal set; }
    }

    public static class BreachWatchReportExtensions
    {
        /// <summary>Get BreachWatch totals using the same enterprise security data as the security audit report.</summary>
        public static async Task<BreachWatchReportResult> GenerateBreachWatchReportAsync(
            this EnterpriseLoader enterprise, EnterpriseData data, BreachWatchReportOptions options = null)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (data == null) throw new ArgumentNullException(nameof(data));
            options ??= new BreachWatchReportOptions();
            var report = await enterprise.GetSecurityAuditReportAsync(data, new SecurityAuditReportRequest
            {
                NodeIds = options.NodeIds,
                ShowUpdated = options.ShowUpdated || options.Save,
                Save = options.Save,
                AttemptFix = options.AttemptFix
            }).ConfigureAwait(false);
            if (options.Save) await enterprise.SyncSecurityDataAsync(report).ConfigureAwait(false);
            return new BreachWatchReportResult
            {
                Rows = report.Rows.Select(row => new BreachWatchReportRow
                {
                    Email = row.Email, Name = row.Name, SyncPending = row.SyncPending,
                    AtRisk = row.AtRisk, Passed = row.Passed, Ignored = row.Ignored
                }).ToArray(),
                SecurityData = report
            };
        }
    }
}
