using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.BreachWatch;
using KeeperSecurity.Enterprise;
using KeeperSecurity.Enterprise.ReportingPlugin;
using KeeperSecurity.Utils;
using System.Globalization;

namespace KeeperSecurity.Vault
{
    /// <summary>Minimum password counts used by a password report.</summary>
    public sealed class PasswordReportPolicy
    {
        public int Length { get; set; }
        public int Lower { get; set; }
        public int Upper { get; set; }
        public int Digits { get; set; }
        public int Special { get; set; }

        /// <summary>Parse up to five comma-separated policy counts.</summary>
        public static PasswordReportPolicy Parse(string value)
        {
            var parts = (value ?? "").Split(',');
            if (parts.Length > 5)
                throw new ArgumentException("Password policy must contain no more than five comma-separated values.", nameof(value));
            var counts = new int[5];
            for (var i = 0; i < parts.Length; i++)
            {
                var part = parts[i].Trim();
                if (part.Length == 0) continue;
                if (!int.TryParse(part, out var count) || count < 0)
                    throw new ArgumentException("Invalid policy format.  Must be list of integer values separated by commas.");
                if (i < counts.Length) counts[i] = count;
            }
            if (counts.All(x => x <= 0)) throw new ArgumentException("Password policy must be specified.");
            return new PasswordReportPolicy { Length = counts[0], Lower = counts[1], Upper = counts[2], Digits = counts[3], Special = counts[4] };
        }
    }

    /// <summary>Input to a vault password report.</summary>
    public sealed class PasswordReportRequest
    {
        public PasswordReportPolicy Policy { get; set; }
        /// <summary>Folder UID or path. A null value selects the whole vault.</summary>
        public string FolderUid { get; set; }
        public bool Verbose { get; set; }
        public bool FailingOnly { get; set; }
    }

    /// <summary>A record whose password fails the requested policy.</summary>
    public sealed class PasswordReportRow
    {
        public string RecordUid { get; set; }
        public string Title { get; set; }
        public string Description { get; set; }
        public int Length { get; set; }
        public int Lower { get; set; }
        public int Upper { get; set; }
        public int Digits { get; set; }
        public int Special { get; set; }
        public int? Score { get; set; }
        public string BreachWatchStatus { get; set; }
        public int? Reused { get; set; }
    }

    /// <summary>Password report operations for a loaded vault.</summary>
    public static class PasswordReportExtensions
    {
        private const string SpecialCharacters = "!@#$%()+;<>=?[]{}^.,";

        /// <summary>Generate password statistics without exposing password values.</summary>
        public static Task<IReadOnlyList<PasswordReportRow>> GeneratePasswordReportAsync(this IVaultData vault,
            PasswordReportRequest request)
        {
            if (vault == null) throw new ArgumentNullException(nameof(vault));
            if (request?.Policy == null) throw new ArgumentException("A password policy is required.", nameof(request));
            var policy = request.Policy;
            if (new[] { policy.Length, policy.Lower, policy.Upper, policy.Digits, policy.Special }.Any(x => x < 0))
                throw new ArgumentException("Policy counts cannot be negative.", nameof(request));
            if (new[] { policy.Length, policy.Lower, policy.Upper, policy.Digits, policy.Special }.All(x => x == 0))
                throw new ArgumentException("Password policy must be specified.", nameof(request));

            FolderNode folder;
            if (string.IsNullOrEmpty(request.FolderUid) || request.FolderUid == "/") folder = vault.RootFolder;
            else if (!vault.TryGetFolder(request.FolderUid, out folder))
            {
                var path = request.FolderUid.Replace('\\', '/').Trim('/');
                folder = vault.Folders.FirstOrDefault(candidate =>
                    string.Equals(GetFolderPath(vault, candidate), path, StringComparison.OrdinalIgnoreCase));
                if (folder == null)
                    throw new ArgumentException($"Folder path {request.FolderUid} not found");
            }
            var seen = new HashSet<string>();
            var seenFolders = new HashSet<string>();
            var pending = new Stack<FolderNode>();
            pending.Push(folder);
            var records = new List<KeeperRecord>();
            while (pending.Count > 0)
            {
                var current = pending.Pop();
                if (!seenFolders.Add(current.FolderUid ?? "")) continue;
                foreach (var uid in current.Records)
                    if (seen.Add(uid) && vault.TryGetKeeperRecord(uid, out var record)) records.Add(record);
                foreach (var uid in current.Subfolders)
                    if (vault.TryGetFolder(uid, out var child)) pending.Push(child);
            }

            var currentPasswords = vault.KeeperRecords
                .Where(x => x.Version == 2 || x.Version == 3)
                .GroupBy(x => x.Uid, StringComparer.Ordinal)
                .ToDictionary(x => x.Key, x => GetPassword(x.First()), StringComparer.Ordinal);
            var breachWatch = request.Verbose && vault is VaultOnline online &&
                online.Auth.IsBreachWatchReportEnabled() && vault is VaultData data
                ? data.GetPasswordReportScanData(currentPasswords)
                : new Dictionary<string, (string Status, int Reused)>();

            var rows = new List<PasswordReportRow>();
            foreach (var record in records)
            {
                var password = GetPassword(record);
                if (record.Version != 2 && record.Version != 3) continue;
                if (string.IsNullOrEmpty(password)) continue;
                var row = new PasswordReportRow
                {
                    RecordUid = record.Uid, Title = record.Title ?? "",
                    Description = record.GetRecordDescription() ?? "",
                    Length = password.Length, Lower = password.Count(x => char.IsLetter(x) && !char.IsUpper(x)), Upper = password.Count(x => char.IsLetter(x) && char.IsUpper(x)),
                    Digits = password.Count(char.IsDigit), Special = password.Count(SpecialCharacters.Contains)
                };
                if (request.FailingOnly && row.Length >= policy.Length && row.Lower >= policy.Lower &&
                    row.Upper >= policy.Upper && row.Digits >= policy.Digits && row.Special >= policy.Special) continue;
                if (request.Verbose) row.Score = CalculateScore(password);
                if (breachWatch.TryGetValue(record.Uid, out var scan))
                {
                    row.BreachWatchStatus = scan.Status;
                    if (scan.Reused > 1) row.Reused = scan.Reused;
                }
                rows.Add(row);
            }
            return Task.FromResult<IReadOnlyList<PasswordReportRow>>(rows);
        }

        private static string GetPassword(KeeperRecord record)
        {
            if (record is PasswordRecord legacy) return legacy.Password;
            if (record is TypedRecord typed)
                return (typed.Fields.Concat(typed.Custom).FirstOrDefault(x => x.FieldName == "password") as TypedField<string>)?.Values.FirstOrDefault();
            return null;
        }

        private static string GetFolderPath(IVaultData vault, FolderNode folder)
        {
            var names = new Stack<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            while (folder != null && !string.IsNullOrEmpty(folder.FolderUid) && seen.Add(folder.FolderUid))
            {
                names.Push(folder.Name);
                folder = !string.IsNullOrEmpty(folder.ParentUid) && vault.TryGetFolder(folder.ParentUid, out var parent)
                    ? parent : null;
            }
            return string.Join("/", names);
        }

        private static int CalculateScore(string value)
        {
            // Keeper Commander's password score uses the first 50 characters.
            var password = value.Length > 50 ? value.Substring(0, 50) : value;
            var total = password.Length;
            var upper = password.Count(char.IsUpper);
            var lower = password.Count(char.IsLower);
            var digits = password.Count(char.IsDigit);
            var symbols = total - upper - lower - digits;
            var middle = Math.Max(0, digits + symbols - (char.IsLetter(password[0]) ? 0 : 1) - (char.IsLetter(password[total - 1]) ? 0 : 1));
            var score = total * 4 + (upper > 0 ? (total - upper) * 2 : 0) +
                        (lower > 0 ? (total - lower) * 2 : 0) + digits * 4 + symbols * 6 + middle * 2;
            var classes = (upper > 0 ? 1 : 0) + (lower > 0 ? 1 : 0) + (digits > 0 ? 1 : 0) + (symbols > 0 ? 1 : 0);
            if (total >= 8 && classes >= 3) score += (classes + 1) * 2;
            if (digits + symbols == 0) score -= total;
            if (upper + lower + symbols == 0) score -= total;

            double repeatPenalty = 0;
            var repeated = 0;
            for (var i = 0; i < total; i++)
            {
                var hasRepeat = false;
                for (var j = 0; j < total; j++)
                {
                    if (i == j || password[i] != password[j]) continue;
                    hasRepeat = true;
                    repeatPenalty += (double)total / Math.Abs(i - j);
                }
                if (!hasRepeat) continue;
                repeated++;
                var unique = total - repeated;
                repeatPenalty = Math.Ceiling(unique == 0 ? repeatPenalty : repeatPenalty / unique);
            }
            if (repeated > 0) score -= (int)repeatPenalty;

            var consecutive = 0;
            foreach (var predicate in new Func<char, bool>[] { char.IsUpper, char.IsLower, char.IsDigit })
                foreach (var run in Runs(password, predicate))
                    consecutive += Math.Max(0, run.Length - 1);
            score -= 2 * consecutive;

            var sequences = 0;
            foreach (var predicate in new Func<char, bool>[] { char.IsLetter, char.IsDigit })
                sequences += CountSequences(password.ToLowerInvariant(), predicate, (a, b) => a - b);
            const string orderedSymbols = "!@#$%^&*()_+[]\\{}|;':\",./<>?";
            sequences += CountSequences(password, orderedSymbols.Contains,
                (a, b) => orderedSymbols.IndexOf(a) - orderedSymbols.IndexOf(b));
            score -= 3 * sequences;
            return Math.Max(0, Math.Min(100, score));
        }

        private static IEnumerable<string> Runs(string value, Func<char, bool> predicate)
        {
            var start = -1;
            for (var i = 0; i <= value.Length; i++)
            {
                if (i < value.Length && predicate(value[i]))
                {
                    if (start < 0) start = i;
                }
                else if (start >= 0)
                {
                    yield return value.Substring(start, i - start);
                    start = -1;
                }
            }
        }

        private static int CountSequences(string value, Func<char, bool> predicate, Func<char, char, int> distance)
        {
            var count = 0;
            foreach (var run in Runs(value, predicate))
            {
                if (run.Length < 3) continue;
                var previous = distance(run[0], run[1]);
                for (var i = 2; i < run.Length; i++)
                {
                    var current = distance(run[i - 1], run[i]);
                    if (current == previous && current != 0) count++;
                    previous = current;
                }
            }
            return count;
        }
    }
}

namespace KeeperSecurity.Vault
{
    public sealed class AgingReportRequest
    {
        public IRoleData RoleData { get; set; }
        public string Period { get; set; }
        public string CutoffDate { get; set; }
        public string Username { get; set; }
        public bool ExcludeDeleted { get; set; }
        public bool InSharedFolder { get; set; }
        public string Sort { get; set; } = "last_changed";
        public bool Rebuild { get; set; }
        public bool NoRebuild { get; set; }
        public bool NoCache { get; set; }
        public bool Delete { get; set; }
    }

    public sealed class AgingReportRow
    {
        public string Owner { get; set; }
        public string Title { get; set; }
        public DateTime? PasswordChanged { get; set; }
        public bool Shared { get; set; }
        public string SharedFolderUid { get; set; }
        public string RecordUrl { get; set; }
    }

    public sealed class AgingReportResult
    {
        public DateTime CutoffDate { get; internal set; }
        public bool CacheDeleted { get; internal set; }
        public IReadOnlyList<AgingReportRow> Rows { get; internal set; }
    }

    public static class AgingReportExtensions
    {
        public static async Task<AgingReportResult> GenerateAgingReportAsync(this EnterpriseLoader enterprise,
            EnterpriseData data, AgingReportRequest request, IReportingStorage storage = null)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            if (data == null) throw new ArgumentNullException(nameof(data));
            request ??= new AgingReportRequest();
            if (request.Rebuild && request.NoRebuild)
                throw new ArgumentException("Rebuild and NoRebuild cannot both be specified.", nameof(request));
            if (!string.IsNullOrWhiteSpace(request.Period) && !string.IsNullOrWhiteSpace(request.CutoffDate))
                throw new ArgumentException("Period and CutoffDate are mutually exclusive.", nameof(request));
            storage ??= new InMemoryReportingStorage();
            if (request.Delete)
            {
                storage.ClearAll();
                return new AgingReportResult { CacheDeleted = true, Rows = Array.Empty<AgingReportRow>() };
            }
            ComplianceReportExtensions.EnsureComplianceAccess(enterprise, data, request.RoleData);
            var cutoff = ResolveCutoff(request.Period, request.CutoffDate);
            if (!new[] { "owner", "title", "last_changed", "shared" }.Contains(request.Sort ?? "last_changed"))
                throw new ArgumentException("Sort must be owner, title, last_changed, or shared.", nameof(request));
            if (!string.IsNullOrWhiteSpace(request.Username) &&
                !data.TryGetUserByEmail(request.Username, out _))
                throw new ArgumentException($"User '{request.Username}' was not found in the enterprise.", nameof(request));
            var key = enterprise.EcPrivateKey?.Length > 0
                ? CryptoUtils.LoadEcPrivateKey(enterprise.EcPrivateKey) : null;
            var plugin = new ReportingPlugin(data, request.NoCache ? new InMemoryReportingStorage() : storage, key);
            var report = await plugin.GenerateComplianceReportAsync(enterprise.Auth, new ComplianceReportConfig
            {
                IncludeAging = true, Rebuild = request.Rebuild, NoRebuild = request.NoRebuild,
                Usernames = string.IsNullOrWhiteSpace(request.Username)
                    ? new List<string>() : new List<string> { request.Username }
            });
            if (!string.IsNullOrWhiteSpace(report.ErrorMessage))
                throw new InvalidOperationException(report.ErrorMessage);
            var activeEmails = new HashSet<string>(data.Users
                .Where(x => x.UserStatus == UserStatus.Active).Select(x => x.Email),
                StringComparer.OrdinalIgnoreCase);
            var server = enterprise.Auth.Endpoint.Server;
            if (string.IsNullOrWhiteSpace(server)) server = "keepersecurity.com";
            var rows = report.Entries.Where(x => activeEmails.Contains(x.Owner) &&
                    (string.IsNullOrWhiteSpace(request.Username) || string.Equals(x.Owner, request.Username,
                        StringComparison.OrdinalIgnoreCase)) &&
                    (!request.ExcludeDeleted || !x.InTrash) &&
                    (!request.InSharedFolder || x.SharedFolderUids?.Count > 0) &&
                    (!x.Created.HasValue || x.Created.Value < cutoff) &&
                    (!x.LastPasswordChange.HasValue || x.LastPasswordChange.Value < cutoff))
                .Select(x => new AgingReportRow
                {
                    Owner = x.Owner, Title = x.Title,
                    PasswordChanged = x.LastPasswordChange ?? x.Created, Shared = x.Shared,
                    SharedFolderUid = string.Join(", ", (x.SharedFolderUids ?? new List<string>())
                        .OrderBy(uid => uid, StringComparer.Ordinal)),
                    RecordUrl = $"https://{server}/vault/#detail/{x.RecordUid}"
                });
            rows = request.Sort switch
            {
                "owner" => rows.OrderBy(x => x.Owner).ThenBy(x => x.Title),
                "title" => rows.OrderBy(x => x.Title).ThenBy(x => x.Owner),
                "shared" => rows.OrderByDescending(x => x.Shared).ThenBy(x => x.Owner).ThenBy(x => x.Title),
                _ => rows.OrderByDescending(x => x.PasswordChanged).ThenBy(x => x.Owner).ThenBy(x => x.Title)
            };
            return new AgingReportResult { CutoffDate = cutoff, Rows = rows.ToArray() };
        }

        private static DateTime ResolveCutoff(string period, string date)
        {
            if (!string.IsNullOrWhiteSpace(date))
            {
                var formats = new[] { "yyyy-MM-dd", "yyyy.MM.dd", "yyyy/MM/dd", "MM-dd-yyyy",
                    "MM.dd.yyyy", "MM/dd/yyyy" };
                if (DateTime.TryParseExact(date, formats, CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeLocal, out var parsed)) return parsed;
                throw new ArgumentException("CutoffDate must use a supported numeric date format.", nameof(date));
            }
            period ??= "3m";
            if (period.Length < 2 || !int.TryParse(period.Substring(0, period.Length - 1), out var value))
                throw new ArgumentException("Period must be Nd, Nm, or Ny, such as 10d or 3m.", nameof(period));
            var days = Math.Abs(value) * (period[period.Length - 1] switch
            {
                'd' => 1, 'm' => 30, 'y' => 365, _ => throw new ArgumentException(
                    "Period must end in d, m, or y.", nameof(period))
            });
            return DateTime.Now.AddDays(-days);
        }
    }
}

namespace KeeperSecurity.Vault
{
    /// <summary>Display descriptions shared by vault reports.</summary>
    public static class RecordDescriptionExtensions
    {
        public static string GetRecordDescription(this KeeperRecord record)
        {
            if (record is PasswordRecord legacy)
                return string.Join(" @ ", new[] { legacy.Login, legacy.Link }.Where(x => !string.IsNullOrEmpty(x)));
            if (record is not TypedRecord typed) return "";
            if (record.Version == 6) return "PAM Configuration";
            var login = (typed.Fields.FirstOrDefault(x => x.FieldName == "login") as TypedField<string>)?.Values.FirstOrDefault();
            if (string.IsNullOrEmpty(login)) return "";
            var urlField = typed.Fields.FirstOrDefault(x => x.FieldName == "url") as TypedField<string>;
            if (urlField != null)
            {
                var url = urlField.Values.FirstOrDefault();
                return string.IsNullOrEmpty(url) ? login : login + " @ " + url;
            }
            var host = typed.Fields.Concat(typed.Custom)
                .FirstOrDefault(x => string.Equals(x.FieldName, "host", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(x.FieldName, "pamHostname", StringComparison.OrdinalIgnoreCase));
            if (host is TypedField<FieldTypeHost> hostField)
            {
                var address = hostField.Values.FirstOrDefault();
                if (!string.IsNullOrEmpty(address?.HostName))
                    return login + " @ " + address.HostName + (string.IsNullOrEmpty(address.Port) ? "" : ":" + address.Port);
            }
            if (host is TypedField<string> textHost && !string.IsNullOrEmpty(textHost.Values.FirstOrDefault()))
                return login + " @ " + textHost.Values.First();
            return login;
        }
    }
}
