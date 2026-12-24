using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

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
        public bool FailingOnly { get; set; } = true;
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
        /// <summary>Number of records with the same scanned password, when greater than one.</summary>
        public int? ReusedCount { get => Reused; set => Reused = value; }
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
            if (string.IsNullOrEmpty(request.FolderUid)) folder = vault.RootFolder;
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

            var breachWatch = request.Verbose && vault is VaultData data
                ? data.BreachWatchRecords().ToDictionary(x => x.RecordUid, x => x)
                : new Dictionary<string, BreachWatchInfo>();
            var passwordCounts = new Dictionary<string, int>(StringComparer.Ordinal);
            if (breachWatch.Count > 0)
            {
                foreach (var scan in breachWatch.Values)
                {
                    foreach (var value in scan.ScannedPasswords ?? Array.Empty<string>())
                        passwordCounts[value] = passwordCounts.TryGetValue(value, out var count) ? count + 1 : 1;
                }
            }

            var rows = new List<PasswordReportRow>();
            foreach (var record in records)
            {
                var password = GetPassword(record);
                if (record.Version != 2 && record.Version != 3) continue;
                if (string.IsNullOrEmpty(password)) continue;
                var row = new PasswordReportRow
                {
                    RecordUid = record.Uid, Title = Truncate(record.Title ?? ""),
                    Description = Truncate(record.GetRecordDescription() ?? ""),
                    Length = password.Length, Lower = password.Count(x => char.IsLetter(x) && !char.IsUpper(x)), Upper = password.Count(x => char.IsLetter(x) && char.IsUpper(x)),
                    Digits = password.Count(char.IsDigit), Special = password.Count(SpecialCharacters.Contains)
                };
                if (request.FailingOnly && row.Length >= policy.Length && row.Lower >= policy.Lower &&
                    row.Upper >= policy.Upper && row.Digits >= policy.Digits && row.Special >= policy.Special) continue;
                if (request.Verbose) row.Score = CalculateScore(password);
                if (breachWatch.TryGetValue(record.Uid, out var scan))
                {
                    row.BreachWatchStatus = scan.PasswordStatuses != null && scan.PasswordStatuses.TryGetValue(password, out var status) ? status : "";
                    if (passwordCounts.TryGetValue(password, out var count) && count > 1) row.Reused = count;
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

        private static string Truncate(string value) => value.Length > 32 ? value.Substring(0, 30) + "..." : value;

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
