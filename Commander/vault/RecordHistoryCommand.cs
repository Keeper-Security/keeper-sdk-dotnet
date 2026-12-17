using Cli;
using CommandLine;
using KeeperSecurity.Utils;
using KeeperSecurity.Vault;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;

namespace Commander
{
    internal static class RecordHistoryCommandExtensions
    {
        public static async Task RecordHistoryCommand(this VaultContext context, RecordHistoryCommandOptions options)
        {
            if (context?.Vault == null)
            {
                throw new ArgumentNullException(nameof(context), "Context and vault cannot be null");
            }

            if (string.IsNullOrWhiteSpace(options.Record))
            {
                Console.WriteLine("Error: Record name or UID is required");
                return;
            }

            var action = string.IsNullOrEmpty(options.Action) ? "list" : options.Action.ToLower();

            try
            {
                var recordUid = FindRecordUid(context, options.Record.Trim());
                if (string.IsNullOrEmpty(recordUid))
                {
                    Console.WriteLine($"Error: Record not found: {options.Record}");
                    return;
                }

                switch (action)
                {
                    case "list":
                        await ListHistory(context, recordUid);
                        break;

                    case "view":
                        await ViewRevision(context, recordUid, options.Revision ?? 0, options.Unmask);
                        break;

                    case "diff":
                        await ShowDiff(context, recordUid, options.Revision ?? 0, options.Unmask);
                        break;

                    case "restore":
                        await RestoreRevision(context, recordUid, options.Revision, options.Force);
                        break;

                default:
                    Console.WriteLine($"Error: Unknown action: {action}. Valid actions: list, view, diff, restore");
                    break;
                }
            }
            catch (InvalidOperationException ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
            }
            catch (UnauthorizedAccessException ex)
            {
                Console.WriteLine($"Error: Access denied. {ex.Message}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
            }
        }

        private static string FindRecordUid(VaultContext context, string recordName)
        {
            if (context.Vault.TryGetKeeperRecord(recordName, out _))
            {
                return recordName;
            }
            if (context.Vault.TryGetKeeperNSFRecord(recordName, out _))
            {
                return recordName;
            }

            // Search once, prioritizing exact matches
            var allMatches = context.Vault.KeeperRecords.Select(r => (r.Title, r.Uid))
                .Concat(context.Vault.KeeperNSFRecordEntries.Select(r => (r.Title, Uid: r.RecordUid)))
                .Where(r => r.Title?.IndexOf(recordName, StringComparison.OrdinalIgnoreCase) >= 0)
                .ToList();

            var exactMatches = allMatches
                .Where(r => string.Equals(r.Title, recordName, StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (exactMatches.Count == 1)
                return exactMatches[0].Uid;

            if (exactMatches.Count > 1)
            {
                throw new InvalidOperationException($"Multiple records found with title '{recordName}'. Please use UID.");
            }

            if (allMatches.Count == 1)
                return allMatches[0].Uid;

            if (allMatches.Count > 1)
                throw new InvalidOperationException($"Multiple records found matching '{recordName}'. Please use UID.");

            return null;
        }

        private static bool ValidateHistory(RecordHistory[] history, out string errorMessage)
        {
            if (history == null || history.Length == 0)
            {
                errorMessage = "Record does not have history of edits.";
                return false;
            }
            errorMessage = null;
            return true;
        }

        private static async Task<RecordHistory[]> GetAndValidateHistory(VaultContext context, string recordUid)
        {
            var history = await context.Vault.GetRecordHistory(recordUid);
            
            if (!ValidateHistory(history, out var error))
            {
                Console.WriteLine(error);
                return null;
            }

            return history;
        }

        private static async Task ListHistory(VaultContext context, string recordUid)
        {
            var history = await GetAndValidateHistory(context, recordUid);
            if (history == null) return;

            var table = new Tabulate(4)
            {
                DumpRowNo = true,
                LeftPadding = 4
            };

            table.AddHeader("Version", "Modified By", "Time Modified", "Changes");

            for (int i = 0; i < history.Length; i++)
            {
                var rev = history[i];
                var versionLabel = i == 0 ? "Current" : $"V.{history.Length - i}";
                var modified = rev.KeeperRecord.ClientModified != DateTimeOffset.MinValue
                    ? rev.KeeperRecord.ClientModified.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                    : "";
                
                var changes = rev.RecordChange != 0 ? FormatChanges(rev.RecordChange) : "";

                table.AddRow(versionLabel, rev.Username ?? "", modified, changes);
            }

            table.Dump();
        }

        private static string FormatChanges(RecordChange changes)
        {
            var parts = new List<string>();
            
            if ((changes & RecordChange.RecordType) != 0) parts.Add("Type");
            if ((changes & RecordChange.Title) != 0) parts.Add("Title");
            if ((changes & RecordChange.Login) != 0) parts.Add("Login");
            if ((changes & RecordChange.Password) != 0) parts.Add("Password");
            if ((changes & RecordChange.Url) != 0) parts.Add("URL");
            if ((changes & RecordChange.Notes) != 0) parts.Add("Notes");
            if ((changes & RecordChange.Totp) != 0) parts.Add("TOTP");
            if ((changes & RecordChange.Hostname) != 0) parts.Add("Host");
            if ((changes & RecordChange.Address) != 0) parts.Add("Address");
            if ((changes & RecordChange.PaymentCard) != 0) parts.Add("Card");
            if ((changes & RecordChange.CustomField) != 0) parts.Add("Custom");
            if ((changes & RecordChange.File) != 0) parts.Add("Files");

            return string.Join(", ", parts);
        }

        private static async Task ViewRevision(VaultContext context, string recordUid, int revision, bool unmask)
        {
            var history = await GetAndValidateHistory(context, recordUid);
            if (history == null) return;

            // Convert version number to array index
            // revision 0 = Current (index 0)
            // revision 1 = V.1 oldest (index history.Length - 1)
            // revision 2 = V.2 (index history.Length - 2), etc.
            int arrayIndex = revision == 0 ? 0 : history.Length - revision;

            if (revision < 0 || revision > history.Length - 1)
            {
                Console.WriteLine($"Error: Invalid revision {revision}: valid revisions 0..{history.Length - 1}");
                return;
            }

            var rev = history[arrayIndex];
            var versionLabel = revision == 0 ? "V.0" : $"V.{revision}";

            Console.WriteLine();
            Console.WriteLine($"Record Revision {versionLabel}");
            Console.WriteLine();

            var record = rev.KeeperRecord;
            var passwordRevealed = false;

            switch (record)
            {
                case PasswordRecord pr:
                    WriteField("title", record.Title);
                    if (!string.IsNullOrEmpty(pr.Login))
                        WriteField("login", pr.Login);
                    if (!string.IsNullOrEmpty(pr.Password))
                    {
                        WriteField("password", RecordSecurity.Mask(pr.Password, unmask));
                        passwordRevealed |= unmask;
                    }
                    if (!string.IsNullOrEmpty(pr.Link))
                        WriteField("url", pr.Link);
                    if (!string.IsNullOrEmpty(pr.Notes))
                        WriteField("notes", pr.Notes);
                    if (!string.IsNullOrEmpty(pr.Totp))
                        WriteField("totp", RecordSecurity.Mask(pr.Totp, unmask));
                    foreach (var custom in pr.Custom ?? Enumerable.Empty<CustomField>())
                    {
                        if (!string.IsNullOrEmpty(custom.Value))
                        {
                            WriteField(custom.Name ?? "custom", RecordSecurity.IsSensitive(custom.Name)
                                ? RecordSecurity.Mask(custom.Value, unmask) : custom.Value);
                            passwordRevealed |= unmask && string.Equals(custom.Name, "password", StringComparison.OrdinalIgnoreCase);
                        }
                    }
                    break;

                case TypedRecord tr:
                    WriteField("title", record.Title);
                    WriteField("type", tr.TypeName);
                    
                    var fields = (tr.Fields ?? Enumerable.Empty<ITypedField>()).Concat(tr.Custom ?? Enumerable.Empty<ITypedField>());
                    foreach (var field in fields)
                    {
                        var label = !string.IsNullOrEmpty(field.FieldLabel) ? field.FieldLabel : field.FieldName;
                        var value = string.Join(", ", field.GetTypedFieldValues());
                        if (!string.IsNullOrEmpty(value))
                        {
                            WriteField(label.ToLower(), RecordSecurity.IsSensitive(field) ? RecordSecurity.Mask(value, unmask) : value);
                            passwordRevealed |= unmask && RecordSecurity.IsPassword(field);
                        }
                    }
                    
                    if (!string.IsNullOrEmpty(tr.Notes))
                        WriteField("notes", tr.Notes);
                    break;
            }

            if (rev.KeeperRecord.ClientModified != DateTimeOffset.MinValue)
            {
                var modifiedTime = rev.KeeperRecord.ClientModified.ToLocalTime();
                WriteField("Modified", modifiedTime.ToString("yyyy-MM-dd HH:mm:ss"));
            }
            
            Console.WriteLine();
            if (passwordRevealed)
            {
                context.Vault.AuditLogRecordRevealPassword(recordUid);
            }
        }

        private static void WriteField(string label, string value)
        {
            const int labelWidth = 10;
            var formattedLabel = $"({label})".PadLeft(labelWidth);
            Console.WriteLine($"{formattedLabel}  {value}");
        }

        private static async Task ShowDiff(VaultContext context, string recordUid, int revision, bool unmask)
        {
            var history = await GetAndValidateHistory(context, recordUid);
            if (history == null) return;

            // Convert version number to array index
            int startIndex = revision == 0 ? 0 : history.Length - revision;

            if (revision < 0 || revision > history.Length - 1)
            {
                Console.WriteLine($"Error: Invalid revision {revision}: valid revisions 0..{history.Length - 1}");
                return;
            }

            Console.WriteLine($"Version    Field       New Value                                              Old Value");
            Console.WriteLine();
            Console.WriteLine($"---------  ----------  -----------------------------------------------------  ---------------------------------------------------");

            var revealedPassword = false;
            for (int i = startIndex; i < history.Length; i++)
            {
                var current = history[i];
                var previous = i < history.Length - 1 ? history[i + 1] : null;
                var versionLabel = i == 0 ? "Current" : $"V.{history.Length - i}";

                var diffs = GetRecordDifferences(current.KeeperRecord, previous?.KeeperRecord);
                
                if (diffs.Count > 0)
                {
                    bool firstField = true;
                    foreach (var diff in diffs)
                    {
                        var version = firstField ? versionLabel : "";
                        var newValue = TruncateValue(diff.Sensitive ? RecordSecurity.Mask(diff.NewValue, unmask) : diff.NewValue, 53);
                        var oldValue = TruncateValue(diff.Sensitive ? RecordSecurity.Mask(diff.OldValue, unmask) : diff.OldValue, 51);
                        revealedPassword |= unmask && diff.Password &&
                            (!string.IsNullOrEmpty(diff.NewValue) || !string.IsNullOrEmpty(diff.OldValue));
                        
                        Console.WriteLine($"{version,-9}  {diff.Field,-10}  {newValue,-53}  {oldValue}");
                        firstField = false;
                    }
                }
            }

            Console.WriteLine();
            if (revealedPassword)
            {
                context.Vault.AuditLogRecordRevealPassword(recordUid);
            }
        }

        internal static List<FieldDiff> GetRecordDifferences(KeeperRecord current, KeeperRecord previous)
        {
            var diffs = new List<FieldDiff>();

            if (current is PasswordRecord currentPr)
            {
                var previousPr = previous as PasswordRecord;

                if (previousPr == null)
                {
                    // First version - show all fields
                    if (!string.IsNullOrEmpty(current.Title))
                        diffs.Add(new FieldDiff { Field = "(title)", NewValue = current.Title, OldValue = "" });
                    if (!string.IsNullOrEmpty(currentPr.Login))
                        diffs.Add(new FieldDiff { Field = "(login)", NewValue = currentPr.Login, OldValue = "" });
                    if (!string.IsNullOrEmpty(currentPr.Password))
                        diffs.Add(new FieldDiff
                        {
                            Field = "(password)", NewValue = currentPr.Password, OldValue = "",
                            Sensitive = true, Password = true
                        });
                    if (!string.IsNullOrEmpty(currentPr.Link))
                        diffs.Add(new FieldDiff { Field = "(url)", NewValue = currentPr.Link, OldValue = "" });
                    if (!string.IsNullOrEmpty(currentPr.Notes))
                        diffs.Add(new FieldDiff { Field = "(notes)", NewValue = currentPr.Notes, OldValue = "" });
                    if (!string.IsNullOrEmpty(currentPr.Totp))
                        diffs.Add(new FieldDiff { Field = "(totp)", NewValue = currentPr.Totp, OldValue = "", Sensitive = true });
                }
                else
                {
                    // Compare with previous version
                    if (current.Title != previousPr.Title)
                        diffs.Add(new FieldDiff { Field = "(title)", NewValue = current.Title ?? "", OldValue = previousPr.Title ?? "" });
                    if (currentPr.Login != previousPr.Login)
                        diffs.Add(new FieldDiff { Field = "(login)", NewValue = currentPr.Login ?? "", OldValue = previousPr.Login ?? "" });
                    if (currentPr.Password != previousPr.Password)
                        diffs.Add(new FieldDiff
                        {
                            Field = "(password)", NewValue = currentPr.Password ?? "",
                            OldValue = previousPr.Password ?? "", Sensitive = true, Password = true
                        });
                    if (currentPr.Link != previousPr.Link)
                        diffs.Add(new FieldDiff { Field = "(url)", NewValue = currentPr.Link ?? "", OldValue = previousPr.Link ?? "" });
                    if (currentPr.Notes != previousPr.Notes)
                        diffs.Add(new FieldDiff { Field = "(notes)", NewValue = currentPr.Notes ?? "", OldValue = previousPr.Notes ?? "" });
                    if (currentPr.Totp != previousPr.Totp)
                        diffs.Add(new FieldDiff { Field = "(totp)", NewValue = currentPr.Totp ?? "", OldValue = previousPr.Totp ?? "", Sensitive = true });
                }
                var currentCustom = currentPr.Custom ?? Enumerable.Empty<CustomField>();
                var previousCustom = previousPr?.Custom ?? Enumerable.Empty<CustomField>();
                var customNames = currentCustom.Select(x => x.Name)
                    .Concat(previousCustom.Select(x => x.Name))
                    .Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase);
                foreach (var name in customNames)
                {
                    var value = currentCustom.FirstOrDefault(x =>
                        string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase))?.Value ?? "";
                    var oldValue = previousCustom.FirstOrDefault(x =>
                        string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase))?.Value ?? "";
                    if (value == oldValue) continue;
                    diffs.Add(new FieldDiff
                    {
                        Field = $"({name})", NewValue = value, OldValue = oldValue,
                        Sensitive = RecordSecurity.IsSensitive(name),
                        Password = string.Equals(name, "password", StringComparison.OrdinalIgnoreCase)
                    });
                }
            }
            else if (current is TypedRecord currentTr)
            {
                var previousTr = previous as TypedRecord;
                var currentStandardFields = currentTr.Fields ?? Enumerable.Empty<ITypedField>();
                var currentCustomFields = currentTr.Custom ?? Enumerable.Empty<ITypedField>();
                var previousStandardFields = previousTr?.Fields ?? Enumerable.Empty<ITypedField>();
                var previousCustomFields = previousTr?.Custom ?? Enumerable.Empty<ITypedField>();

                if (previousTr == null)
                {
                    // First version - show all fields
                    if (!string.IsNullOrEmpty(current.Title))
                        diffs.Add(new FieldDiff { Field = "(title)", NewValue = current.Title, OldValue = "" });
                    foreach (var field in currentStandardFields.Concat(currentCustomFields))
                    {
                        var value = string.Join(", ", field.GetTypedFieldValues());
                        if (!string.IsNullOrEmpty(value))
                        {
                            var label = !string.IsNullOrEmpty(field.FieldLabel) ? field.FieldLabel : field.FieldName;
                            diffs.Add(new FieldDiff
                            {
                                Field = $"({label.ToLower()})", NewValue = value, OldValue = "",
                                Sensitive = RecordSecurity.IsSensitive(field),
                                Password = RecordSecurity.IsPassword(field)
                            });
                        }
                    }

                    if (!string.IsNullOrEmpty(currentTr.Notes))
                        diffs.Add(new FieldDiff { Field = "(notes)", NewValue = currentTr.Notes, OldValue = "" });
                }
                else
                {
                    // Compare with previous version
                    if (current.Title != previousTr.Title)
                        diffs.Add(new FieldDiff { Field = "(title)", NewValue = current.Title ?? "", OldValue = previousTr.Title ?? "" });

                    // Compare typed record fields
                    var allCurrentFields = currentStandardFields.Select(field => (Field: field, IsCustom: false))
                        .Concat(currentCustomFields.Select(field => (Field: field, IsCustom: true)));
                    foreach (var (field, isCustom) in allCurrentFields)
                    {
                        var label = !string.IsNullOrEmpty(field.FieldLabel) ? field.FieldLabel : field.FieldName;
                        var currentValue = string.Join(", ", field.GetTypedFieldValues());
                            
                        var previousFields = isCustom ? previousCustomFields : previousStandardFields;
                        var previousField = previousFields.FirstOrDefault(f =>
                            f.FieldName == field.FieldName && f.FieldLabel == field.FieldLabel);
                        var previousValue = previousField == null ? "" : string.Join(", ", previousField.GetTypedFieldValues());

                        if (currentValue != previousValue)
                        {
                            diffs.Add(new FieldDiff
                            {
                                Field = $"({label.ToLower()})", NewValue = currentValue, OldValue = previousValue,
                                Sensitive = RecordSecurity.IsSensitive(field),
                                Password = RecordSecurity.IsPassword(field)
                            });
                        }
                    }

                    var previousFieldsAll = previousStandardFields.Select(field => (Field: field, IsCustom: false))
                        .Concat(previousCustomFields.Select(field => (Field: field, IsCustom: true)));
                    foreach (var (field, isCustom) in previousFieldsAll)
                    {
                        var currentSet = isCustom ? currentCustomFields : currentStandardFields;
                        if (currentSet.Any(f => f.FieldName == field.FieldName && f.FieldLabel == field.FieldLabel)) continue;
                        var oldValue = string.Join(", ", field.GetTypedFieldValues());
                        if (string.IsNullOrEmpty(oldValue)) continue;
                        var label = !string.IsNullOrEmpty(field.FieldLabel) ? field.FieldLabel : field.FieldName;
                        diffs.Add(new FieldDiff
                        {
                            Field = $"({label.ToLowerInvariant()})", NewValue = "", OldValue = oldValue,
                            Sensitive = RecordSecurity.IsSensitive(field),
                            Password = RecordSecurity.IsPassword(field)
                        });
                    }

                    if (currentTr.Notes != previousTr.Notes)
                        diffs.Add(new FieldDiff { Field = "(notes)", NewValue = currentTr.Notes ?? "", OldValue = previousTr.Notes ?? "" });
                }
            }

            return diffs;
        }

        private static string TruncateValue(string value, int maxLength)
        {
            if (string.IsNullOrEmpty(value))
                return "";
            
            if (value.Length <= maxLength)
                return value;
            
            return value.Substring(0, maxLength - 3) + "...";
        }

        internal class FieldDiff
        {
            public string Field { get; set; }
            public string NewValue { get; set; }
            public string OldValue { get; set; }
            public bool Sensitive { get; set; }
            public bool Password { get; set; }
        }

        private static async Task RestoreRevision(VaultContext context, string recordUid, int? revision, bool force)
        {
            if (!revision.HasValue)
            {
                Console.WriteLine("Error: Revision number is required for restore action");
                return;
            }

            var history = await GetAndValidateHistory(context, recordUid);
            if (history == null) return;

            if (revision.Value < 1 || revision.Value > history.Length - 1)
            {
                Console.WriteLine($"Error: Invalid revision to restore: Revisions: 1-{history.Length - 1}");
                return;
            }

            // Convert version number to array index
            int arrayIndex = history.Length - revision.Value;

            var revToRestore = history[arrayIndex];
            if (context.Vault.TryGetKeeperNSFRecord(recordUid, out var nsfRecord))
            {
                if (revToRestore.KeeperRecord is not TypedRecord nsfRevision)
                {
                    Console.WriteLine("Error: NSF history revision is not a typed record");
                    return;
                }
                if (!string.Equals(nsfRevision.Uid, recordUid, StringComparison.Ordinal) ||
                    nsfRecord.RecordKey == null || nsfRecord.RecordKey.Length == 0)
                {
                    Console.WriteLine("Error: NSF history revision does not match the current record");
                    return;
                }
                nsfRevision.RecordKey = nsfRecord.RecordKey;
                // NSF has no records_revert endpoint. UpdateRecord writes the historical
                // typed content as a new revision using the current NSF record key.
                if (!force && !await NsfHelpers.ConfirmAsync(
                    $"Restore NSF record \"{nsfRevision.Title}\" to V.{revision.Value}? (yes/No) "))
                {
                    return;
                }
                await context.Vault.UpdateRecord(nsfRevision);
                Console.WriteLine($"Record \"{nsfRevision.Title}\" revision V.{revision.Value} has been restored");
                try
                {
                    await context.Vault.SyncDown();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: Record restored, but sync-down failed: {ex.Message}");
                }
                return;
            }
            var recordBytes = recordUid.Base64UrlDecode();

            var request = new Records.RecordsRevertRequest();
            request.Records.Add(new Records.RecordRevert
            {
                RecordUid = ByteString.CopyFrom(recordBytes),
                RevertToRevision = revToRestore.Revision
            });

            var responseObj = await context.Vault.Auth.ExecuteAuthRest(
                "vault/records_revert",
                request,
                typeof(Records.RecordsModifyResponse)
            );

            if (responseObj is not Records.RecordsModifyResponse response)
            {
                Console.WriteLine("Error: Invalid response from server");
                return;
            }

            if (response.Records != null && response.Records.Count > 0)
            {
                var result = response.Records[0];
                if (result.Status == Records.RecordModifyResult.RsSuccess)
                {
                    var record = revToRestore.KeeperRecord;
                    Console.WriteLine($"Record \"{record.Title}\" revision V.{revision.Value} has been restored");
                    try
                    {
                        await context.Vault.SyncDown();
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"Warning: Record restored, but sync-down failed: {ex.Message}");
                    }
                }
                else
                {
                    var message = !string.IsNullOrEmpty(result.Message) ? result.Message : result.Status.ToString();
                    Console.WriteLine($"Error: Failed to restore record \"{recordUid}\": {message}");
                }
            }
            else
            {
                Console.WriteLine("Error: Failed to restore record: No response from server");
            }
        }
    }

    class RecordHistoryCommandOptions
    {
        [Value(0, Required = true, MetaName = "record", HelpText = "Record UID or name")]
        public string Record { get; set; }

        [Value(1, Required = false, MetaName = "action", HelpText = "Action: list (default), view, diff, restore")]
        public string Action { get; set; }

        [Option('r', "revision", Required = false, HelpText = "Revision number for view/diff/restore actions")]
        public int? Revision { get; set; }

        [Option("unmask", Required = false, HelpText = "display hidden field content with 'view' and 'diff' actions")]
        public bool Unmask { get; set; }

        [Option('f', "force", Required = false, HelpText = "skip confirmation when restoring an NSF record")]
        public bool Force { get; set; }
    }
}

