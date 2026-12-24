using KeeperSecurity.Authentication;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Runtime.Serialization;
using System.Threading.Tasks;

namespace KeeperSecurity.Enterprise
{
    /// <summary>
    /// Target user status for action report
    /// </summary>
    public enum ActionReportTargetStatus
    {
        NoLogon,
        NoUpdate,
        Locked,
        Invited,
        NoRecovery,
        All
    }

    /// <summary>
    /// Admin action to apply to users
    /// </summary>
    public enum ActionReportAdminAction
    {
        None,
        Lock,
        Delete,
        Transfer,
        Move
    }

    /// <summary>
    /// Options for action report
    /// </summary>
    public class ActionReportOptions
    {
        public ActionReportTargetStatus TargetStatus { get; set; } = ActionReportTargetStatus.All;
        public int? DaysSince { get; set; }
        public string Node { get; set; }
        public bool Recursive { get; set; }
        public ActionReportAdminAction ApplyAction { get; set; } = ActionReportAdminAction.None;
        public string TargetUser { get; set; }
        public string TargetNode { get; set; }
        public bool IncludeLockTime { get; set; }
        public bool DryRun { get; set; }
        public bool Force { get; set; }
        public Func<IReadOnlyList<ActionReportUser>, Task<bool>> ConfirmAction { get; set; }
    }

    /// <summary>
    /// User info for action report
    /// </summary>
    public class ActionReportUser
    {
        public long UserId { get; set; }
        public string Username { get; set; }
        public string DisplayName { get; set; }
        public string JobTitle { get; set; }
        public UserStatus Status { get; set; }
        public string TransferStatus { get; set; }
        public long NodeId { get; set; }
        public string NodePath { get; set; }
        public bool TwoFactorEnabled { get; set; }
        public int TeamCount { get; set; }
        public List<string> Teams { get; set; }
        public int RoleCount { get; set; }
        public List<string> Roles { get; set; }
        public string Alias { get; set; }
        public List<string> Aliases { get; set; }
        public string LockTime { get; set; }
    }

    /// <summary>
    /// Result of action report
    /// </summary>
    public class ActionReportResult
    {
        public List<ActionReportUser> Users { get; set; } = new List<ActionReportUser>();
        public string ActionApplied { get; set; }
        public string ActionStatus { get; set; }
        public int AffectedCount { get; set; }
        public string ErrorMessage { get; set; }
        public string ServerMessage { get; set; } = "n/a";
    }

    /// <summary>
    /// Internal command for audit report
    /// </summary>
    [DataContract]
    internal class ActionAuditReportCommand : Commands.AuthenticatedCommand
    {
        public ActionAuditReportCommand() : base("get_audit_event_reports") { }

        [DataMember(Name = "report_type", EmitDefaultValue = false)]
        public string ReportType { get; set; }

        [DataMember(Name = "scope", EmitDefaultValue = false)]
        public string Scope { get; set; }

        [DataMember(Name = "filter", EmitDefaultValue = false)]
        public ActionAuditFilter Filter { get; set; }

        [DataMember(Name = "columns", EmitDefaultValue = false)]
        public List<string> Columns { get; set; }

        [DataMember(Name = "aggregate", EmitDefaultValue = false)]
        public List<string> Aggregate { get; set; }

        [DataMember(Name = "limit", EmitDefaultValue = false)]
        public int? Limit { get; set; }
    }

    [DataContract]
    internal class ActionAuditFilter
    {
        [DataMember(Name = "audit_event_type", EmitDefaultValue = false)]
        public List<string> AuditEventType { get; set; }

        [DataMember(Name = "to_username", EmitDefaultValue = false)]
        public List<string> ToUsername { get; set; }

        [DataMember(Name = "created", EmitDefaultValue = false)]
        public ActionAuditCreatedFilter Created { get; set; }
    }

    [DataContract]
    internal class ActionAuditCreatedFilter
    {
        [DataMember(Name = "min", EmitDefaultValue = false)]
        public long? Min { get; set; }

        [DataMember(Name = "max", EmitDefaultValue = false)]
        public long? Max { get; set; }
    }

    [DataContract]
    internal class ActionAuditReportResponse : Commands.KeeperApiResponse
    {
        [DataMember(Name = "audit_event_overview_report_rows", EmitDefaultValue = false)]
        public List<Dictionary<string, object>> Rows { get; set; }
    }

    /// <summary>
    /// Action Report functionality
    /// </summary>
    public static class ActionReportExtensions
    {
        private const int ApiEventSummaryRowLimit = 2000;

        /// <summary>
        /// Gets the allowed actions for a given target status
        /// </summary>
        public static HashSet<ActionReportAdminAction> GetAllowedActions(ActionReportTargetStatus status)
        {
            var defaultAllowed = new HashSet<ActionReportAdminAction> { ActionReportAdminAction.None, ActionReportAdminAction.Move };
            
            switch (status)
            {
                case ActionReportTargetStatus.NoLogon:
                    return new HashSet<ActionReportAdminAction>(defaultAllowed) { ActionReportAdminAction.Lock };
                case ActionReportTargetStatus.NoUpdate:
                    return defaultAllowed;
                case ActionReportTargetStatus.Locked:
                    return new HashSet<ActionReportAdminAction>(defaultAllowed) { ActionReportAdminAction.Delete, ActionReportAdminAction.Transfer };
                case ActionReportTargetStatus.Invited:
                    return new HashSet<ActionReportAdminAction>(defaultAllowed) { ActionReportAdminAction.Delete };
                case ActionReportTargetStatus.NoRecovery:
                    return defaultAllowed;
                default:
                    return defaultAllowed;
            }
        }

        /// <summary>
        /// Runs the action report and returns users matching the criteria
        /// </summary>
        /// <param name="enterpriseData">Enterprise data</param>
        /// <param name="auth">Authentication context</param>
        /// <param name="options">Report options</param>
        /// <param name="roleData">Role data (required for transfer action)</param>
        /// <param name="aliasData">User aliases for optional report columns</param>
        public static async Task<ActionReportResult> RunActionReport(
            this EnterpriseData enterpriseData,
            IAuthentication auth,
            ActionReportOptions options,
            IRoleData roleData = null,
            IUserAliasData aliasData = null)
        {
            var result = new ActionReportResult();
            
            var daysSince = options.DaysSince ?? (options.TargetStatus switch
            {
                ActionReportTargetStatus.Locked => 90,
                ActionReportTargetStatus.All => 0,
                _ => 30
            });
            
            var activeUsers = enterpriseData.Users.Where(u => u.UserStatus == UserStatus.Active).ToList();
            var lockedUsers = enterpriseData.Users.Where(u => u.UserStatus == UserStatus.Locked).ToList();
            var invitedUsers = enterpriseData.Users.Where(u => u.UserStatus == UserStatus.Inactive).ToList();

            HashSet<long> targetNodeIds = null;
            if (!string.IsNullOrEmpty(options.Node))
            {
                targetNodeIds = GetDescendantNodeIds(enterpriseData, options.Node, options.Recursive);
                if (targetNodeIds == null)
                {
                    result.ErrorMessage = $"Node '{options.Node}' not found";
                    return result;
                }

                activeUsers = activeUsers.Where(u => targetNodeIds.Contains(u.ParentNodeId)).ToList();
                lockedUsers = lockedUsers.Where(u => targetNodeIds.Contains(u.ParentNodeId)).ToList();
                invitedUsers = invitedUsers.Where(u => targetNodeIds.Contains(u.ParentNodeId)).ToList();
            }

            List<EnterpriseUser> candidateUsers;
            List<string> eventTypes;
            string usernameField = "username";

            switch (options.TargetStatus)
            {
                case ActionReportTargetStatus.All:
                    candidateUsers = activeUsers.Concat(lockedUsers).Concat(invitedUsers).ToList();
                    eventTypes = new List<string>();
                    break;
                case ActionReportTargetStatus.NoLogon:
                    candidateUsers = activeUsers;
                    eventTypes = new List<string> { "login", "login_console", "chat_login", "accept_invitation" };
                    break;
                case ActionReportTargetStatus.NoUpdate:
                    candidateUsers = activeUsers;
                    eventTypes = new List<string> { "record_add", "record_update" };
                    break;
                case ActionReportTargetStatus.Locked:
                    candidateUsers = lockedUsers;
                    eventTypes = new List<string> { "lock_user" };
                    usernameField = "to_username";
                    break;
                case ActionReportTargetStatus.Invited:
                    candidateUsers = invitedUsers;
                    eventTypes = new List<string> { "send_invitation", "auto_invite_user" };
                    usernameField = "email";
                    break;
                case ActionReportTargetStatus.NoRecovery:
                    candidateUsers = activeUsers;
                    eventTypes = new List<string> { "change_security_question", "account_recovery_setup" };
                    break;
                default:
                    candidateUsers = new List<EnterpriseUser>();
                    eventTypes = new List<string>();
                    break;
            }

            if (candidateUsers.Count == 0)
            {
                await auth.ValidateAuditReportAccess();
                Trace.TraceInformation("No candidate users found for the specified criteria");
                if (options.ApplyAction == ActionReportAdminAction.Transfer && string.IsNullOrWhiteSpace(options.TargetUser))
                    result.ActionApplied = "NONE (No transfer target specified)";
                return result;
            }

            var noActionUsers = await GetNoActionUsers(
                auth, 
                candidateUsers, 
                daysSince, 
                eventTypes, 
                usernameField);

            foreach (var user in noActionUsers)
            {
                var nodePath = "";
                if (enterpriseData.TryGetNode(user.ParentNodeId, out var node))
                {
                    nodePath = string.Join("\\", GetNodePath(enterpriseData, node).Reverse());
                }

                var transferStatus = GetTransferStatus(user);
                var teamUids = enterpriseData.GetTeamsForUser(user.Id);
                var teamNames = teamUids.Select(uid => enterpriseData.TryGetTeam(uid, out var team) ? team.Name : null)
                    .Where(x => x != null).ToList();
                var roleIds = roleData?.GetRolesForUser(user.Id)
                    .Concat(teamUids.SelectMany(uid => roleData.GetRolesForTeam(uid))).Distinct() ?? Enumerable.Empty<long>();
                var roleNames = roleIds.Select(id => roleData.TryGetRole(id, out var role) ? role.DisplayName : null)
                    .Where(x => x != null).ToList();

                var aliases = aliasData?.GetAliasesForUser(user.Id).Where(x =>
                    !string.Equals(x, user.Email, StringComparison.OrdinalIgnoreCase)).ToList() ?? new List<string>();
                result.Users.Add(new ActionReportUser
                {
                    UserId = user.Id,
                    Username = user.Email,
                    DisplayName = user.DisplayName, JobTitle = user.JobTitle,
                    Status = user.UserStatus,
                    TransferStatus = transferStatus,
                    NodeId = user.ParentNodeId,
                    NodePath = nodePath, TwoFactorEnabled = user.TwoFactorEnabled,
                    Teams = teamNames, TeamCount = teamNames.Count, Roles = roleNames, RoleCount = roleNames.Count,
                    Alias = string.Join(", ", aliases), Aliases = aliases
                });
            }

            if (options.IncludeLockTime && result.Users.Count > 0)
            {
                var emails = result.Users.Select(x => x.Username).Where(x => !string.IsNullOrWhiteSpace(x))
                    .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                var lockTimes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
                for (var offset = 0; offset < emails.Length; offset += ApiEventSummaryRowLimit)
                {
                    var command = new ActionAuditReportCommand
                    {
                        ReportType = "span", Scope = "enterprise", Columns = new List<string> { "to_username" },
                        Aggregate = new List<string> { "last_created" }, Limit = ApiEventSummaryRowLimit,
                        Filter = new ActionAuditFilter
                        {
                            AuditEventType = new List<string> { "lock_user" },
                            Created = new ActionAuditCreatedFilter { Min = 0, Max = DateTimeOffset.UtcNow.ToUnixTimeSeconds() }
                        }
                    };
                    command.Filter.ToUsername = emails.Skip(offset).Take(ApiEventSummaryRowLimit).ToList();
                    var response = await auth.ExecuteAuthCommand<ActionAuditReportCommand, ActionAuditReportResponse>(command);
                    AuditLogExtensions.EnsureAuditReportSuccess(response, "Action report lock-time request");
                    foreach (var item in response.Rows ?? new List<Dictionary<string, object>>())
                    {
                        if (item.TryGetValue("to_username", out var address) && address != null &&
                            item.TryGetValue("last_created", out var time) && long.TryParse(time?.ToString(), out var stamp))
                            lockTimes[address.ToString()] = stamp;
                    }
                }
                foreach (var row in result.Users)
                    if (row.Username != null && lockTimes.TryGetValue(row.Username, out var stamp))
                        row.LockTime = DateTimeOffset.FromUnixTimeSeconds(stamp).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            }

            Trace.TraceInformation($"Found {result.Users.Count} user(s) matching criteria");

            if (options.ApplyAction == ActionReportAdminAction.Transfer && string.IsNullOrWhiteSpace(options.TargetUser))
            {
                result.ActionApplied = "NONE (No transfer target specified)";
                result.ActionStatus = "n/a";
                return result;
            }

            if (options.ApplyAction != ActionReportAdminAction.None && result.Users.Count > 0)
            {
                var allowedActions = GetAllowedActions(options.TargetStatus);
                if (!allowedActions.Contains(options.ApplyAction))
                {
                    result.ErrorMessage = $"Action '{options.ApplyAction}' is not allowed for status '{options.TargetStatus}'. Allowed: {string.Join(", ", allowedActions)}";
                    result.ActionStatus = "invalid";
                    return result;
                }

                result.ActionApplied = options.ApplyAction.ToString();
                if (!options.DryRun && !options.Force &&
                    (options.ApplyAction == ActionReportAdminAction.Delete || options.ApplyAction == ActionReportAdminAction.Transfer) &&
                    options.ConfirmAction != null && !await options.ConfirmAction(result.Users))
                {
                    result.ActionApplied = "NONE (Cancelled by user)";
                    result.ActionStatus = "aborted";
                    return result;
                }
                
                if (options.DryRun)
                {
                    result.ActionStatus = "dry run";
                    result.AffectedCount = 0;
                    Trace.TraceInformation($"Dry run: Would {options.ApplyAction.ToString().ToLower()} {result.Users.Count} user(s)");
                }
                else
                {
                    var dataManagement = enterpriseData as IEnterpriseDataManagement;
                    if (dataManagement == null)
                    {
                        result.ActionStatus = "error";
                        result.ErrorMessage = "Enterprise data management interface not available";
                        return result;
                    }

                    EnterpriseUser targetUser = null;
                    EnterpriseNode targetNode = null;
                    if (options.ApplyAction == ActionReportAdminAction.Transfer)
                    {
                        if (string.IsNullOrEmpty(options.TargetUser))
                        {
                            result.ActionStatus = "error";
                            result.ErrorMessage = "Target user is required for transfer action";
                            return result;
                        }
                        if (!enterpriseData.TryGetUserByEmail(options.TargetUser, out targetUser))
                        {
                            result.ActionStatus = "error";
                            result.ErrorMessage = $"Target user '{options.TargetUser}' not found";
                            return result;
                        }
                    }
                    if (options.ApplyAction == ActionReportAdminAction.Move)
                    {
                        if (string.IsNullOrWhiteSpace(options.TargetNode))
                        {
                            result.ErrorMessage = "Target node is required for move action";
                            return result;
                        }
                        targetNode = long.TryParse(options.TargetNode, out var targetId)
                            ? enterpriseData.Nodes.FirstOrDefault(x => x.Id == targetId)
                            : enterpriseData.Nodes.FirstOrDefault(x => string.Equals(x.DisplayName, options.TargetNode, StringComparison.OrdinalIgnoreCase));
                        if (targetNode == null)
                        {
                            result.ErrorMessage = $"Target node '{options.TargetNode}' not found";
                            return result;
                        }
                    }

                    int successCount = 0;
                    int failCount = 0;
                    var failures = new List<string>();

                    foreach (var reportUser in result.Users)
                    {
                        if (!enterpriseData.TryGetUserById(reportUser.UserId, out var enterpriseUser))
                        {
                            Trace.TraceError($"  [FAIL] {reportUser.Username} - user not found");
                            failCount++;
                            failures.Add($"{reportUser.Username}: user not found");
                            continue;
                        }

                        try
                        {
                            switch (options.ApplyAction)
                            {
                                case ActionReportAdminAction.Lock:
                                    await dataManagement.SetUserLocked(enterpriseUser, true);
                                    Trace.TraceInformation($"  [OK] {reportUser.Username} - locked");
                                    successCount++;
                                    break;

                                case ActionReportAdminAction.Delete:
                                    await dataManagement.DeleteUser(enterpriseUser);
                                    Trace.TraceInformation($"  [OK] {reportUser.Username} - deleted");
                                    successCount++;
                                    break;

                                case ActionReportAdminAction.Transfer:
                                    if (roleData == null)
                                    {
                                        Trace.TraceError($"  [FAIL] {reportUser.Username} - role data not available");
                                        failCount++;
                                        failures.Add($"{reportUser.Username}: role data not available");
                                        continue;
                                    }
                                    await dataManagement.TransferUserAccount(roleData, enterpriseUser, targetUser);
                                    Trace.TraceInformation($"  [OK] {reportUser.Username} - transferred to {options.TargetUser}");
                                    successCount++;
                                    break;
                                case ActionReportAdminAction.Move:
                                    await enterpriseData.EnterpriseUserUpdate(enterpriseUser, targetNode.Id);
                                    successCount++;
                                    break;
                            }
                        }
                        catch (Exception ex)
                        {
                            Trace.TraceError($"  [FAIL] {reportUser.Username} - {ex.Message}");
                            failCount++;
                            failures.Add($"{reportUser.Username}: {ex.Message}");
                        }
                    }

                    result.AffectedCount = successCount;
                    result.ActionStatus = failCount == 0 ? "success" : (successCount == 0 ? "fail" : "incomplete");
                    result.ServerMessage = failures.Count == 0 ? "" : string.Join("\n\t\t\t", failures);
                    Trace.TraceInformation($"Completed: {successCount} success, {failCount} failed");
                }
            }
            else
            {
                result.ActionApplied = "none";
                result.ActionStatus = "n/a";
            }

            return result;
        }

        private static string GetTransferStatus(EnterpriseUser user)
        {
            switch (user.TransferAcceptanceStatus)
            {
                case TransferAcceptanceStatus.NotRequired: return "Not required";
                case TransferAcceptanceStatus.NotAccepted: return "Pending transfer";
                case TransferAcceptanceStatus.PartiallyAccepted: return "Partially accepted";
                case TransferAcceptanceStatus.Accepted: return "Transfer accepted";
                default: return "";
            }
        }

        private static HashSet<long> GetDescendantNodeIds(EnterpriseData enterpriseData, string nodeNameOrId, bool recursive)
        {
            EnterpriseNode targetNode = null;

            if (long.TryParse(nodeNameOrId, out var nodeId))
            {
                enterpriseData.TryGetNode(nodeId, out targetNode);
            }

            if (targetNode == null)
            {
                targetNode = enterpriseData.Nodes.FirstOrDefault(n => 
                    string.Equals(n.DisplayName, nodeNameOrId, StringComparison.OrdinalIgnoreCase));
            }

            if (targetNode == null)
            {
                Trace.TraceError($"Node '{nodeNameOrId}' not found");
                return null;
            }

            var descendants = new HashSet<long> { targetNode.Id };
            if (!recursive) return descendants;
            var queue = new Queue<long>();
            queue.Enqueue(targetNode.Id);

            while (queue.Count > 0)
            {
                var currentId = queue.Dequeue();
                foreach (var node in enterpriseData.Nodes.Where(n => n.ParentNodeId == currentId))
                {
                    if (descendants.Add(node.Id))
                    {
                        queue.Enqueue(node.Id);
                    }
                }
            }

            return descendants;
        }

        private static async Task<List<EnterpriseUser>> GetNoActionUsers(
            IAuthentication auth,
            List<EnterpriseUser> candidateUsers,
            int daysSince,
            List<string> eventTypes,
            string usernameField)
        {
            var nowDt = DateTime.UtcNow;
            var minDt = nowDt.AddDays(-daysSince);
            var start = new DateTimeOffset(minDt).ToUnixTimeSeconds();
            var end = new DateTimeOffset(nowDt).ToUnixTimeSeconds();

            var candidateEmails = new HashSet<string>(
                candidateUsers.Select(u => u.Email.ToLowerInvariant()),
                StringComparer.OrdinalIgnoreCase);

            var excluded = await GetExcludedUsers(
                auth, 
                candidateEmails, 
                eventTypes, 
                start, 
                end, 
                usernameField);

            return candidateUsers.Where(u => !excluded.Contains(u.Email.ToLowerInvariant())).ToList();
        }

        private static async Task<HashSet<string>> GetExcludedUsers(
            IAuthentication auth,
            HashSet<string> candidateUsernames,
            List<string> eventTypes,
            long startTime,
            long endTime,
            string usernameField)
        {
            var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            
            if (candidateUsernames.Count == 0)
            {
                return excluded;
            }

            var done = false;
            var currentEndTime = endTime;

            while (!done)
            {
                done = true;

                var command = new ActionAuditReportCommand
                {
                    ReportType = "span",
                    Scope = "enterprise",
                    Columns = new List<string> { usernameField },
                    Aggregate = new List<string> { "last_created" },
                    Limit = ApiEventSummaryRowLimit,
                    Filter = new ActionAuditFilter
                    {
                        AuditEventType = eventTypes,
                        Created = new ActionAuditCreatedFilter
                        {
                            Min = startTime,
                            Max = currentEndTime
                        }
                    }
                };

                try
                {
                    var response = await auth.ExecuteAuthCommand<ActionAuditReportCommand, ActionAuditReportResponse>(command);
                    AuditLogExtensions.EnsureAuditReportSuccess(response, "Action report audit request");
                    var events = response.Rows ?? new List<Dictionary<string, object>>();

                    foreach (var evt in events)
                    {
                        if (evt.TryGetValue(usernameField, out var usernameObj) && usernameObj != null)
                        {
                            var username = usernameObj.ToString().ToLowerInvariant();
                            if (candidateUsernames.Contains(username))
                            {
                                excluded.Add(username);
                            }
                        }
                    }

                    if (events.Count >= ApiEventSummaryRowLimit && excluded.Count < candidateUsernames.Count)
                    {
                        var lastEvent = events.LastOrDefault();
                        if (lastEvent != null && lastEvent.TryGetValue("last_created", out var lastCreatedObj))
                        {
                            if (!(lastCreatedObj is IConvertible convertible))
                                throw new InvalidOperationException("Action report audit response contains an invalid last_created value.");
                            long lastCreated;
                            try
                            {
                                lastCreated = convertible.ToInt64(CultureInfo.InvariantCulture);
                            }
                            catch (Exception ex) when (ex is FormatException || ex is OverflowException || ex is InvalidCastException)
                            {
                                throw new InvalidOperationException("Action report audit response contains an invalid last_created value.", ex);
                            }
                            if (lastCreated > startTime)
                            {
                                currentEndTime = lastCreated + 1;
                                done = false;
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Trace.TraceError($"Error querying audit events: {ex.Message}");
                    throw;
                }
            }

            return excluded;
        }

        /// <summary>
        /// Gets the node path for display
        /// </summary>
        public static IEnumerable<string> GetNodePath(EnterpriseData enterpriseData, EnterpriseNode node)
        {
            while (node != null)
            {
                yield return node.DisplayName;
                if (node.ParentNodeId <= 0) break;
                if (!enterpriseData.TryGetNode(node.ParentNodeId, out var parent)) break;
                node = parent;
            }
        }
    }
}
