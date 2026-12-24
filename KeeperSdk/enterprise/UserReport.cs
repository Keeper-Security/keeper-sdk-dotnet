using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Enterprise.AuditLogCommands;

namespace KeeperSecurity.Enterprise
{
    /// <summary>Options for a report of enterprise users and their last logins.</summary>
    public sealed class UserReportRequest
    {
        /// <summary>Number of days to search; zero or less searches all available audit history.</summary>
        public int Days { get; set; } = 365;
        /// <summary>Limit report fields to last-login information.</summary>
        public bool LastLoginOnly { get; set; }
    }

    /// <summary>An enterprise user and their latest matching login event.</summary>
    public sealed class UserReportRow
    {
        public string Email { get; set; }
        public string Name { get; set; }
        public string Status { get; set; }
        public string TransferStatus { get; set; }
        public string LastLogin { get; set; }
        public string Node { get; set; }
        public string[] Roles { get; set; }
        public string[] Teams { get; set; }
    }

    /// <summary>Enterprise user reporting operations.</summary>
    public static class UserReportExtensions
    {
        /// <summary>Get user status and last login from enterprise data and audit events.</summary>
        public static async Task<IReadOnlyList<UserReportRow>> GenerateUserReportAsync(
            this IAuthentication auth, EnterpriseData enterprise, IRoleData roles, UserReportRequest request = null)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            request ??= new UserReportRequest();
            var users = enterprise.Users.OrderBy(x => x.Email, StringComparer.OrdinalIgnoreCase).ToArray();
            var active = users.Where(x => x.UserStatus == UserStatus.Active && !string.IsNullOrWhiteSpace(x.Email))
                .Select(x => x.Email.ToLowerInvariant()).ToArray();
            var lastLogin = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            const int batchSize = 2000;
            for (var offset = 0; offset < active.Length; offset += batchSize)
            {
                var filter = new ReportFilter
                {
                    EventTypes = new[] { "login", "login_console", "chat_login", "accept_invitation" },
                    Username = active.Skip(offset).Take(batchSize).ToArray()
                };
                if (request.Days > 0)
                    filter.Created = new CreatedFilter { Min = DateTimeOffset.UtcNow.AddDays(-request.Days).ToUnixTimeSeconds() };
                var command = new GetAuditEventReportsCommand
                {
                    ReportType = "span", Aggregate = new[] { "last_created" }, Columns = new[] { "username" },
                    Limit = batchSize, Filter = filter
                };
                var response = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(command);
                AuditLogExtensions.EnsureAuditReportSuccess(response, "user-report audit request");
                foreach (var eventRow in response.Events ?? new List<Dictionary<string, object>>())
                {
                    if (!eventRow.TryGetValue("username", out var usernameValue) || usernameValue == null ||
                        !eventRow.TryGetValue("last_created", out var createdValue) || createdValue == null) continue;
                    if (!long.TryParse(Convert.ToString(createdValue, CultureInfo.InvariantCulture),
                            NumberStyles.Integer, CultureInfo.InvariantCulture, out var created)) continue;
                    var username = Convert.ToString(usernameValue, CultureInfo.InvariantCulture);
                    if (!string.IsNullOrEmpty(username) && (!lastLogin.TryGetValue(username, out var old) || created > old))
                        lastLogin[username] = created;
                }
            }

            var result = new List<UserReportRow>(users.Length);
            foreach (var user in users)
            {
                var status = user.UserStatus == UserStatus.Inactive ? "Invited" : "Active";
                if (user.Lock == 1) status = "Locked";
                else if (user.Lock == 2) status = "Locked by IdP";
                var transfer = user.TransferAcceptanceStatus switch
                {
                    TransferAcceptanceStatus.NotRequired => "Not required",
                    TransferAcceptanceStatus.NotAccepted => "Pending transfer",
                    TransferAcceptanceStatus.PartiallyAccepted => "Partially accepted",
                    TransferAcceptanceStatus.Accepted => "Transfer accepted",
                    _ => ""
                };
                var timestamp = user.Email != null && lastLogin.TryGetValue(user.Email, out var login) ? login : 0;
                var loginText = timestamp > 0
                    ? DateTimeOffset.FromUnixTimeSeconds(timestamp).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss+00:00", CultureInfo.InvariantCulture)
                    : user.UserStatus == UserStatus.Inactive ? "N/A" : $"> {request.Days} DAYS AGO";
                if (request.LastLoginOnly)
                {
                    result.Add(new UserReportRow
                    {
                        Email = user.Email ?? "", Name = user.DisplayName ?? "", Status = status,
                        TransferStatus = transfer, LastLogin = loginText,
                        Roles = Array.Empty<string>(), Teams = Array.Empty<string>()
                    });
                    continue;
                }
                var teamUids = enterprise.GetTeamsForUser(user.Id);
                var teamNames = teamUids
                    .Select(uid => enterprise.TryGetTeam(uid, out var team) ? team.Name : null)
                    .Where(x => x != null).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();
                var roleIds = roles?.GetRolesForUser(user.Id)
                    .Concat(teamUids.SelectMany(uid => roles.GetRolesForTeam(uid)))
                    .Distinct() ?? Enumerable.Empty<long>();
                var roleNames = roleIds
                    .Select(id => roles.TryGetRole(id, out var role) ? role.DisplayName : null)
                    .Where(x => x != null).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();
                result.Add(new UserReportRow
                {
                    Email = user.Email ?? "", Name = user.DisplayName ?? "", Status = status,
                    TransferStatus = transfer, LastLogin = loginText,
                    Node = GetNodePath(enterprise, user.ParentNodeId), Roles = roleNames, Teams = teamNames
                });
            }
            return result;
        }

        private static string GetNodePath(EnterpriseData enterprise, long nodeId)
        {
            var path = new Stack<string>();
            var seen = new HashSet<long>();
            while (nodeId != 0 && seen.Add(nodeId) && enterprise.TryGetNode(nodeId, out var node))
            {
                path.Push(node.DisplayName ?? "");
                nodeId = node.ParentNodeId;
            }
            return string.Join("\\", path);
        }
    }
}
