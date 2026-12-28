using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Runtime.Serialization;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;
using KeeperSecurity.Enterprise.AuditLogCommands;

namespace KeeperSecurity
{
    namespace Commands 
    {
        [DataContract]
        public class GetAuditEventDimensionsCommand : AuthenticatedCommand
        {
            public GetAuditEventDimensionsCommand() : base("get_audit_event_dimensions")
            {
            }

            [DataMember(Name = "scope")]
            public string Scope { get; set; } = "enterprise";

            [DataMember(Name = "columns")]
            public string[] Columns { get; set; } = { "audit_event_type" };
        }

        [DataContract]
        public class AuditEventType
        {
            [DataMember(Name = "id", EmitDefaultValue = false)]
            public int Id { get; set; }

            [DataMember(Name = "name", EmitDefaultValue = false)]
            public string Name { get; set; }

            [DataMember(Name = "category", EmitDefaultValue = false)]
            public string Category { get; set; }

            [DataMember(Name = "critical", EmitDefaultValue = false)]
            public bool Critical { get; set; }

            [DataMember(Name = "syslog", EmitDefaultValue = false)]
            public string SyslogMessage { get; set; }
        }

        [DataContract]
        public class KeeperVersionType
        {
            [DataMember(Name = "version_id", EmitDefaultValue = false)]
            public int VersionId { get; set; }

            [DataMember(Name = "type_id", EmitDefaultValue = false)]
            public int TypeId { get; set; }

            [DataMember(Name = "type_name", EmitDefaultValue = false)]
            public string TypeName { get; set; }

            [DataMember(Name = "type_category", EmitDefaultValue = false)]
            public string TypeCategory { get; set; }

            [DataMember(Name = "version", EmitDefaultValue = false)]
            public string Version { get; set; }
        }

        [DataContract]
        public class IpAddressType
        {
            [DataMember(Name = "ip_address", EmitDefaultValue = false)]
            public string IpAddress { get; set; }

            [DataMember(Name = "city", EmitDefaultValue = false)]
            public string City { get; set; }

            [DataMember(Name = "region", EmitDefaultValue = false)]
            public string Region { get; set; }

            [DataMember(Name = "country", EmitDefaultValue = false)]
            public string Country { get; set; }

            [DataMember(Name = "country_code", EmitDefaultValue = false)]
            public string CountryCode { get; set; }

            [DataMember(Name = "country_name", EmitDefaultValue = false)]
            public string CountryName { get; set; }

            [DataMember(Name = "geo_location", EmitDefaultValue = false)]
            public string GeoLocation { get; set; }
        }

        [DataContract]
        public class GeoLocationType
        {
            [DataMember(Name = "geo_location", EmitDefaultValue = false)]
            public string GeoLocation { get; set; }

            [DataMember(Name = "city", EmitDefaultValue = false)]
            public string City { get; set; }

            [DataMember(Name = "region", EmitDefaultValue = false)]
            public string Region { get; set; }

            [DataMember(Name = "country_code", EmitDefaultValue = false)]
            public string CountryCode { get; set; }

            [DataMember(Name = "ip_count", EmitDefaultValue = false)]
            public int IpCount { get; set; }
        }

        [DataContract]
        public class ReportDimensions
        {
            [DataMember(Name = "audit_event_type")]
            public AuditEventType[] AuditEventTypes { get; set; }

            [DataMember(Name = "keeper_version")]
            public KeeperVersionType[] KeeperVersions { get; set; }

            [DataMember(Name = "ip_address")]
            public IpAddressType[] IpAddresses { get; set; }
            
            [DataMember(Name = "username")]
            public string[] Usernames { get; set; }

            [DataMember(Name = "node_id")]
            public long[] NodeIds { get; set;}
            
            [DataMember(Name = "to_username")]
            public string[] ToUsername { get; set; }

            [DataMember(Name = "from_username")]
            public string[] FromUsername { get; set; }

            [DataMember(Name = "channel")]
            public string[] Channel { get; set; }

            [DataMember(Name = "record_uid")]
            public string[] RecordUid { get; set; }

            [DataMember(Name = "shared_folder_uid")]
            public string[] SharedFolderUid { get; set; }

            [DataMember(Name = "team_uid")]
            public string[] TeamUid { get; set; }

            [DataMember(Name = "geo_location")]
            public GeoLocationType[] GeoLocation { get; set; }
        }

        [DataContract]
        public class GetAuditEventDimensionsResponse : KeeperApiResponse
        {

            [DataMember(Name = "dimensions")]
            public ReportDimensions Dimensions { get; private set; }
        }
    }

    namespace Enterprise
    {
        
        namespace AuditLogCommands
        {
            /// <summary>
            /// Represents Event Period Filter
            /// </summary>
            [DataContract]
            public class CreatedFilter
            {
                /// <summary>
                /// Maximum value.
                /// </summary>
                /// <remarks>UNIX epoch time in seconds</remarks>
                [DataMember(Name = "max", EmitDefaultValue = false)]
                public long? Max { get; set; }

                /// <summary>
                /// Mimimum value.
                /// </summary>
                /// <remarks>UNIX epoch time in seconds</remarks>
                [DataMember(Name = "min", EmitDefaultValue = false)]
                public long? Min { get; set; }

                /// <summary>
                /// Exclude Maximum value.
                /// </summary>
                /// <remarks>Less than Maxinum value if true</remarks>
                [DataMember(Name = "exclude_max")]
                public bool ExcludeMax { get; set; } = true;

                /// <summary>
                /// Exclude Minimum value.
                /// </summary>
                /// <remarks>Greater than Mininum value if true</remarks>
                [DataMember(Name = "exclude_min")]
                public bool ExcludeMin { get; set; }
            }

            /// <summary>
            /// Represents Audit Report Filter
            /// </summary>
            [DataContract]
            public class AuditFilterRange
            {
                [DataMember(Name = "min", EmitDefaultValue = false)]
                public object Min { get; set; }

                [DataMember(Name = "max", EmitDefaultValue = false)]
                public object Max { get; set; }

                [DataMember(Name = "exclude_min", EmitDefaultValue = false)]
                public bool ExcludeMin { get; set; }

                [DataMember(Name = "exclude_max", EmitDefaultValue = false)]
                public bool ExcludeMax { get; set; }
            }

            [DataContract]
            [KnownType(typeof(AuditFilterRange))]
            public class ReportFilter
            {
                /// <summary>
                /// Event Types
                /// </summary>
                /// <seealso cref="Enterprise.AuditLogExtensions.GetAvailableEvents"/>
                [IgnoreDataMember]
                public string[] EventTypes { get => EventTypesValue as string[]; set => EventTypesValue = value; }
                [DataMember(Name = "audit_event_type", EmitDefaultValue = false)]
                public object EventTypesValue { get; set; }

                /// <summary>
                /// Users
                /// </summary>
                [IgnoreDataMember]
                public string[] Username { get => UsernameValue as string[]; set => UsernameValue = value; }
                [DataMember(Name = "username", EmitDefaultValue = false)]
                public object UsernameValue { get; set; }

                /// <summary>
                /// Target Users
                /// </summary>
                [DataMember(Name = "to_username", EmitDefaultValue = false)]
                public string[] ToUsername { get; set; }

                /// <summary>
                /// Record UIDs
                /// </summary>
                [IgnoreDataMember]
                public string[] RecordUid { get => RecordUidValue as string[]; set => RecordUidValue = value; }
                [DataMember(Name = "record_uid", EmitDefaultValue = false)]
                public object RecordUidValue { get; set; }

                /// <summary>
                /// Shared Folder UIDs
                /// </summary>
                [IgnoreDataMember]
                public string[] SharedFolderUid { get => SharedFolderUidValue as string[]; set => SharedFolderUidValue = value; }
                [DataMember(Name = "shared_folder_uid", EmitDefaultValue = false)]
                public object SharedFolderUidValue { get; set; }

                /// <summary>
                /// Node IDs (enterprise events only)
                /// </summary>
                [DataMember(Name = "node_id", EmitDefaultValue = false)]
                public long[] NodeId { get; set; }

                /// <summary>
                /// IP Address
                /// </summary>
                [IgnoreDataMember]
                public string[] IpAddress { get => IpAddressValue as string[]; set => IpAddressValue = value; }
                [DataMember(Name = "ip_address", EmitDefaultValue = false)]
                public object IpAddressValue { get; set; }

                /// <summary>
                /// Geo location filter (for example, country or city/region/country).
                /// </summary>
                [DataMember(Name = "geo_location", EmitDefaultValue = false)]
                public string[] GeoLocation { get; set; }

                /// <summary>
                /// Keeper device/application type and optional version.
                /// </summary>
                [DataMember(Name = "device_type", EmitDefaultValue = false)]
                public string[] DeviceType { get; set; }

                [DataMember(Name = "keeper_version", EmitDefaultValue = false)]
                public int[] KeeperVersion { get; set; }

                /// <summary>
                /// Event Time
                /// </summary>
                /// <seealso cref="CreatedFilter"/>
                /// <remarks>Predefined Filters: today, yesterday, last_30_days, last_7_days, month_to_date, last_month, year_to_date, last_year</remarks>
                [DataMember(Name = "created", EmitDefaultValue = false)]
                public object Created { get; set; }

                /// <summary>
                /// Parent ID filter (e.g. audit alert UID for alert-scoped reports).
                /// </summary>
                [DataMember(Name = "parent_id", EmitDefaultValue = false)]
                public long? ParentId { get; set; }
            }

            /// <summary>
            /// Represents Audit Report Command
            /// </summary>
            [DataContract]
            public class GetAuditEventReportsCommand : AuthenticatedCommand
            {
                /// <exclude />
                public GetAuditEventReportsCommand() : base("get_audit_event_reports")
                {
                }

                /// <summary>
                /// Report Type
                /// <list type="table">
                /// <listheader><term>Report Type</term><description>Description</description></listheader>
                /// <item><term>raw</term><description>Plain audit events. Default.</description></item>
                /// <item><term>span</term><description>Events consolidated by <see cref="GetAuditEventReportsCommand.Columns"/>. Creation time is dropped.</description></item>
                /// <item><term>month</term><description>Events consolidated by event month and <see cref="GetAuditEventReportsCommand.Columns"/>.</description></item>
                /// <item><term>week</term><description>consolidated by event week ...</description></item>
                /// <item><term>day</term><description>consolidated by event day ...</description></item>
                /// <item><term>hour</term><description>consolidated by event hour ...</description></item>
                /// </list>
                /// </summary>
                [DataMember(Name = "report_type")]
                public string ReportType { get; set; } = "raw";

                /// <summary>
                /// Report Scope
                /// <list type="table">
                /// <listheader><term>Scope</term><description>Description</description></listheader>
                /// <item><term>enterprise</term><description>Enterprise</description></item>
                /// <item><term>user</term><description>Logged in user</description></item>
                /// </list>
                /// </summary>
                [DataMember(Name = "scope")]
                public string Scope { get; internal set; } = "enterprise";

                /// <summary>
                /// Sort Order
                /// <list type="table">
                /// <listheader><term>Sort Order</term><description>Description</description></listheader>
                /// <item><term>descending</term><description>Default</description></item>
                /// <item><term>ascending</term><description></description></item>
                /// </list>
                /// </summary>
                [DataMember(Name = "order")]
                public string Order { get; set; } = "descending";

                /// <summary>
                /// Number of rows to return
                /// </summary>
                /// <remarks>Maximum: 1000 - raw reports, 2000 - consolidated reports</remarks>
                [DataMember(Name = "limit")]
                public int Limit { get; set; } = 1000;

                /// <summary>
                /// Repord Filder
                /// </summary>
                /// <seealso cref="ReportFilter"/>
                [DataMember(Name = "filter", EmitDefaultValue = false)]
                public ReportFilter Filter { get; set; }

                /// <summary>
                /// Aggregate columns
                /// <list type="table">
                /// <listheader><term>Column</term><description>Description</description></listheader>
                /// <item><term>occurrences</term><description>Event count</description></item>
                /// <item><term>first_created</term><description>First event time. MIN(Created)</description></item>
                /// <item><term>last_created</term><description>Last event time. MAX(Created)</description></item>
                /// </list>
                /// </summary>
                /// <remarks>Consolidated reports only.</remarks>
                [DataMember(Name = "aggregate", EmitDefaultValue = false)]
                public string[] Aggregate { get; set; }

                /// <summary>
                /// Group by columns
                /// <list type="table">
                /// <listheader><term>Column</term><description>Description</description></listheader>
                /// <item><term>audit_event_type</term><description>Event Type</description></item>
                /// <item><term>username</term><description>Username</description></item>
                /// <item><term>ip_address</term><description>IP Address</description></item>
                /// <item><term>keeper_version</term><description>Keeper Client Version</description></item>
                /// <item><term>to_username</term><description>Target Username</description></item>
                /// <item><term>record_uid</term><description>Record UID</description></item>
                /// <item><term>shared_folder_uid</term><description>Shared Folder UID</description></item>
                /// <item><term>team_uid</term><description>Team UID</description></item>
                /// </list>
                /// </summary>
                [DataMember(Name = "columns", EmitDefaultValue = false)]
                public string[] Columns { get; set; }

                /// <summary>
                /// Report format (e.g. "fields" for expanded raw event columns).
                /// </summary>
                [DataMember(Name = "report_format", EmitDefaultValue = false)]
                public string ReportFormat { get; set; }

                /// <summary>
                /// Time zone used to interpret report periods.
                /// </summary>
                [DataMember(Name = "timezone", EmitDefaultValue = false)]
                public string Timezone { get; set; }
            }

            /// <summary>
            /// Represents Audit Report Response
            /// </summary>
            [DataContract]
            public class GetAuditEventReportsResponse : KeeperApiResponse
            {
                /// <summary>
                /// Events
                /// </summary>
                [DataMember(Name = "audit_event_overview_report_rows")]
                public List<Dictionary<string, object>> Events { get; private set; }
            }

        }

        /// <summary>
        /// Enterprise Audit Log access methods.
        /// </summary>
        public static class AuditLogExtensions
        {
            /// <summary>
            /// Throws when an audit report response did not succeed.
            /// </summary>
            public static void EnsureAuditReportSuccess(KeeperApiResponse response, string operation)
            {
                if (response == null)
                    throw new KeeperApiException("no_response", $"{operation} failed: server returned no response.");
                if (response.IsSuccess) return;
                var detail = !string.IsNullOrWhiteSpace(response.message)
                    ? response.message
                    : !string.IsNullOrWhiteSpace(response.resultCode) ? response.resultCode : "request was unsuccessful";
                throw new KeeperApiException(response.resultCode ?? "unknown_error", $"{operation} failed: {detail}");
            }

            /// <summary>
            /// Checks audit report access with a bounded enterprise request.
            /// </summary>
            public static async Task ValidateAuditReportAccess(this IAuthentication auth)
            {
                var request = new GetAuditEventReportsCommand
                {
                    ReportType = "span",
                    Scope = "enterprise",
                    Limit = 1,
                    Filter = new ReportFilter
                    {
                        Created = new CreatedFilter { Min = 0, Max = DateTimeOffset.UtcNow.ToUnixTimeSeconds() }
                    }
                };
                var response = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(request);
                EnsureAuditReportSuccess(response, "Audit log access check");
            }

            /// <summary>
            /// Gets the list of all available audit events
            /// </summary>
            /// <param name="auth">Keeper Connection</param>
            /// <returns>Awaitable task returning supported audit events</returns>
            public static async Task<AuditEventType[]> GetAvailableEvents(this IAuthentication auth)
            {
                var rq = new GetAuditEventDimensionsCommand();
                var rs = await auth.ExecuteAuthCommand<GetAuditEventDimensionsCommand, GetAuditEventDimensionsResponse>(rq);
                EnsureAuditReportSuccess(rs, "Audit dimensions request");
                return rs.Dimensions?.AuditEventTypes ?? Array.Empty<AuditEventType>();
            }

            /// <summary>
            /// Gets audit events in descending order.
            /// </summary>
            /// <param name="auth">Keeper Connection</param>
            /// <param name="filter">Audit report filetr</param>
            /// <param name="recentUnixTime">Recent event epoch time in seconds</param>
            /// <param name="latestUnixTime">Latest event epoch time in seconds</param>
            /// <returns>Awaitable task returning a tuple. Item1 contains the audit event list. Item2 the epoch time in seconds to resume</returns>
            /// <seealso cref="ReportFilter"/>
            /// <remarks>
            ///     This method returns first 1000 events. To get the next chunk of audit events pass the second parameter of result into <c>recentUnixTime</c> parameter.
            ///     Created property of <paramref name="filter"/> is ignored.
            /// </remarks>
            public static async Task<Tuple<GetAuditEventReportsResponse, long>> GetEvents(this IAuthentication auth, ReportFilter filter, long recentUnixTime, long latestUnixTime = 0)
            {
                if (recentUnixTime < 0 || latestUnixTime < 0 || filter == null)
                {
                    return null;
                }

                if (recentUnixTime == 0)
                {
                    recentUnixTime = DateTimeOffset.Now.ToUnixTimeMilliseconds() / 1000;
                }

                filter.Created = new CreatedFilter
                {
                    Max = recentUnixTime == 0 ? null : recentUnixTime,
                    Min = latestUnixTime == 0 ? null : latestUnixTime
                };

                var rq = new GetAuditEventReportsCommand
                {
                    Filter = filter,
                    Limit = 1000,
                    ReportType = "raw",
                    Order = "descending"

                };

                var rs = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(rq);
                EnsureAuditReportSuccess(rs, "Audit log request");
                var response = Tuple.Create<GetAuditEventReportsResponse, long>(rs, -1);
                if (rs.Events == null || rs.Events.Count == 0) return response;
                if (rq.Limit > 0 && rs.Events.Count < 0.95 * rq.Limit) return response;

                var pos = rs.Events.Count - 1;
                if (!rs.Events[pos].TryGetValue("created", out var lastCreated)) return response;

                while (pos > 0)
                {
                    pos--;
                    if (rs.Events[pos].TryGetValue("created", out var created))
                    {
                        if (!Equals(created, lastCreated))
                        {
                            break;
                        }
                    }
                }

                if (pos <= 0 || pos >= rs.Events.Count - 1) return response;
                if (!(lastCreated is IConvertible conv)) return response;

                rs.Events.RemoveRange(pos + 1, rs.Events.Count - pos - 1);
                return Tuple.Create(rs, conv.ToInt64(CultureInfo.InvariantCulture) + 1);
            }



            /// <summary>
            /// Gets audit events for a user in descending order.
            /// </summary>
            /// <param name="auth">Keeper Connection</param>
            /// <param name="forUser">User email</param>
            /// <param name="recentUnixTime">Recent event epoch time in seconds</param>
            /// <param name="latestUnixTime">Latest event epoch time in seconds</param>
            /// <returns>Awaitable task returning a tuple. Item1 contains the audit event list. Item2 the epoch time in seconds to resume</returns>
            /// <remarks>This method returns first 1000 events. To get the next chunk of audit events pass the second parameter of result into <c>recentUnixTime</c> parameter.</remarks>
            public static Task<Tuple<GetAuditEventReportsResponse, long>> GetUserEvents(this IAuthentication auth, string forUser, long recentUnixTime, long latestUnixTime = 0)
            {
                var filter = new ReportFilter
                {
                    Username = new[] { forUser },
                };
                return auth.GetEvents(filter, recentUnixTime, latestUnixTime);
            }

            private static readonly string[] LoginEventTypes = { "login", "login_console", "chat_login", "accept_invitation" };
            private const int LoginReportBatchLimit = 1000;

            /// <summary>
            /// Looks up when each enterprise user last logged in, and sets <see cref="EnterpriseUser.LastLogin"/>
            /// on every user in <paramref name="enterpriseData"/> accordingly.
            /// </summary>
            /// <param name="auth">Keeper Connection</param>
            /// <param name="enterpriseData">Enterprise data whose users' <see cref="EnterpriseUser.LastLogin"/> will be populated</param>
            /// <param name="days">How many days back to search for a login. Default: 365.</param>
            /// <returns>
            /// Awaitable task returning the emails whose audit-log lookup failed. For those users,
            /// a <c>null</c> <see cref="EnterpriseUser.LastLogin"/> means "unknown", not "never logged in".
            /// </returns>
            /// <remarks>
            /// Not called automatically by <see cref="EnterpriseLoader.Load"/> — call it yourself, or
            /// <see cref="EnterpriseUser.LastLogin"/> stays <c>null</c> for everyone. A failed lookup leaves
            /// that user's existing value untouched instead of clearing it.
            /// </remarks>
            public static async Task<ISet<string>> LoadLastLogins(this IAuthentication auth, EnterpriseData enterpriseData, int days = 365)
            {
                if (enterpriseData == null)
                {
                    throw new ArgumentNullException(nameof(enterpriseData));
                }

                var users = enterpriseData.Users.ToList();

                var failedEmails = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var emails = users.Select(u => u.Email.ToLowerInvariant()).ToList();
                if (emails.Count == 0) return failedEmails;

                var fromTs = DateTimeOffset.UtcNow.AddDays(-days).ToUnixTimeSeconds();
                var lastLoginMap = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

                for (var offset = 0; offset < emails.Count; offset += LoginReportBatchLimit)
                {
                    var batch = emails.Skip(offset).Take(LoginReportBatchLimit).ToArray();
                    await QueryLastLoginBatch(auth, batch, fromTs, lastLoginMap, failedEmails);
                }

                foreach (var user in users)
                {
                    var email = user.Email.ToLowerInvariant();
                    if (failedEmails.Contains(email)) continue;

                    user.LastLogin = lastLoginMap.TryGetValue(email, out var ts) && ts > 0
                        ? DateTimeOffset.FromUnixTimeSeconds(ts)
                        : null;
                }

                return failedEmails;
            }

            // Queries last-login timestamps for a batch of usernames. We ask for one row more than the
            // batch size, so getting back more than the batch limit means the response was truncated
            // (not just "everyone logged in"). On truncation, split the batch in half and retry each half.
            private static async Task QueryLastLoginBatch(
                IAuthentication auth, string[] batch, long fromTs, Dictionary<string, long> lastLoginMap, ISet<string> failedEmails)
            {
                if (batch.Length == 0) return;

                var rq = new GetAuditEventReportsCommand
                {
                    ReportType = "span",
                    Limit = LoginReportBatchLimit + 1,
                    Aggregate = new[] { "last_created" },
                    Columns = new[] { "username" },
                    Filter = new ReportFilter
                    {
                        EventTypes = LoginEventTypes,
                        Username = batch,
                        Created = new CreatedFilter { Min = fromTs },
                    },
                };

                GetAuditEventReportsResponse rs;
                try
                {
                    rs = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(rq);
                    EnsureAuditReportSuccess(rs, "User report audit request");
                }
                catch (KeeperApiException ex) when (
                    string.Equals(ex.Code, "access_denied", StringComparison.OrdinalIgnoreCase) ||
                    ex.Message.IndexOf("filter: no rows to be returned", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    Trace.TraceWarning($"Failed to query audit events: {ex.Message}");
                    foreach (var email in batch)
                    {
                        failedEmails.Add(email);
                    }
                    return;
                }

                var events = rs.Events;
                if (events == null) return;

                if (events.Count > LoginReportBatchLimit && batch.Length > 1)
                {
                    var mid = batch.Length / 2;
                    await QueryLastLoginBatch(auth, batch.Take(mid).ToArray(), fromTs, lastLoginMap, failedEmails);
                    await QueryLastLoginBatch(auth, batch.Skip(mid).ToArray(), fromTs, lastLoginMap, failedEmails);
                    return;
                }

                foreach (var evt in events)
                {
                    if (!evt.TryGetValue("username", out var unameObj) || unameObj == null) continue;
                    if (!evt.TryGetValue("last_created", out var lastCreatedObj) || lastCreatedObj == null) continue;
                    if (!(lastCreatedObj is IConvertible conv)) continue;

                    var username = unameObj.ToString().ToLowerInvariant();
                    var lastCreated = conv.ToInt64(CultureInfo.InvariantCulture);
                    if (lastCreated <= 0) continue;

                    // Take the max rather than overwrite: if the server ever returns more than one row
                    // for the same username (the "grouped by username" assumption above is inferred from
                    // documented report_type behavior, not a hard API guarantee), this still converges on
                    // the true last login instead of silently keeping whichever row happened to be last.
                    if (!lastLoginMap.TryGetValue(username, out var existing) || lastCreated > existing)
                    {
                        lastLoginMap[username] = lastCreated;
                    }
                }
            }
        }
    }
}
