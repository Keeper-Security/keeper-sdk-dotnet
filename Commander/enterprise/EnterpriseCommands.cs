using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Authentication;
using Cli;
using Commander.Enterprise;
using CommandLine;
using Enterprise;
using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;
using KeeperSecurity.Enterprise;
using KeeperSecurity.Enterprise.AuditLogCommands;
using KeeperSecurity.Plugins.EPM;
using Commander.EPM;
using Commander.PAM;
using KeeperSecurity.Plugins.PAM;
using KeeperSecurity.Utils;
using KeeperSecurity.Enterprise.ReportingPlugin;
using System.Data;
using KeeperSecurity.Compliance;
using KeeperSecurity.Storage;
using static KeeperSecurity.Enterprise.AuditLogExtensions;
using EnterpriseData = KeeperSecurity.Enterprise.EnterpriseData;
using EnterpriseUser = KeeperSecurity.Enterprise.EnterpriseUser;
using EnterpriseTeam = KeeperSecurity.Enterprise.EnterpriseTeam;
using EnterpriseRole = KeeperSecurity.Enterprise.EnterpriseRole;

namespace Commander
{
    internal interface IEnterpriseContext
    {
        EnterpriseLoader Enterprise { get; }
        EnterpriseData EnterpriseData { get; }
        RoleData RoleManagement { get; }
        QueuedTeamDataManagement QueuedTeamManagement { get; }
        UserAliasData UserAliasData { get; }

        DeviceApprovalData DeviceApproval { get; }

        bool AutoApproveAdminRequests { get; set; }
        Dictionary<long, byte[]> UserDataKeys { get; }

        EcPrivateKey EnterprisePrivateKey { get; set; }

        IDictionary<string, AuditEventType> AuditEvents { get; set; }
    }

    /// <summary>
    /// Minimal context required by PAM commands. Available to all authenticated users
    /// (enterprise admins and non-admins); EnterpriseData is null for non-admins.
    /// </summary>
    internal interface IPamContext
    {
        IAuthentication Auth { get; }
        EnterpriseData EnterpriseData { get; }
        KeeperSecurity.Vault.VaultOnline Vault { get; }
    }

    internal static class IEnterpriseContextExtensions
    {
        private static readonly Dictionary<IEnterpriseContext, IEpmAdmin> _epmPlugins = new Dictionary<IEnterpriseContext, IEpmAdmin>();
        private static readonly Dictionary<object, IPamPlugin> _pamPlugins = new Dictionary<object, IPamPlugin>();

        internal static bool HasEnterprisePrivilege(this IEnterpriseContext context, string privilege)
        {
            if (context?.EnterpriseData == null || context.RoleManagement == null ||
                string.IsNullOrWhiteSpace(privilege)) return false;

            var username = context.Enterprise?.Auth?.Username;
            return context.RoleManagement.HasPrivilege(context.EnterpriseData, username, privilege);
        }

        internal static bool RequireEnterprisePrivilege(this IEnterpriseContext context, string privilege)
        {
            if (context.HasEnterprisePrivilege(privilege)) return true;
            Console.Error.WriteLine($"Access denied: the {privilege} privilege is required.");
            return false;
        }

        internal static KeeperSecurity.Vault.VaultOnline GetVault(this IEnterpriseContext context)
        {
            if (context is ConnectedContext connected)
            {
                return connected._vaultContext.Vault;
            }

            return null;
        }

        internal static IEpmAdmin GetEpmPlugin(this IEnterpriseContext context)
        {
            if (!context.Enterprise?.Auth?.AuthContext?.IsEnterpriseAdmin ?? true)
            {
                return null;
            }

            if (_epmPlugins.TryGetValue(context, out var plugin))
            {
                return plugin;
            }

            try
            {
                var epmPlugin = new EpmPlugin(context.Enterprise);
                _epmPlugins[context] = epmPlugin;
                return epmPlugin;
            }
            catch
            {
                return null;
            }
        }

        internal static IPamPlugin GetPamPlugin(this IPamContext context)
        {
            if (context?.Auth?.AuthContext == null)
            {
                return null;
            }

            lock (_pamPlugins)
            {
                if (_pamPlugins.TryGetValue(context, out var plugin))
                {
                    return plugin;
                }

                try
                {
                    var getConnection = Program.CommanderStorage.GetPamConnectionFactory();
                    var pamPlugin = new PamPlugin(context.Auth, getConnection);
                    _pamPlugins[context] = pamPlugin;
                    return pamPlugin;
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Failed to initialize PAM plugin: {ex.Message}");
                    return null;
                }
            }
        }

        /// <summary>
        /// Sync rotation data from the vault to PAM offline storage.
        /// Skips the operation when PAM is unavailable or the user is not an enterprise admin.
        /// Failures should be handled separately because the main vault sync may have already completed.
        /// </summary>
        internal static void RefreshRecordRotations(this IEnterpriseContext context)
        {
            var pamContext = context as IPamContext;
            if (pamContext == null)
            {
                return;
            }

            var vault = pamContext.Vault;
            if (vault == null)
            {
                return;
            }

            var plugin = pamContext.GetPamPlugin();
            if (plugin == null)
            {
                return;
            }

            var replaceAll = vault.ConsumeRotationsCleared();
            plugin.MergeRecordRotationsFromVault(vault, replaceAll);
        }

        /// <summary>
        /// Clears plugin caches so resources can be cleaned up during logout/dispose.
        /// </summary>
        internal static void ReleaseEnterprisePlugins(this IEnterpriseContext context)
        {
            if (context == null)
            {
                return;
            }

            lock (_pamPlugins)
            {
                _pamPlugins.Remove(context);
            }
            _epmPlugins.Remove(context);
        }
    }

    internal static class PamCommandRegistration
    {
        internal static void AppendPamCommands(this IPamContext context, CliCommands cli)
        {
            if (cli.Commands.ContainsKey("pam-sync-down"))
            {
                return; // already registered; avoid duplicate-key crash
            }

            var pamSyncDown = new PamSyncDownCommand(context);
            cli.Commands.Add("pam-sync-down",
                new ParseableCommand<PamSyncDownOptions>
                {
                    Order = 86,
                    Description = "Sync PAM data from server",
                    Action = async options => { await pamSyncDown.ExecuteAsync(options); },
                });
            cli.Aliases["pam-sync"] = "pam-sync-down";

            var pamGateway = new PamGatewayCommand(context);
            cli.Commands.Add("pam-gateway",
                new ParseableCommand<PamGatewayOptions>
                {
                    Order = 87,
                    Description = "Manage PAM gateways",
                    Action = async options => { await pamGateway.ExecuteAsync(options); },
                });
            cli.Aliases["pam-gw"] = "pam-gateway";

            var pamRotation = new PamRotationCommand(context);
            cli.Commands.Add("pam-rotation",
                new ParseableCommand<PamRotationOptions>
                {
                    Order = 88,
                    Description = "Manage PAM record rotation schedules",
                    Action = async options => { await pamRotation.ExecuteAsync(options); },
                });
            cli.Aliases["pam-rot"] = "pam-rotation";

            var pamConfig = new PamConfigCommand(context);
            cli.Commands.Add("pam-config",
                new ParseableCommand<PamConfigOptions>
                {
                    Order = 89,
                    Description = "Manage PAM configurations",
                    Action = async options => { await pamConfig.ExecuteAsync(options); },
                });
            cli.Aliases["pam-cfg"] = "pam-config";

            var pamAction = new PamActionCommand(context);
            cli.Commands.Add("pam-action",
                new ParseableCommand<PamActionOptions>
                {
                    Order = 90,
                    Description = "Execute PAM gateway actions (rotate, job-info)",
                    Action = async options => { await pamAction.ExecuteAsync(options); },
                });
            cli.Aliases["pam-act"] = "pam-action";

            var pamConnection = new PamConnectionCommand(context);
            cli.Commands.Add("pam-connection",
                new ParseableCommand<PamConnectionOptions>
                {
                    Order = 91,
                    Description = "Configure PAM connections on resources",
                    Action = async options => { await pamConnection.ExecuteAsync(options); },
                });
            cli.Aliases["pam-conn"] = "pam-connection";

            var pamLaunch = new PamLaunchCommand(context);
            cli.Commands.Add("pam-launch",
                new ParseableCommand<PamLaunchCliOptions>
                {
                    Order = 92,
                    Description = "Validate a PAM launch (preflight)",
                    Action = async options => { await pamLaunch.ExecuteAsync(options); },
                });
            cli.Aliases["pam-l"] = "pam-launch";

            var pamRbi = new PamRbiCommand(context);
            cli.Commands.Add("pam-rbi",
                new ParseableCommand<PamRbiOptions>
                {
                    Order = 93,
                    Description = "Configure PAM Remote Browser Isolation settings",
                    Action = async options => { await pamRbi.ExecuteAsync(options); },
                });
            cli.Aliases["pam-remote-browser"] = "pam-rbi";

            var pamWorkflow = new PamWorkflowCommand(context);
            cli.Commands.Add("pam-workflow",
                new PamWorkflowParseableCommand
                {
                    Order = 94,
                    Description = "Manage PAM workflow configurations",
                    Action = async options => { await pamWorkflow.ExecuteAsync(options); },
                });
            cli.Aliases["pam-wf"] = "pam-workflow";
        }
    }

    internal static class EnterpriseExtensions
    {
        internal static void AppendEnterpriseCommands(this IEnterpriseContext context, CliCommands cli)
        {
            cli.Commands.Add("enterprise-get-data",
                new Cli.SimpleCommand
                {
                    Order = 60,
                    Description = "Retrieve enterprise data",
                    Action = async _ => { await context.Enterprise.Load(); },
                });

            cli.Commands.Add("enterprise-node",
                new ParseableCommand<EnterpriseNodeOptions>
                {
                    Order = 61,
                    Description = "Manage Enterprise Nodes",
                    Action = async options => { await context.EnterpriseNodeCommand(options); },
                });

            cli.Commands.Add("enterprise-user",
                new ParseableCommand<EnterpriseUserOptions>
                {
                    Order = 62,
                    Description = "Manage Enterprise Users",
                    Action = async options => { await context.EnterpriseUserCommand(options); },
                });

            cli.Commands.Add("enterprise-team",
                new ParseableCommand<EnterpriseTeamOptions>
                {
                    Order = 63,
                    Description = "Manage Enterprise Teams",
                    Action = async options => { await context.EnterpriseTeamCommand(options); },
                });

            cli.Commands.Add("enterprise-role",
                new ParseableCommand<EnterpriseRoleOptions>
                {
                    Order = 64,
                    Description = "Manage Enterprise Roles",
                    Action = async options => { await context.RoleManagement.EnterpriseRoleCommand(context.EnterpriseData, options); },
                });

            cli.Commands.Add("enterprise-device",
                new ParseableCommand<EnterpriseDeviceOptions>
                {
                    Order = 65,
                    Description = "Manage User Devices",
                    Action = async options => { await context.EnterpriseDeviceCommand(options); },
                });
            cli.Commands.Add("device-admin-list",
                new ParseableCommand<DeviceAdminListOptions>
                {
                    Order = 95,
                    Description = "List devices registered to enterprise user(s)",
                    Action = async options => { await context.DeviceAdminListCommand(options); },
                });
            cli.Commands.Add("device-admin-action",
                new ParseableCommand<DeviceAdminActionOptions>
                {
                    Order = 96,
                    Description = "Perform an action on enterprise user device(s) (logout, remove, lock, unlock, account-lock, account-unlock)",
                    Action = async options => { await context.DeviceAdminActionCommand(options); },
                });
            cli.Commands.Add("team-approve",
                new ParseableCommand<TeamApproveCommandOptions>
                {
                    Order = 68,
                    Description = "Approve queued teams and users provisioned by SCIM or Active Directory Bridge",
                    Action = async options => { await context.TeamApproveCommand(options); },
                });
            cli.Commands.Add("enterprise-push",
                new ParseableCommand<EnterprisePushCommandOptions>
                {
                    Order = 69,
                    Description = "Populate user and team vaults with predetermined records",
                    Action = async options => { await context.EnterprisePushCommand(options); },
                });
            cli.Commands.Add("transfer-user",
                new ParseableCommand<EnterpriseTransferUserOptions>
                {
                    Order = 66,
                    Description = "Transfer User Account",  
                    Action = async options => { await context.TransferUserCommand(options); },
                });

            cli.Commands.Add("extend-account-share-expiration",
                new ParseableCommand<EnterpriseUsersOptions>
                {
                    Order = 67,
                    Description = "Extend Account Share Expiration",
                    Action = async options => { await context.ExtendAccountShareExpirationCommand(options); },
                });
            cli.Commands.Add("audit-report",
                new ParseableCommand<AuditReportOptions>
                {
                    Order = 70,
                    Description = "Run an audit trail report.",
                    Action = async options => { await context.RunAuditEventsReport(options); },
                });

            cli.Commands.Add("user-report",
                new ParseableCommand<UserReportOptions>
                {
                    Order = 75,
                    Description = "Run an enterprise user report",
                    Action = async options => { await UserReportCommand.ExecuteAsync(context, options); },
                });

            cli.Commands.Add("audit-alert",
                new ParseableCommand<AuditAlertOptions>
                {
                    Order = 78,
                    Description = "Manage enterprise audit alerts",
                    Action = async options => { await AuditAlertCommand.ExecuteAsync(context, options); },
                });
            cli.Aliases["aa"] = "audit-alert";

            cli.Commands.Add("msp-billing-report",
                new ParseableCommand<MspBillingReportOptions>
                {
                    Order = 76,
                    Description = "Run an MSP consumption billing report",
                    Action = async options => { await MspBillingReportCommand.ExecuteAsync(context, options); },
                });
            cli.Aliases["mbr"] = "msp-billing-report";

            cli.Commands.Add("action-report",
                new ParseableCommand<Enterprise.ActionReportCommandOptions>
                {
                    Order = 71,
                    Description = "Run an action report based on user activity",
                    Action = async options => { await context.ActionReportCommand(options, Program.GetInputManager()); },
                });
            cli.Commands.Add("enterprise-info",
                new ParseableCommand<EnterpriseInfoOptions>
                {
                    Order = 72,
                    Description = "Get enterprise information",
                    Action = async options => { await context.EnterpriseInfoCommand(options); },
                });
            var epmSyncDown = new EpmSyncDownCommand(context);
            cli.Commands.Add("epm-sync-down",
                new ParseableCommand<EpmSyncDownOptions>
                {
                    Order = 80,
                    Description = "Sync EPM data from server",
                    Action = async options => { await epmSyncDown.ExecuteAsync(options); },
                });
            cli.Aliases["epm-sync"] = "epm-sync-down";

            var epmDeployment = new EpmDeploymentCommand(context);
            cli.Commands.Add("epm-deployment",
                new ParseableCommand<EpmDeploymentOptions>
                {
                    Order = 81,
                    Description = "Manage EPM deployments",
                    Action = async options => { await epmDeployment.ExecuteAsync(options); },
                });
            cli.Aliases["epm-dep"] = "epm-deployment";

            var epmAgent = new EpmAgentCommand(context);
            cli.Commands.Add("epm-agent",
                new ParseableCommand<EpmAgentOptions>
                {
                    Order = 82,
                    Description = "Manage EPM agents",
                    Action = async options => { await epmAgent.ExecuteAsync(options); },
                });

            var epmPolicy = new EpmPolicyCommand(context);
            cli.Commands.Add("epm-policy",
                new ParseableCommand<EpmPolicyOptions>
                {
                    Order = 83,
                    Description = "Manage EPM policies",
                    Action = async options => { await epmPolicy.ExecuteAsync(options); },
                });

            var epmCollection = new EpmCollectionCommand(context);
            cli.Commands.Add("epm-collection",
                new ParseableCommand<EpmCollectionOptions>
                {
                    Order = 84,
                    Description = "Manage EPM collections",
                    Action = async options => { await epmCollection.ExecuteAsync(options); },
                });

            var epmApproval = new EpmApprovalCommand(context);
            cli.Commands.Add("epm-approval",
                new ParseableCommand<EpmApprovalOptions>
                {
                    Order = 85,
                    Description = "Manage EPM approvals",
                    Action = async options => { await epmApproval.ExecuteAsync(options); },
                });

            if (context is McEnterpriseContext mcContext)
            {
                mcContext.AppendPamCommands(cli);
            }

            cli.Commands.Add("security-audit-report",
                new ParseableCommand<Enterprise.SecurityAuditReportOptions>
                {
                    Order = 73,
                    Description = "Generate a password security strength report for enterprise users",
                    Action = async options => { await context.SecurityAuditReportCommand(options, Program.GetInputManager()); },
                });

            cli.Commands.Add("breachwatch-report",
                new ParseableCommand<Enterprise.BreachWatchReportOptions>
                {
                    Order = 74,
                    Description = "Run an enterprise BreachWatch security report",
                    Action = async options => { await context.BreachWatchReportCommand(options, Program.GetInputManager()); },
                });
                
            cli.Aliases["eget"] = "enterprise-get-data";
            cli.Aliases["en"] = "enterprise-node";
            cli.Aliases["eu"] = "enterprise-user";
            cli.Aliases["et"] = "enterprise-team";
            cli.Aliases["er"] = "enterprise-role";
            cli.Aliases["ed"] = "enterprise-device";
            cli.Aliases["ei"] = "enterprise-info";
            cli.Aliases["bw-report"] = "breachwatch-report";
            cli.Aliases["ta"] = "team-approve";


            if (context.Enterprise.EcPrivateKey == null)
            {
                cli.Commands.Add("enterprise-add-key",
                    new Cli.SimpleCommand
                    {
                        Order = 63,
                        Description = "Register ECC key pair",
                        Action = async options => { await context.EnterpriseRegisterEcKey(cli); },
                    });
            }
            else
            {
                context.EnterprisePrivateKey = CryptoUtils.LoadEcPrivateKey(context.Enterprise.EcPrivateKey);
            }
        }

        public static IEnumerable<string> GetNodePath(this EnterpriseData enterpriseData, EnterpriseNode node)
        {
            while (true)
            {
                yield return node.DisplayName;
                if (node.Id <= 0) yield break;
                if (!enterpriseData.TryGetNode(node.ParentNodeId, out var parent)) yield break;
                node = parent;
            }
        }

        public static void PrintNodeTree(this EnterpriseData enterpriseData, EnterpriseNode eNode, string indent, bool verbose, bool last)
        {
            var isRoot = string.IsNullOrEmpty(indent);
            Console.WriteLine(indent + (isRoot ? "" : "+-- ") + eNode.DisplayName + (verbose ? $" ({eNode.Id})" : "") + (verbose && eNode.RestrictVisibility ? " [Isolated]" : ""));
            indent += isRoot ? " " : (last ? "    " : "|   ");
            var subNodes = eNode.Subnodes
                .Select(x => enterpriseData.TryGetNode(x, out var node) ? node : null)
                .Where(x => x != null)
                .OrderBy(x => x.DisplayName ?? "")
                .ToArray();
            for (var i = 0; i < subNodes.Length; i++)
            {
                enterpriseData.PrintNodeTree(subNodes[i], indent, verbose, i == subNodes.Length - 1);
            }
        }

        internal static EnterpriseNode ResolveNodeName(this EnterpriseData enterpriseData, string nodeName)
        {
            if (nodeName.All(x => char.IsDigit(x)))
            {
                if (long.TryParse(nodeName, out var nodeId))
                {
                    if (enterpriseData.TryGetNode(nodeId, out var node))
                    {
                        return node;
                    }
                }
            }

            var nodes = enterpriseData.Nodes.Where(x => string.Equals(nodeName, x.DisplayName, StringComparison.InvariantCultureIgnoreCase)).ToArray();
            if (nodes.Length == 1)
            {
                return nodes[0];
            }
            if (nodes.Length == 0)
            {
                throw new Exception($"Parent node \"{nodeName}\" is not found.");
            }
            else
            {
                throw new Exception($"There are {nodes.Length} nodes with name \"{nodeName}\". Use NodeID instead of Node name.");
            }
        }

        public static async Task EnterpriseNodeCommand(this IEnterpriseContext context, EnterpriseNodeOptions arguments)
        {
            var enterpriseData = context.EnterpriseData;
            if (string.IsNullOrEmpty(arguments.Command)) arguments.Command = "tree";

            if (arguments.Force)
            {
                await enterpriseData.Enterprise.Load();
            }

            if (enterpriseData.RootNode == null) throw new Exception("Enterprise data: cannot get root node");

            if (string.Equals(arguments.Command, "wipe-out", StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(arguments.Node))
                {
                    Console.WriteLine("wipe-out requires node name or ID.");
                    return;
                }
                var wipeNode = enterpriseData.ResolveNodeName(arguments.Node);
                if (wipeNode.Id == enterpriseData.RootNode.Id)
                {
                    Console.WriteLine("Cannot wipe out root node.");
                    return;
                }
                Console.WriteLine("This action cannot be undone.");
                Console.Write("Do you want to proceed with deletion? (Yes/No) : ");
                var answer = (await Program.GetInputManager().ReadLine())?.Trim() ?? "";
                if (string.Compare(answer, "y", StringComparison.InvariantCultureIgnoreCase) == 0) answer = "yes";
                if (string.Compare(answer, "yes", StringComparison.InvariantCultureIgnoreCase) != 0)
                    return;
                await EnterpriseNodeWipeOut(context, wipeNode);
                return;
            }

            EnterpriseNode parentNode = null;
            if (!string.IsNullOrEmpty(arguments.Parent))
            {
                parentNode = enterpriseData.ResolveNodeName(arguments.Parent);
            }

            if (string.Equals(arguments.Command, "add", StringComparison.OrdinalIgnoreCase)) 
            {
                if (string.IsNullOrEmpty(arguments.Node))
                {
                    Console.WriteLine($"\"node\" parameter is missing");
                }
                else
                {
                    var node = await enterpriseData.CreateNode(arguments.Node, parentNode);
                    Console.WriteLine($"Node \"{arguments.Node}\" created.");
                    if (arguments.RestrictVisibility)
                    {
                        await enterpriseData.SetRestrictVisibility(node.Id);
                    }
                }
            }
            else
            {
                EnterpriseNode node;
                if (string.IsNullOrEmpty(arguments.Node))
                {
                    if (string.Equals(arguments.Command, "tree", StringComparison.OrdinalIgnoreCase))
                    {
                        node = enterpriseData.RootNode;
                    }
                    else
                    {
                        Console.WriteLine($"\"node\" parameter is missing");
                        return;
                    }
                }
                else
                {
                    node = enterpriseData.ResolveNodeName(arguments.Node);
                }

                switch (arguments.Command.ToLowerInvariant())
                {
                    case "tree":
                    {
                        enterpriseData.PrintNodeTree(node, "", arguments.Verbose, true);
                        return;
                    }

                    case "update":
                        if (!string.IsNullOrEmpty(arguments.Name))
                        {
                            node.DisplayName = arguments.Name;
                        }
                        if (parentNode == null)
                        {
                            if (node.ParentNodeId > 0)
                            {
                                if (enterpriseData.TryGetNode(node.ParentNodeId, out var existingParent))
                                {
                                    parentNode = existingParent;
                                }
                                else
                                {
                                    parentNode = enterpriseData.RootNode;
                                }
                            }
                            else
                            {
                                parentNode = enterpriseData.RootNode;
                            }
                        }
                        await enterpriseData.UpdateNode(node, parentNode);
                        Console.WriteLine($"Node \"{node.DisplayName}\" updated.");
                        if (arguments.RestrictVisibility)
                        {
                            await enterpriseData.SetRestrictVisibility(node.Id);
                            await enterpriseData.Enterprise.Load();
                            Console.WriteLine($"Node Isolation: {(node.RestrictVisibility ? "ON" : "OFF")}");
                        }

                        break;

                    case "delete":
                        await enterpriseData.DeleteNode(node.Id);
                        Console.WriteLine($"Node \"{node.DisplayName}\" deleted.");
                        break;
                    
                    case "set-custom-invitation":
                        if (string.IsNullOrEmpty(arguments.JsonFilePath))
                        {
                            Console.WriteLine("JSON file path parameter is mandatory.");
                            return;
                        }

                        await enterpriseData.SetEnterpriseCustomInvitation(node.Id, arguments.JsonFilePath);
                        Console.WriteLine($"Custom invitation set for node \"{node.DisplayName}\"");
                        break;

                    case "get-custom-invitation":
                        var invitation = await enterpriseData.GetEnterpriseCustomInvitation(node.Id);
                        Console.WriteLine($"Custom invitation for node \"{node.DisplayName}\":");
                        Console.WriteLine($"Subject: {invitation.Subject}");
                        Console.WriteLine($"Header: {invitation.Header}");
                        Console.WriteLine($"Body: {invitation.Body}"); 
                        Console.WriteLine($"Button Label: {invitation.ButtonLabel}");
                        break;

                    case "upload-custom-logo":
                        if (string.IsNullOrEmpty(arguments.LogoType))
                        {
                            Console.WriteLine("Logo type parameter is mandatory.");
                            return;
                        }
                        if (string.IsNullOrEmpty(arguments.LogoPath))
                        {
                            Console.WriteLine("Logo path parameter is mandatory.");
                            return;
                        }
                        
                        var logoResponse = await enterpriseData.UploadEnterpriseCustomLogo(node.Id, arguments.LogoType, arguments.LogoPath);
                        Console.WriteLine($"Custom logo uploaded for node \"{node.DisplayName}\"");
                        Console.WriteLine($"Logo status: {logoResponse.Status}");
                        Console.WriteLine($"Logo path: {logoResponse.LogoPath}");
                        break;

                    default:
                        Console.WriteLine($"Unsupported command \"{arguments.Command}\": available commands \"tree\", \"add\", \"update\", \"delete\", \"wipe-out\", \"set-custom-invitation\", \"get-custom-invitation\", \"upload-custom-logo\"");
                        break;
                }
            }
            await enterpriseData.Enterprise.Load();
        }

        private static async Task EnterpriseNodeWipeOut(IEnterpriseContext context, EnterpriseNode node)
        {
            var enterpriseData = context.EnterpriseData;
            var roleData = context.RoleManagement;
            var subNodes = new List<long> { node.Id };
            var pos = 0;
            while (pos < subNodes.Count)
            {
                var childIds = enterpriseData.Nodes
                    .Where(n => n.ParentNodeId == subNodes[pos])
                    .Select(n => n.Id)
                    .ToList();
                subNodes.AddRange(childIds);
                pos++;
            }
            var nodeSet = new HashSet<long>(subNodes);
            var roles = roleData.Roles.Where(r => nodeSet.Contains(r.ParentNodeId)).ToList();
            var userIds = new HashSet<long>(enterpriseData.Users
                .Where(u => nodeSet.Contains(u.ParentNodeId))
                .Select(u => u.Id));
            var roleIds = new HashSet<long>(roles.Select(r => r.Id));

            foreach (var r in roles)
            {
                foreach (var userId in roleData.GetUsersForRole(r.Id).ToList())
                {
                    if (!enterpriseData.TryGetUserById(userId, out var u)) continue;
                    try
                    {
                        await roleData.RemoveUserFromRole(r, u);
                        await enterpriseData.Enterprise.Load();
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"Warning: could not remove user {u.Email} from role {r.DisplayName}: {ex.Message}");
                    }
                }
            }

            foreach (var link in roleData.GetManagedNodes().ToList())
            {
                if (!nodeSet.Contains(link.ManagedNodeId) && !roleIds.Contains(link.RoleId)) continue;
                if (!roleData.TryGetRole(link.RoleId, out var mRole) || !enterpriseData.TryGetNode(link.ManagedNodeId, out var mNode))
                    continue;
                try
                {
                    await roleData.RoleManagedNodeRemove(mRole, mNode);
                    await enterpriseData.Enterprise.Load();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: could not remove managed node {link.ManagedNodeId} from role {mRole.DisplayName}: {ex.Message}");
                }
            }

            foreach (var r in roles)
            {
                try
                {
                    await roleData.DeleteRole(r);
                    await enterpriseData.Enterprise.Load();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: could not delete role {r.DisplayName}: {ex.Message}");
                }
            }

            foreach (var userId in userIds)
            {
                if (!enterpriseData.TryGetUserById(userId, out var user)) continue;
                try
                {
                    await enterpriseData.DeleteUser(user);
                    await enterpriseData.Enterprise.Load();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: could not delete user {user.Email}: {ex.Message}");
                }
            }

            var queuedTeamsInNode = context.QueuedTeamManagement.QueuedTeams
                .Where(qt => nodeSet.Contains(qt.ParentNodeId))
                .Select(qt => qt.Uid)
                .ToList();
            foreach (var uid in queuedTeamsInNode)
            {
                try
                {
                    await enterpriseData.DeleteTeam(uid);
                    await enterpriseData.Enterprise.Load();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: could not delete queued team {uid}: {ex.Message}");
                }
            }

            var teamsInNode = enterpriseData.Teams
                .Where(t => nodeSet.Contains(t.ParentNodeId))
                .Select(t => t.Uid)
                .ToList();
            foreach (var uid in teamsInNode)
            {
                try
                {
                    await enterpriseData.DeleteTeam(uid);
                    await enterpriseData.Enterprise.Load();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: could not delete team {uid}: {ex.Message}");
                }
            }

            subNodes.RemoveAt(0);
            subNodes.Reverse();
            foreach (var nodeId in subNodes)
            {
                try
                {
                    await enterpriseData.DeleteNode(nodeId);
                    await enterpriseData.Enterprise.Load();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: could not delete node {nodeId}: {ex.Message}");
                }
            }

            Console.WriteLine($"Node \"{node.DisplayName}\" and its content have been wiped out.");
        }
        public static async Task EnterpriseUserCommand(this IEnterpriseContext context, EnterpriseUserOptions arguments)
        {
            if (string.IsNullOrEmpty(arguments.Command))
            {
                arguments.Command = "list";
            }
            else
            {
                arguments.Command = arguments.Command.ToLowerInvariant();
            }

            if (arguments.Force)
            {
                await context.Enterprise.Load();
            }

            if (arguments.Command == "list")
            {
                var users = context.EnterpriseData.Users
                    .Where(x =>
                    {
                        if (string.IsNullOrEmpty(arguments.User)) return true;
                        if (x.Email.StartsWith(arguments.User, StringComparison.InvariantCultureIgnoreCase)) return true;
                        var m = Regex.Match(x.Email, arguments.User, RegexOptions.IgnoreCase);
                        if (m.Success) return true;
                        if (!string.IsNullOrEmpty(x.DisplayName))
                        {
                            m = Regex.Match(x.DisplayName, arguments.User, RegexOptions.IgnoreCase);
                            if (m.Success) return true;
                        }

                        var status = x.UserStatus.ToString();
                        m = Regex.Match(status, arguments.User, RegexOptions.IgnoreCase);
                        return m.Success;
                    })
                    .ToArray();

                var tab = new Tabulate(5)
                {
                    DumpRowNo = true
                };
                tab.AddHeader("Email", "Display Name", "Status", "Teams", "Aliases");
                foreach (var user in users)
                {
                    var teams = context.EnterpriseData.GetTeamsForUser(user.Id);
                    var aliases = context.UserAliasData.GetAliasesForUser(user.Id).Where(x => x != user.Email).ToArray();
                    tab.AddRow(user.Email, user.DisplayName, user.UserStatus.ToString(), teams?.Length ?? 0, aliases);
                }

                tab.Sort(1);
                tab.Dump();
                return;
            }

            if (string.IsNullOrEmpty(arguments.User))
            {
                Console.WriteLine("User parameter cannot be empty");
                return;
            }

            if (arguments.Command == "invite")
            {
                var options = new InviteUserOptions
                {
                    FullName = arguments.FullName,
                };
                if (!string.IsNullOrEmpty(arguments.Node))
                {
                    try
                    {
                        var n = context.EnterpriseData.ResolveNodeName(arguments.Node);
                        options.NodeId = n.Id;
                    }
                    catch { }
                }
                await context.EnterpriseData.InviteUser(arguments.User, options);
                Console.WriteLine($"User {arguments.User} invited.");
                return;
            }

            if (arguments.Command == "resend-invite")
            {
                var user = context.EnterpriseData.Users.FirstOrDefault(x => string.Equals(x.Email, arguments.User, StringComparison.InvariantCultureIgnoreCase));
                if (user == null)
                {
                    Console.WriteLine($"User \"{arguments.User}\" not found");
                    return;
                }
                try
                {
                    await context.EnterpriseData.ResendEnterpriseInvite(user);
                    Console.WriteLine($"Invite for {arguments.User} resent.");
                    return;
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Failed to resend invite: {ex.Message}");
                    return;
                }
            }

            KeeperSecurity.Enterprise.EnterpriseUser singleUser = null;
            if (arguments.User.All(x => char.IsDigit(x)))
            {
                if (long.TryParse(arguments.User, out var userId))
                {
                    context.EnterpriseData.TryGetUserById(userId, out singleUser);
                }
            }
            if (singleUser == null)
            {
                context.EnterpriseData.TryGetUserByEmail(arguments.User, out singleUser);
            }
            if (singleUser == null)
            {
                Console.WriteLine($"Enterprise user \"{arguments.User}\" not found");
                return;
            }

            if (arguments.Command == "view")
            {
                var tab = new Tabulate(2)
                {
                    DumpRowNo = false
                };
                tab.SetColumnRightAlign(0, true);
                tab.AddRow(" User Email:", singleUser.Email);
                tab.AddRow(" User Name:", singleUser.DisplayName);
                tab.AddRow(" User ID:", singleUser.Id.ToString());
                tab.AddRow(" Status:", singleUser.UserStatus.ToString());

                var teams = context.EnterpriseData.GetTeamsForUser(singleUser.Id) ?? Enumerable.Empty<string>();

                var teamNames = teams
                    .Select(x => context.EnterpriseData.TryGetTeam(x, out var team) ? team.Name : null)
                    .Where(x => !string.IsNullOrEmpty(x))
                    .ToArray();
                Array.Sort(teamNames);
                tab.AddRow(" Teams:", teamNames.Length > 0 ? teamNames[0] : "");
                for (var i = 1; i < teamNames.Length; i++)
                {
                    tab.AddRow("", teamNames[i]);
                }

                if (context.EnterpriseData.TryGetNode(singleUser.ParentNodeId, out var node))
                {
                    var nodes = context.EnterpriseData.GetNodePath(node).ToArray();
                    Array.Reverse(nodes);
                    tab.AddRow(" Node:", string.Join(" -> ", nodes));
                }

                tab.Dump();
            }
            else if (arguments.Command == "alias-add" || arguments.Command == "alias-remove")
            {
                if (string.IsNullOrEmpty(arguments.Alias))
                {
                    Console.WriteLine("User alias parameter is mandatory.");
                    return;
                }
                if (arguments.Command == "alias-add")
                {
                    var aliasExists = context.UserAliasData.GetAliasesForUser(singleUser.Id).Where(x => x == arguments.Alias).Any();
                    if (aliasExists)
                    {
                        var rq = new EnterpriseUserAliasRequest
                        {
                            EnterpriseUserId = singleUser.Id,
                            Alias = arguments.Alias
                        };
                        await context.Enterprise.Auth.ExecuteAuthRest("enterprise/enterprise_user_set_primary_alias", rq);
                    }
                    else
                    {
                        var rq = new EnterpriseUserAddAliasRequestV2();
                        rq.EnterpriseUserAddAliasRequest.Add(new EnterpriseUserAddAliasRequest
                        {
                            Primary = true,
                            EnterpriseUserId = singleUser.Id,
                            Alias = arguments.Alias
                        });
                        var rs = await context.Enterprise.Auth.ExecuteAuthRest<EnterpriseUserAddAliasRequestV2, EnterpriseUserAddAliasResponse>("enterprise/enterprise_user_add_alias", rq, apiVersion: 1);
                        foreach (var st in rs.Status)
                        {
                            if (st.Status != "success")
                            {
                                Console.WriteLine($"Failed to add alias to user {st.EnterpriseUserId}: {st.Status}");
                            }
                        }
                    }
                }
                else
                {
                    var rq = new EnterpriseUserAliasRequest
                    {
                        EnterpriseUserId = singleUser.Id,
                        Alias = arguments.Alias
                    };
                    await context.Enterprise.Auth.ExecuteAuthRest("enterprise/enterprise_user_delete_alias", rq);
                }
                await context.Enterprise.Load();
            }
            else if (arguments.Command == "team-add" || arguments.Command == "team-remove")
            {
                if (string.IsNullOrEmpty(arguments.Team))
                {
                    Console.WriteLine("Team name parameter is mandatory.");
                    return;
                }

                var team = context.EnterpriseData.Teams
                    .FirstOrDefault(x =>
                    {
                        if (string.CompareOrdinal(x.Uid, arguments.Team) == 0) return true;
                        return string.Compare(x.Name, arguments.Team, StringComparison.CurrentCultureIgnoreCase) == 0;
                    });
                var queuedTeam = context.QueuedTeamManagement.QueuedTeams
                    .FirstOrDefault(x =>
                    {
                        if (string.CompareOrdinal(x.Uid, arguments.Team) == 0) return true;
                        return string.Compare(x.Name, arguments.Team, StringComparison.CurrentCultureIgnoreCase) == 0;
                    });
                if (team == null && queuedTeam == null)
                {
                    Console.WriteLine($"Team {arguments.Team} cannot be found.");
                    return;
                }

                if (arguments.Command == "team-add")
                {
                    if (team != null)
                    {
                        if (singleUser.UserStatus == UserStatus.Active)
                        {
                            await context.EnterpriseData.AddUsersToTeams(new[] { singleUser.Email }, new[] { team.Uid }, Console.WriteLine);
                        }
                        else
                        {
                            await context.QueuedTeamManagement.QueueUserToTeam(singleUser.Id, team.Uid);
                        }
                    }
                    else if (queuedTeam != null)
                    {
                        await context.QueuedTeamManagement.QueueUserToTeam(singleUser.Id, queuedTeam.Uid);
                    }
                }
                else
                {
                    if (team != null)
                    {
                        await context.EnterpriseData.RemoveUsersFromTeams(new[] { singleUser.Email }, new[] { team.Uid }, Console.WriteLine);
                    }
                    else if (queuedTeam != null)
                    {
                        await context.EnterpriseData.RemoveUsersFromTeams(new[] { singleUser.Email }, new[] { queuedTeam.Uid }, Console.WriteLine);
                    }
                }
            }
            else if (arguments.Command == "lock" || arguments.Command == "unlock")
            {
                var user = await context.EnterpriseData.SetUserLocked(singleUser, arguments.Command == "lock");
                if (user != null)
                {
                    Console.WriteLine($"User {user.Email} status: {user.UserStatus}");
                }
                else
                {
                    Console.WriteLine($"User {singleUser.Email} deleted");
                }
            }
            else if (arguments.Command == "delete")
            {
                if (!arguments.Confirm)
                {
                    Console.WriteLine("Deleting a user will also delete any records owned and shared by this user.\n" +
                        "Before you delete this user, we strongly recommend you lock their account\n" +
                        "and transfer any important records to other user.\nThis action cannot be undone.\n");
                    Console.Write("Do you want to proceed with deletion (Yes/No)? > ");
                    var answer = await Program.GetInputManager().ReadLine();
                    if (string.Compare("y", answer, StringComparison.InvariantCultureIgnoreCase) == 0)
                    {
                        answer = "yes";
                    }
                    arguments.Confirm = string.Equals(answer, "yes", StringComparison.InvariantCultureIgnoreCase);
                }
                if (!arguments.Confirm) return;

                await context.EnterpriseData.DeleteUser(singleUser);

                Console.WriteLine($"User {singleUser.Email} deleted");
            }
            else if (arguments.Command == "set-master-password-expire")
            {
                var user = context.EnterpriseData.Users.FirstOrDefault(x => string.Equals(x.Email, arguments.User, StringComparison.InvariantCultureIgnoreCase));
                if (user == null)
                {
                    Console.WriteLine($"User \"{arguments.User}\" not found");
                    return;
                }

                if (user.UserStatus != UserStatus.Active)
                {
                    Console.WriteLine($"User {arguments.User} is not active");
                    return;
                }

                try
                {
                    await context.EnterpriseData.SetMasterPasswordExpire(user.Email);
                    Console.WriteLine($"Master password expiration set for {arguments.User}");
                    return;
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Failed set master password expiration: {ex.Message}");
                }
            }
            else if (arguments.Command == "team-user-update")
            {
                if (string.IsNullOrEmpty(arguments.Team))
                {
                    Console.WriteLine("Team name parameter is mandatory.");
                    return;
                }

                if (string.IsNullOrEmpty(arguments.User))
                {
                    Console.WriteLine("User email parameter is mandatory.");
                    return;
                }

                var teams = context.EnterpriseData.Teams
                    .Where(x => string.Equals(x.Name, arguments.Team, StringComparison.InvariantCultureIgnoreCase))
                    .ToArray();

                if (teams.Length == 0)
                {
                    Console.WriteLine($"Team \"{arguments.Team}\" not found");
                    return;
                }

                if (teams.Length > 1)
                {
                    Console.WriteLine($"Multiple teams found with name \"{arguments.Team}\". Please use team UID.");
                    return;
                }

                var user = context.EnterpriseData.Users.FirstOrDefault(x => string.Equals(x.Email, arguments.User, StringComparison.InvariantCultureIgnoreCase));
                if (user == null)
                {
                    Console.WriteLine($"User \"{arguments.User}\" not found");
                    return;
                }

                if (user.UserStatus != UserStatus.Active)
                {
                    Console.WriteLine($"User {arguments.User} is not active");
                    return;
                }

                try
                {
                    await context.EnterpriseData.TeamEnterpriseUserUpdate(teams[0], user, arguments.UserType);
                    Console.WriteLine($"Team user {arguments.User} updated");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Failed to update team user: {ex.Message}");
                }
            }

            else if (arguments.Command == "user-update")
            {
                if (string.IsNullOrEmpty(arguments.User))
                {
                    Console.WriteLine("User email parameter is mandatory.");
                    return;
                }

                var user = context.EnterpriseData.Users.FirstOrDefault(x => string.Equals(x.Email, arguments.User, StringComparison.InvariantCultureIgnoreCase));
                if (user == null)
                {
                    Console.WriteLine($"User \"{arguments.User}\" not found");
                    return;
                }

                if (user.UserStatus != UserStatus.Active)
                {
                    Console.WriteLine($"User {arguments.User} is not active");
                    return;
                }

                var node = context.EnterpriseData.Nodes.FirstOrDefault(x => string.Equals(x.DisplayName, arguments.Node, StringComparison.InvariantCultureIgnoreCase));
                if (node == null)
                {
                    Console.WriteLine($"Node \"{arguments.Node}\" not found so we are taking users parent node");
                }

                try
                {
                    await context.EnterpriseData.EnterpriseUserUpdate(user, node?.Id, arguments.FullName, arguments.JobTitle, arguments.InviteeLocale);
                    Console.WriteLine($"User {arguments.User} updated");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Failed to update user: {ex.Message}");
                }
                return;
            }
            else
            {
                Console.WriteLine($"Unsupported command \"{arguments.Command}\". Commands are \"list\", \"view\", \"invite\", \"team-add\", \"team-remove\"");
            }
        }

        public static async Task TransferUserCommand(this IEnterpriseContext context, EnterpriseTransferUserOptions arguments)
        {
            KeeperSecurity.Enterprise.EnterpriseUser fromUser = null;
            if (arguments.FromUser.All(x => char.IsDigit(x)))
            {
                if (long.TryParse(arguments.FromUser, out var userId))
                {
                    context.EnterpriseData.TryGetUserById(userId, out fromUser);
                }
            }
            if (fromUser == null)
            {
                context.EnterpriseData.TryGetUserByEmail(arguments.FromUser, out fromUser);
            }
            if (fromUser == null)
            {
                Console.WriteLine($"Enterprise user \"{arguments.FromUser}\" not found");
                return;
            }
            KeeperSecurity.Enterprise.EnterpriseUser targetUser = null;
            if (arguments.TargetUser.All(x => char.IsDigit(x)))
            {
                if (long.TryParse(arguments.TargetUser, out var userId))
                {
                    context.EnterpriseData.TryGetUserById(userId, out targetUser);
                }
            }
            if (targetUser == null)
            {
                context.EnterpriseData.TryGetUserByEmail(arguments.TargetUser, out targetUser);
            }
            if (targetUser == null)
            {
                Console.WriteLine($"Enterprise user \"{arguments.TargetUser}\" not found");
                return;
            }

            if (fromUser.Id == targetUser.Id)
            {
                Console.WriteLine($"From and Target users cannot be the same.");
                return;
            }
            Console.Write($"This action cannot be undone.\n\nDo you want to proceed with transferring {fromUser.Email} account (Yes/No)? > ");
            var answer = await Program.GetInputManager().ReadLine();
            if (string.Compare("y", answer, StringComparison.InvariantCultureIgnoreCase) == 0)
            {
                answer = "yes";
            }

            if (!string.Equals(answer, "yes", StringComparison.InvariantCultureIgnoreCase)) return;

            var result = await context.EnterpriseData.TransferUserAccount(context.RoleManagement, fromUser, targetUser);
            var tab = new Tabulate(2)
            {
                DumpRowNo = false
            };

            tab.SetColumnRightAlign(0, true);
            tab.AddRow("Successfully Transferred  ", "");
            tab.AddRow("Records:", result.RecordsTransferred);
            tab.AddRow("Shared Folders:", result.SharedFoldersTransferred);
            tab.AddRow("Teams:", result.TeamsTransferred);
            if (result.RecordsCorrupted > 0 || result.SharedFoldersCorrupted > 0 || result.TeamsCorrupted > 0)
            {
                tab.AddRow("Failed to Transfer       ", "");
                if (result.RecordsCorrupted > 0)
                {
                    tab.AddRow("Records:", result.RecordsCorrupted);
                }
                if (result.SharedFoldersCorrupted > 0)
                {
                    tab.AddRow("Shared Folders:", result.SharedFoldersCorrupted);
                }
                if (result.TeamsCorrupted > 0)
                {
                    tab.AddRow("Teams:", result.TeamsCorrupted);
                }
            }
            tab.Dump();
        }

        public static async Task ExtendAccountShareExpirationCommand(this IEnterpriseContext context, EnterpriseUsersOptions options)
        {
            var availabeUsers = new Dictionary<long, KeeperSecurity.Enterprise.EnterpriseUser>();
            foreach (var u in context.EnterpriseData.Users)
            {
                if (u.AccountShareExpiration > 0)
                {
                    availabeUsers[u.Id] = u;
                }
            }
            if (availabeUsers.Count == 0)
            {
                Console.WriteLine("There are no users with pending Account Share status");
                return;
            }

            if (options.Users == null || !options.Users.Any())
            {
                var tab = new Tabulate(3)
                {
                    DumpRowNo = true
                };
                tab.AddHeader("User ID", "Email", "Expiration");
                foreach (var u in availabeUsers.Values)
                {
                    var exp = DateTimeOffset.FromUnixTimeMilliseconds(u.AccountShareExpiration).ToLocalTime();
                    tab.AddRow(u.Id, u.Email, exp.ToString("g"));
                }
                tab.Sort(1);
                tab.Dump();
                return;
            }

            var matchingUsers = new HashSet<long>();
            foreach (var user in options.Users)
            {
                var cnt = matchingUsers.Count;
                var allDigits = user.All(x => char.IsDigit(x));
                if (allDigits)
                {
                    if (long.TryParse(user, out var userId))
                    {
                        if (availabeUsers.ContainsKey(userId))
                        {
                            matchingUsers.Add(userId);
                        }
                    }
                }
                else
                {
                    foreach (var t in availabeUsers)
                    {
                        var matched = t.Value.Email.StartsWith(user, StringComparison.InvariantCultureIgnoreCase);
                        if (!matched)
                        {
                            var m = Regex.Match(t.Value.Email, user, RegexOptions.IgnoreCase);
                            matched = m.Success;

                        }
                        if (matched)
                        {
                            matchingUsers.Add(t.Key);
                        }
                    }
                }

                if (matchingUsers.Count > cnt)
                {
                    foreach (var uid in matchingUsers)
                    {
                        if (availabeUsers.ContainsKey(uid))
                        {
                            availabeUsers.Remove(uid);
                        }
                    }
                    if (availabeUsers.Count == 0)
                    {
                        break;
                    }
                }
            }
            if (matchingUsers.Count == 0)
            {
                Console.WriteLine("No users are found");
                return;
            }

            Console.Write($"Do you want to extend Account Share Expiration period for {matchingUsers.Count} account(s) (Yes/No)? > ");
            var answer = await Program.GetInputManager().ReadLine();
            if (string.Compare("y", answer, StringComparison.InvariantCultureIgnoreCase) == 0)
            {
                answer = "yes";
            }

            if (!string.Equals(answer, "yes", StringComparison.InvariantCultureIgnoreCase)) return;

            var commands = matchingUsers.Select(x => new ExtendAccountShareExpirationCommand { EnterpriseUserId = x }).Cast<KeeperApiCommand>().ToArray();

            var execRq = new ExecuteCommand
            {
                Requests = commands.Take(99).ToList()
            };
            var execRs = await context.Enterprise.Auth.ExecuteAuthCommand<ExecuteCommand, ExecuteResponse>(execRq);
            if (execRs.Results?.Count > 0)
            {
                var last = execRs.Results.Last();
                var success = execRs.Results.Count + (last.IsSuccess ? 0 : -1);
                if (success > 0)
                {
                    Console.WriteLine($"Successfully extended {success} account(s)");
                }
                if (!last.IsSuccess) 
                {
                    Console.WriteLine($"Error: {last.message}");
                }
            }

            await context.Enterprise.Load();
        }

        private static string[] _privilegeNames = new string[] { "MANAGE_NODES", "MANAGE_USER", "MANAGE_ROLES", "MANAGE_TEAMS", "RUN_REPORTS", "MANAGE_BRIDGE", "APPROVE_DEVICE", "TRANSFER_ACCOUNT" };

        // Command name constants
        private const string CMD_MANAGED_NODE_ADD = "managed-node-add";
        private const string CMD_MANAGED_NODE_UPDATE = "managed-node-update";
        private const string CMD_MANAGED_NODE_DELETE = "managed-node-delete";
        private const string CMD_ADD_PRIVILEGES = "add-privileges";
        private const string CMD_REMOVE_PRIVILEGES = "remove-privileges";
        private const string CMD_ADD_ENFORCEMENTS = "add-enforcements";
        private const string CMD_UPDATE_ENFORCEMENTS = "update-enforcements";
        private const string CMD_REMOVE_ENFORCEMENTS = "remove-enforcements";

        private static string GetNodeDisplayName(EnterpriseNode node)
        {
            return string.IsNullOrEmpty(node.DisplayName) ? node.Id.ToString() : node.DisplayName;
        }

        private static bool TryResolveNode(EnterpriseData enterpriseData, string nodeToFind, out EnterpriseNode node, out string errorMessage)
        {
            node = null;
            errorMessage = null;

            if (string.IsNullOrEmpty(nodeToFind))
            {
                errorMessage = "Node parameter is required.";
                return false;
            }

            if (long.TryParse(nodeToFind, out var nodeId))
            {
                enterpriseData.TryGetNode(nodeId, out node);
            }

            if (node == null)
            {
                var nodes = enterpriseData.Nodes
                    .Where(x => string.Equals(x.DisplayName, nodeToFind, StringComparison.InvariantCultureIgnoreCase))
                    .ToArray();

                if (nodes.Length == 1)
                {
                    node = nodes[0];
                }
                else if (nodes.Length > 1)
                {
                    errorMessage = $"More than one node with name \"{nodeToFind}\" found. Use Node ID.";
                    return false;
                }
            }

            if (node == null)
            {
                errorMessage = $"Node \"{nodeToFind}\" not found.";
                return false;
            }

            return true;
        }

        private static Dictionary<RoleEnforcementPolicies, string> ParseEnforcements(
            IEnumerable<string> enforcementInputs,
            out List<RoleEnforcementPolicies> enforcementKeys,
            out List<string> invalidEnforcements)
        {
            var enforcementDict = new Dictionary<RoleEnforcementPolicies, string>();
            enforcementKeys = new List<RoleEnforcementPolicies>();
            invalidEnforcements = new List<string>();

            foreach (var item in enforcementInputs)
            {
                var parts = item.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);

                foreach (var part in parts)
                {
                    var trimmedPart = part.Trim();
                    if (string.IsNullOrEmpty(trimmedPart)) continue;

                    var separatorIndex = trimmedPart.IndexOf('=');
                    if (separatorIndex < 0)
                    {
                        separatorIndex = trimmedPart.IndexOf(':');
                    }

                    string key;
                    string value = null;

                    if (separatorIndex > 0)
                    {
                        key = trimmedPart.Substring(0, separatorIndex).Trim();
                        value = trimmedPart.Substring(separatorIndex + 1).Trim();
                    }
                    else
                    {
                        key = trimmedPart;
                    }

                    if (Enum.TryParse<RoleEnforcementPolicies>(key, true, out var enforcementPolicy))
                    {
                        enforcementDict[enforcementPolicy] = value;
                        enforcementKeys.Add(enforcementPolicy);
                    }
                    else
                    {
                        invalidEnforcements.Add(key);
                    }
                }
            }

            return enforcementDict;
        }

        private static bool ResolveAccountShareEnforcementRole(
            RoleData roleData,
            IDictionary<RoleEnforcementPolicies, string> enforcements,
            out string errorMessage)
        {
            errorMessage = null;
            if (!enforcements.TryGetValue(RoleEnforcementPolicies.REQUIRE_ACCOUNT_SHARE, out var value))
            {
                return true;
            }

            if (bool.TryParse(value, out _))
            {
                errorMessage = "REQUIRE_ACCOUNT_SHARE requires a managed admin role name or ID, not a boolean.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(value))
            {
                errorMessage = "REQUIRE_ACCOUNT_SHARE requires a managed admin role name or ID.";
                return false;
            }

            var matchingRoles = roleData.Roles
                .Where(r => r.Id.ToString() == value.Trim() ||
                            string.Equals(r.DisplayName, value.Trim(), StringComparison.OrdinalIgnoreCase))
                .ToArray();
            if (matchingRoles.Length == 0)
            {
                errorMessage = $"REQUIRE_ACCOUNT_SHARE target role \"{value}\" was not found.";
                return false;
            }

            var managedRoleIds = new HashSet<long>(roleData.GetManagedNodes().Select(x => x.RoleId));
            matchingRoles = matchingRoles.Where(r => managedRoleIds.Contains(r.Id)).ToArray();
            if (matchingRoles.Length == 0)
            {
                errorMessage = $"REQUIRE_ACCOUNT_SHARE target role \"{value}\" is not an admin role.";
                return false;
            }

            if (matchingRoles.Length > 1)
            {
                errorMessage = $"More than one admin role matches \"{value}\". Use the role ID.";
                return false;
            }

            var targetRole = matchingRoles[0];
            var hasTransferAccount = roleData.GetManagedNodes()
                .Where(x => x.RoleId == targetRole.Id)
                .SelectMany(x => roleData.GetPrivilegesForRoleAndNode(targetRole.Id, x.ManagedNodeId))
                .Any(x => string.Equals(
                    x.PrivilegeType,
                    RoleManagedNodePrivilege.TRANSFER_ACCOUNT.ToString(),
                    StringComparison.OrdinalIgnoreCase));
            if (!hasTransferAccount)
            {
                errorMessage = $"REQUIRE_ACCOUNT_SHARE target role \"{targetRole.DisplayName}\" does not have the TRANSFER_ACCOUNT privilege.";
                return false;
            }

            // The API expects the target role ID, not its display name.
            enforcements[RoleEnforcementPolicies.REQUIRE_ACCOUNT_SHARE] = targetRole.Id.ToString();
            return true;
        }
        
        private static void PrintPrivilegeBatchResponses(
            IList<KeeperApiResponse> responses,
            IList<RoleManagedNodePrivilege> privileges)
        {
            for (int i = 0; i < responses.Count; i++)
            {
                var response = responses[i];
                var privilege = privileges[i];
                if (response.IsSuccess)
                {
                    Console.WriteLine($"Command: {response.command}, Privilege: {privilege}, Result: {response.result}");
                }
                else
                {
                    Console.WriteLine($"Command: {response.command}, Privilege: {privilege}, Result: {response.result}, Code: {response.resultCode}, Message: {response.message}");
                }
            }
        }

        private static void PrintEnforcementBatchResponses(
            IList<KeeperApiResponse> responses,
            IList<RoleEnforcementPolicies> enforcementKeys,
            Dictionary<RoleEnforcementPolicies, string> enforcementDict,
            bool includeValue = true)
        {
            for (int i = 0; i < responses.Count; i++)
            {
                var response = responses[i];
                var enforcementKey = enforcementKeys[i];
                if (response.IsSuccess)
                {
                    if (includeValue && enforcementDict.TryGetValue(enforcementKey, out var value) && value != null)
                    {
                        Console.WriteLine($"Command: {response.command}, Enforcement: {enforcementKey}={value}, Result: {response.result}");
                    }
                    else
                    {
                        Console.WriteLine($"Command: {response.command}, Enforcement: {enforcementKey}, Result: {response.result}");
                    }
                }
                else
                {
                    Console.WriteLine($"Command: {response.command}, Enforcement: {enforcementKey}, Result: {response.result}, Code: {response.resultCode}, Message: {response.message}");
                }
            }
        }

        public static async Task EnterpriseRoleCommand(this RoleData roleData, EnterpriseData enterpriseData, EnterpriseRoleOptions arguments)
        {
            if (!string.IsNullOrWhiteSpace(arguments.AddRole))
            {
                if (!string.IsNullOrWhiteSpace(arguments.Command) || !string.IsNullOrWhiteSpace(arguments.Role))
                {
                    Console.WriteLine("Use either --add <role name> or the positional add command, not both.");
                    return;
                }

                arguments.Command = "add";
                arguments.Role = arguments.AddRole;
            }

            if (arguments.Force)
            {
                await roleData.Enterprise.Load();
            }

            EnterpriseRole[] roles = null;
            if (!string.IsNullOrEmpty(arguments.Role))
            {
                long roleId = 0;
                long.TryParse(arguments.Role, out roleId);
                roles = roleData.Roles
                    .Where(x =>
                    {
                        if (string.IsNullOrEmpty(arguments.Role)) return true;
                        if (roleId > 0)
                        {
                            if (roleId == x.Id) return true;
                        }

                        if (x.DisplayName.StartsWith(arguments.Role, StringComparison.CurrentCultureIgnoreCase))
                        {
                            return true;
                        }

                        return false;
                    })
                    .ToArray();
            }

            if (string.IsNullOrEmpty(arguments.Command)) arguments.Command = "list";

            if (string.CompareOrdinal(arguments.Command, "list") == 0)
            {
                if (roles == null)
                {
                    roles = roleData.Roles.ToArray();
                }
                if (roles.Length == 0)
                {
                    Console.WriteLine($"Role \"{arguments.Role ?? ""}\" not found.");
                    return;
                }
                {
                    // Display role info
                    var tab = new Tabulate(7)
                    {
                        DumpRowNo = true
                    };
                    tab.AddHeader("Role Name", "Role ID", "Node Name", "Visible Below?", "New User?", "Users", "Teams");
                    foreach (var r in roles)
                    {
                        EnterpriseNode node = null;
                        if (r.ParentNodeId > 0)
                        {
                            enterpriseData.TryGetNode(r.ParentNodeId, out node);
                        }
                        else
                        {
                            node = enterpriseData.RootNode;
                        }

                        var users = roleData.GetUsersForRole(r.Id).ToArray();
                        var teams = roleData.GetTeamsForRole(r.Id).ToArray();

                        tab.AddRow(
                            r.DisplayName,
                            r.Id,
                            node != null ? node.DisplayName : "",
                            r.VisibleBelow,
                            r.NewUserInherit,
                            users.Length.ToString(),
                            teams.Length.ToString());

                    }
                    Console.WriteLine("\nRoles\n");
                    tab.Sort(0);
                    tab.Dump();
                }

                var roleIds = new HashSet<long>(roles.Select(x => x.Id));
                var managedNodes = roleData.GetManagedNodes().Where(x => roleIds.Contains(x.RoleId)).ToArray();
                if (managedNodes.Length > 0)  // Display managed roles
                {
                    var tab = new Tabulate(11)
                    {
                        DumpRowNo = true
                    };
                    tab.AddHeader("Role Name", "Node Name", "Cascade?", "Node", "Users", "Roles", "Teams", "Reports", "Bridge", "Approval", "Transfer");
                    var privileges = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var mn in managedNodes)
                    {
                        if (!roleData.TryGetRole(mn.RoleId, out var r) || !enterpriseData.TryGetNode(mn.ManagedNodeId, out var node)) continue;
                        privileges.Clear();
                        privileges.UnionWith(roleData.GetPrivilegesForRoleAndNode(mn.RoleId, mn.ManagedNodeId).Select(x => x.PrivilegeType));

                        var row = new object[] { r.DisplayName, node.DisplayName, mn.CascadeNodeManagement }
                        .Concat(_privilegeNames.Select(x => privileges.Contains(x)).Cast<object>()).ToArray();

                        tab.AddRow(row);
                    }
                    Console.WriteLine("\nAdministrative Permissions\n");
                    tab.Sort(0);
                    tab.Dump();
                }
                return;
            }
            if (roles == null)
            {
                Console.WriteLine($"Role parameter is required.");
                return;
            }

            if (string.CompareOrdinal(arguments.Command, "add") == 0)
            {
                if (roles.Length > 0)
                {
                    Console.WriteLine($"Role with name \"{arguments.Role}\" already exists.\nDo you want to create a new one? Yes/No");
                    var answer = await Program.GetInputManager().ReadLine();
                    if (string.Compare("y", answer, StringComparison.InvariantCultureIgnoreCase) == 0)
                    {
                        answer = "yes";
                    }

                    if (string.Compare(answer, "yes", StringComparison.InvariantCultureIgnoreCase) != 0) return;
                }

                long nodeId = 0;
                if (!string.IsNullOrEmpty(arguments.Node))
                {
                    long nId = 0;
                    if (long.TryParse(arguments.Node, out nId))
                    {
                        if (enterpriseData.TryGetNode(nId, out _))
                        {
                            nodeId = nId;
                        }
                    }
                    if (nodeId == 0)
                    {
                        var nodes = enterpriseData.Nodes
                            .Where(x => string.Equals(x.DisplayName, arguments.Node, StringComparison.InvariantCultureIgnoreCase))
                            .ToArray();
                        if (nodes.Length == 1)
                        {
                            nodeId = nodes[0].Id;
                        }
                        else
                        {
                            if (nodes.Length == 0)
                            {
                                Console.WriteLine($"Node \"{arguments.Node}\" not found.");
                            }
                            else
                            {
                                Console.WriteLine($"More than one nodes with name \"{arguments.Node}\" are found. Use Node ID.");
                            }
                            return;
                        }
                    }
                }
                else
                {
                    nodeId = enterpriseData.RootNode.Id;
                }

                var managedNodesToAdd = new List<EnterpriseNode>();
                var managedNodeIds = new HashSet<long>();
                foreach (var managedNodeInput in arguments.AddAdmin ?? Enumerable.Empty<string>())
                {
                    if (!TryResolveNode(enterpriseData, managedNodeInput, out var managedNode, out var errorMessage))
                    {
                        Console.WriteLine(errorMessage);
                        return;
                    }

                    if (!managedNodeIds.Add(managedNode.Id))
                    {
                        Console.WriteLine($"Managed node \"{GetNodeDisplayName(managedNode)}\" was specified more than once.");
                        return;
                    }

                    managedNodesToAdd.Add(managedNode);
                }

                var createdRole = await roleData.CreateRole(arguments.Role, nodeId, arguments.NewUser ?? false);
                if (createdRole == null)
                {
                    Console.WriteLine($"Role \"{arguments.Role}\" was created but could not be loaded. Managed nodes were not added.");
                    return;
                }

                foreach (var managedNode in managedNodesToAdd)
                {
                    try
                    {
                        await roleData.RoleManagedNodeAdd(createdRole, managedNode, arguments.Cascade);
                    }
                    catch (Exception e)
                    {
                        throw new EnterpriseException($"Role \"{createdRole.DisplayName}\" (ID: {createdRole.Id}) was created, but managed node \"{GetNodeDisplayName(managedNode)}\" could not be added: {e.Message} Add it with: enterprise-role managed-node-add {createdRole.Id} --node {managedNode.Id}.");
                    }
                }
                Console.WriteLine($"Role \"{arguments.Role}\" successfully added.");
                return;
            }

            if (roles.Length != 1)
            {
                if (roles.Length == 0)
                {
                    Console.WriteLine($"Role \"{arguments.Role}\" not found.");
                }
                else
                {
                    Console.WriteLine($"Role \"{arguments.Role}\" - multiple matches found ({roles.Length}), please use Role ID.");
                }
                return;
            }
            var role = roles[0];

            if (string.CompareOrdinal(arguments.Command, "copy") == 0)
            {
                if (string.IsNullOrWhiteSpace(arguments.Node))
                {
                    Console.WriteLine("copy requires --node (target node name or ID).");
                    return;
                }
                if (string.IsNullOrWhiteSpace(arguments.NewRoleName))
                {
                    Console.WriteLine("copy requires --new-role-name (name for the new role).");
                    return;
                }
                if (!TryResolveCopyTargetNodeId(enterpriseData, arguments.Node, out var nodeId, out var nodeError))
                {
                    Console.WriteLine(nodeError);
                    return;
                }
                try
                {
                    var newRole = await roleData.CreateRole(arguments.NewRoleName.Trim(), nodeId, role.NewUserInherit);
                    if (newRole == null)
                    {
                        Console.WriteLine("Failed to create role.");
                        return;
                    }
                    if (newRole.VisibleBelow != role.VisibleBelow)
                    {
                        newRole = await roleData.UpdateRole(newRole, visibleBelow: role.VisibleBelow);
                    }
                    await CopyRoleEnforcementsToRole(roleData, role, newRole);
                    var usersCopied = await CopyRoleUsersToRole(roleData, enterpriseData, role, newRole);
                    var teamsCopied = await CopyRoleTeamsToRole(roleData, enterpriseData, role, newRole);
                    var msg = $"Role \"{arguments.NewRoleName}\" created with enforcements from \"{role.DisplayName}\"";
                    if (usersCopied > 0 || teamsCopied > 0)
                        msg += $" ({usersCopied} user(s), {teamsCopied} team(s) copied)";
                    msg += ".";
                    Console.WriteLine(msg);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Copy role failed: {ex.Message}");
                }
                return;
            }

            if (string.CompareOrdinal(arguments.Command, "view") == 0)
            {
                var tab = new Tabulate(2)
                {
                    DumpRowNo = false
                };

                tab.SetColumnRightAlign(0, true);
                tab.AddRow(" Role Name:", role.DisplayName);
                tab.AddRow(" Role ID:", role.Id);
                tab.AddRow(" Node ID:", role.ParentNodeId);
                tab.AddRow(" Role Type:", role.RoleType);
                tab.AddRow(" Visible Below:", role.VisibleBelow);
                tab.AddRow(" New User Inherit:", role.NewUserInherit);


                var users = roleData
                    .GetUsersForRole(role.Id)
                    .Select(x => enterpriseData.TryGetUserById(x, out var user) ? user.Email : "")
                    .Where(x => !string.IsNullOrEmpty(x))
                    .ToArray();
                Array.Sort(users);
                tab.AddRow();
                tab.AddRow(" Users:", users.FirstOrDefault() ?? "");
                foreach (var u in users.Skip(1))
                {
                    tab.AddRow("", u);
                }

                var teams = roleData
                    .GetTeamsForRole(role.Id)
                    .Select(x => enterpriseData.TryGetTeam(x, out var team) ? team.Name : "")
                    .Where(x => !string.IsNullOrEmpty(x))
                    .ToArray();
                Array.Sort(teams);
                tab.AddRow();
                tab.AddRow(" Teams:", teams.FirstOrDefault() ?? "");
                foreach (var t in teams.Skip(1))
                {
                    tab.AddRow("", t);
                }

                var mnodes = roleData
                    .GetManagedNodes()
                    .Where(x => x.RoleId == role.Id)
                    .Select(x => enterpriseData.TryGetNode(x.ManagedNodeId, out var node) ? node : null)
                    .Where(x => x != null)
                    .OrderBy(x => string.IsNullOrEmpty(x.DisplayName) ? x.Id.ToString() : x.DisplayName.ToLowerInvariant())
                    .ToArray();

                if (mnodes.Length > 0)
                {
                    tab.AddRow();
                    tab.AddRow(" Managed Nodes:");
                    foreach (var mNode in mnodes)
                    {
                        var privileges = roleData
                            .GetPrivilegesForRoleAndNode(role.Id, mNode.Id)
                            .Select(x => x.PrivilegeType)
                            .ToArray();
                        tab.AddRow(mNode.DisplayName, string.Join(", ", privileges));
                    }
                }

                var enforcements = roleData.GetEnforcementsForRole(role.Id).ToArray();
                if (enforcements.Length > 0)
                {
                    tab.AddRow();
                    tab.AddRow(" Enforcements:");
                    foreach (var e in enforcements)
                    {
                        tab.AddRow(e.EnforcementType, e.Value);
                    }
                }

                tab.Dump();
                return;
            }

            if (string.CompareOrdinal(arguments.Command, "delete") == 0)
            {
                await roleData.DeleteRole(role);
                return;
            }

            if (string.CompareOrdinal(arguments.Command, "update") == 0 || string.CompareOrdinal(arguments.Command, "edit") == 0)
            {
                bool? newUserInherit = null;
                bool? visibleBelow = null;
                string displayName = null;

                if (arguments.NewUser.HasValue)
                {
                    newUserInherit = arguments.NewUser.Value;
                }
                if (arguments.VisibleBelow.HasValue)
                {
                    visibleBelow = arguments.VisibleBelow.Value;
                }
                if (!string.IsNullOrEmpty(arguments.NewRoleName))
                {
                    displayName = arguments.NewRoleName;
                }

                if (!newUserInherit.HasValue && !visibleBelow.HasValue && string.IsNullOrEmpty(displayName))
                {
                    Console.WriteLine("No properties specified to update. Use --new-user, --visible-below, or --new-role-name options.");
                    return;
                }

                var updatedRole = await roleData.UpdateRole(role, newUserInherit, visibleBelow, displayName);
                if (updatedRole != null)
                {
                    Console.WriteLine($"Role \"{updatedRole.DisplayName}\" updated successfully.");
                    var tab = new Tabulate(2)
                    {
                        DumpRowNo = false
                    };
                    tab.SetColumnRightAlign(0, true);
                    tab.AddRow(" Role Name:", updatedRole.DisplayName);
                    tab.AddRow(" Visible Below:", updatedRole.VisibleBelow);
                    tab.AddRow(" New User Inherit:", updatedRole.NewUserInherit);
                    tab.Dump();
                }
                return;
            }
            
            var managedNodeCommands = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { CMD_MANAGED_NODE_ADD, CMD_MANAGED_NODE_UPDATE, CMD_MANAGED_NODE_DELETE };
            if (managedNodeCommands.Contains(arguments.Command))
            {
                if (role == null)
                {
                    Console.WriteLine("Role not found.");
                    return;
                }

                if (!TryResolveNode(enterpriseData, arguments.Node, out var node, out var errorMessage))
                {
                    Console.WriteLine(errorMessage);
                    return;
                }

                try
                {
                    switch (arguments.Command)
                    {
                        case CMD_MANAGED_NODE_ADD:
                            await roleData.RoleManagedNodeAdd(role, node, arguments.Cascade);
                            Console.WriteLine($"Managed node \"{GetNodeDisplayName(node)}\" added to role \"{role.DisplayName}\" successfully.");
                            break;
                        case CMD_MANAGED_NODE_UPDATE:
                            await roleData.RoleManagedNodeUpdate(role, node, arguments.Cascade);
                            Console.WriteLine($"Managed node \"{GetNodeDisplayName(node)}\" updated for role \"{role.DisplayName}\" successfully.");
                            break;
                        case CMD_MANAGED_NODE_DELETE:
                            await roleData.RoleManagedNodeRemove(role, node);
                            Console.WriteLine($"Managed node \"{GetNodeDisplayName(node)}\" deleted from role \"{role.DisplayName}\" successfully.");
                            break;
                    }
                }
                catch (Exception ex)
                {
                    var action = arguments.Command == CMD_MANAGED_NODE_ADD ? "add" : 
                                 arguments.Command == CMD_MANAGED_NODE_UPDATE ? "update" : "delete";
                    Console.WriteLine($"Failed to {action} managed node: {ex.Message}");
                }
                return;
            }

            var privilegeCommands = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { CMD_ADD_PRIVILEGES, CMD_REMOVE_PRIVILEGES };
            if (privilegeCommands.Contains(arguments.Command))
            {
                if (role == null)
                {
                    Console.WriteLine("Role not found.");
                    return;
                }

                if (!TryResolveNode(enterpriseData, arguments.Node, out var node, out var errorMessage))
                {
                    Console.WriteLine(errorMessage);
                    return;
                }

                var managedNode = roleData.GetManagedNodes().FirstOrDefault(x => x.RoleId == role.Id && x.ManagedNodeId == node.Id);
                if (managedNode == null)
                {
                    Console.WriteLine($"Role \"{role.DisplayName}\" does not have node \"{GetNodeDisplayName(node)}\" as a managed node. Use \"{CMD_MANAGED_NODE_ADD}\" first.");
                    return;
                }

                if (arguments.Privileges == null || !arguments.Privileges.Any())
                {
                    Console.WriteLine("Privileges parameter is required. Format: --privileges \"PRIVILEGE1,PRIVILEGE2\"");
                    return;
                }

                var privilegeList = new List<RoleManagedNodePrivilege>();
                var invalidPrivileges = new List<string>();
                foreach (var priv in arguments.Privileges)
                {
                    if (Enum.TryParse<RoleManagedNodePrivilege>(priv, true, out var privilege))
                    {
                        privilegeList.Add(privilege);
                    }
                    else
                    {
                        invalidPrivileges.Add(priv);
                    }
                }

                if (invalidPrivileges.Count > 0)
                {
                    Console.WriteLine($"Invalid privileges: {string.Join(", ", invalidPrivileges)}. Valid values: {string.Join(", ", Enum.GetNames(typeof(RoleManagedNodePrivilege)))}");
                    return;
                }

                if (privilegeList.Count == 0)
                {
                    Console.WriteLine("No valid privileges specified.");
                    return;
                }

                try {
                    switch (arguments.Command)
                    {
                        case CMD_ADD_PRIVILEGES:
                            var responses = await roleData.RoleManagedNodePrivilegeAddBatch(role, node, privilegeList);
                            PrintPrivilegeBatchResponses(responses, privilegeList);
                            break;
                        case CMD_REMOVE_PRIVILEGES:
                            var responses1 = await roleData.RoleManagedNodePrivilegeRemoveBatch(role, node, privilegeList);
                            PrintPrivilegeBatchResponses(responses1, privilegeList);
                            break;
                    }
                }
                catch (Exception ex)
                {
                    var action = arguments.Command == CMD_ADD_PRIVILEGES ? "add" : "remove";
                    Console.WriteLine($"Failed to {action} privileges: {ex.Message}");
                }
                return;
            }

            var enforcementCommands = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { CMD_ADD_ENFORCEMENTS, CMD_UPDATE_ENFORCEMENTS, CMD_REMOVE_ENFORCEMENTS };
            if (enforcementCommands.Contains(arguments.Command))
            {
                if (role == null)
                {
                    Console.WriteLine("Role not found.");
                    return;
                }
        
                if (arguments.Enforcement == null || !arguments.Enforcement.Any())
                {
                    Console.WriteLine("Enforcement parameter is required. Format: --enforcement \"KEY=value;KEY2=value2\" (semicolon or comma separated).");
                    return;
                }

                // Parse enforcements using helper method
                var enforcementDict = ParseEnforcements(arguments.Enforcement, out var enforcementKeys, out var invalidEnforcements);

                if (invalidEnforcements.Count > 0)
                {
                    Console.WriteLine($"Invalid enforcements: {string.Join(", ", invalidEnforcements)}. Valid values: {string.Join(", ", Enum.GetNames(typeof(RoleEnforcementPolicies)))}");
                    return;
                }

                if (enforcementKeys.Count == 0)
                {
                    Console.WriteLine("No valid enforcements specified.");
                    return;
                }

                if (arguments.Command != CMD_REMOVE_ENFORCEMENTS &&
                    !ResolveAccountShareEnforcementRole(roleData, enforcementDict, out var accountShareError))
                {
                    Console.WriteLine(accountShareError);
                    return;
                }

                try
                {
                    switch (arguments.Command)
                    {
                        case CMD_ADD_ENFORCEMENTS:
                            var responses = await roleData.RoleEnforcementAddBatch(role, enforcementDict);
                            PrintEnforcementBatchResponses(responses, enforcementKeys, enforcementDict, includeValue: true);
                            break;
                        case CMD_UPDATE_ENFORCEMENTS:
                            var responses1 = await roleData.RoleEnforcementUpdateBatch(role, enforcementDict);
                            PrintEnforcementBatchResponses(responses1, enforcementKeys, enforcementDict, includeValue: true);
                            break;
                        case CMD_REMOVE_ENFORCEMENTS:
                            var responses2 = await roleData.RoleEnforcementRemoveBatch(role, enforcementKeys);
                            PrintEnforcementBatchResponses(responses2, enforcementKeys, enforcementDict, includeValue: false);
                            break;
                    }
                }
                catch (Exception ex)
                {
                    var action = arguments.Command == CMD_ADD_ENFORCEMENTS ? "add" :
                                 arguments.Command == CMD_UPDATE_ENFORCEMENTS ? "update" : "remove";
                    Console.WriteLine($"Failed to {action} enforcements: {ex.Message}");
                }
                return;
            }

            var cmds = new HashSet<string>(StringComparer.InvariantCultureIgnoreCase);
            cmds.UnionWith(new[] { "add-members", "remove-members", "add-users-to-admin-role" });
            if (cmds.Contains(arguments.Command))
            {
                var users = new Dictionary<long, KeeperSecurity.Enterprise.EnterpriseUser>();
                var teams = new Dictionary<string, EnterpriseTeam>();
                if (arguments.Parameters == null) {
                    Console.WriteLine($"\"members\" parameter is required.");
                    return;
                }

                foreach (var member in arguments.Parameters)
                {
                    long nId = 0;
                    if (long.TryParse(member, out nId))
                    {
                        if (enterpriseData.TryGetUserById(nId, out var u))
                        {
                            users[nId] = u;
                            continue;
                        }
                    }
                    {
                        if (enterpriseData.TryGetUserByEmail(member, out var u))
                        {
                            users[u.Id] = u;
                            continue;
                        }
                    }
                    if (enterpriseData.TryGetTeam(member, out var t))
                    {
                        teams[t.Uid] = t;
                        continue;
                    }
                    var ts = enterpriseData.Teams.Where(x => string.Equals(x.Name, member, StringComparison.CurrentCultureIgnoreCase)).ToArray();
                    if (ts.Length == 1)
                    {
                        t = ts[0];
                        teams[t.Uid] = t;
                        continue;
                    }
                    if (ts.Length > 1) {
                        Console.WriteLine($"More than one team with name \"{member}\" are found. Use TeamUID instead.");
                        continue;
                    }
                    Console.WriteLine($"Member with name \"{member}\" not found.");
                }

                var isAdd = string.Equals(arguments.Command, "add-members");
                var isManagedRole = roleData.GetManagedNodes().Any(x => x.RoleId == role.Id);
                Console.WriteLine($"{(isAdd ? "Addding members to" : string.Equals(arguments.Command, "add-users-to-admin-role") ? "Adding users to admin role" : "Removing members from")} role \"{role.DisplayName}\"");
                foreach (var user in users.Values) {
                    try
                    {
                        Console.Write($"User: \"{user.Email}\" : ");
                        if (isAdd)
                        {
                            if (isManagedRole)
                            {
                                Console.Write($"Do you want to grant administrative privileges to {user.Email}? (y/N): ");
                                var answer = await Program.GetInputManager().ReadLine();
                                if (!string.Equals(answer?.Trim(), "y", StringComparison.OrdinalIgnoreCase) &&
                                    !string.Equals(answer?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
                                {
                                    Console.WriteLine("Skipped");
                                    continue;
                                }
                                await roleData.AddUserToAdminRole(role, user);
                            }
                            else
                            {
                                await roleData.AddUserToRole(role, user);
                            }
                        }
                        else if (string.Equals(arguments.Command, "add-users-to-admin-role"))
                        {
                            await roleData.AddUserToAdminRole(role, user);
                        }
                        else
                        {
                            await roleData.RemoveUserFromRole(role, user);
                        }
                        Console.WriteLine("Success");
                    }
                    catch (Exception e)
                    {
                        Console.WriteLine($"Error: {e.Message}");
                    }
                }
                foreach (var team in teams.Values)
                {
                    try
                    {
                        Console.Write($"Team: \"{team.Name}\" : ");
                        if (isAdd)
                        {
                            await roleData.AddTeamToRole(role, team);
                        }
                        else
                        {
                            await roleData.RemoveTeamFromRole(role, team);
                        }
                        Console.WriteLine("Success");
                    }
                    catch (Exception e)
                    {
                        Console.WriteLine($"Error: {e.Message}");
                    }
                }

                return;
            }

            Console.WriteLine($"Unsupported command \"{arguments.Command}\". Valid commands are  \"list\", \"view\", \"add\", \"delete\", \"update\", \"copy\", \"membership\", \"add-members\", \"remove-members\"");
        }

        public static async Task EnterpriseTeamCommand(this IEnterpriseContext context, EnterpriseTeamOptions arguments)
        {
            if (arguments.Force)
            {
                await context.Enterprise.Load();
            }

            if (string.IsNullOrEmpty(arguments.Command)) arguments.Command = "list";
            if (string.CompareOrdinal(arguments.Command, "list") == 0)
            {
                var teams = context.EnterpriseData.Teams
                    .Where(x =>
                    {
                        if (string.IsNullOrEmpty(arguments.Name)) return true;
                        if (arguments.Name == x.Uid) return true;
                        var m = Regex.Match(x.Name, arguments.Name, RegexOptions.IgnoreCase);
                        return m.Success;
                    })
                    .ToArray();
                var tab = new Tabulate(7 + (arguments.Queued ? 2 : 0))
                {
                    DumpRowNo = true
                };
                tab.AddHeader("Team Name", "Team UID", "Node Name", "Restrict Edit", "Restrict Share", "Restrict View", "Users", "Queued?", "Queued Users");
                foreach (var team in teams)
                {
                    EnterpriseNode node = null;
                    if (team.ParentNodeId > 0)
                    {
                        context.EnterpriseData.TryGetNode(team.ParentNodeId, out node);
                    }
                    else
                    {
                        node = context.EnterpriseData.RootNode;
                    }

                    var users = context.EnterpriseData.GetUsersForTeam(team.Uid);
                    var queuedUserCount = context.QueuedTeamManagement.GetQueuedUsersForTeam(team.Uid)?.Count() ?? 0;
                    tab.AddRow(team.Name,
                        team.Uid,
                        node != null ? node.DisplayName : "",
                        team.RestrictEdit,
                        team.RestrictSharing,
                        team.RestrictView,
                        (users?.Length ?? 0).ToString(),
                        false, queuedUserCount.ToString());
                }

                if (arguments.Queued)
                {
                    foreach (var qteam in context.QueuedTeamManagement.QueuedTeams)
                    {
                        EnterpriseNode node = null;
                        if (qteam.ParentNodeId > 0)
                        {
                            context.EnterpriseData.TryGetNode(qteam.ParentNodeId, out node);
                        }
                        else
                        {
                            node = context.EnterpriseData.RootNode;
                        }

                        var queuedUserCount = context.QueuedTeamManagement.GetQueuedUsersForTeam(qteam.Uid).Count();
                        tab.AddRow(qteam.Name,
                            qteam.Uid,
                            node != null ? node.DisplayName : "",
                            "", "", "", "",
                            true, queuedUserCount.ToString());
                    }
                }

                tab.Sort(1);
                tab.Dump();
            }
            else
            {
                var team = context.EnterpriseData.Teams
                    .FirstOrDefault(x =>
                    {
                        if (string.IsNullOrEmpty(arguments.Name)) return true;
                        if (arguments.Name == x.Uid) return true;
                        return string.Compare(x.Name, arguments.Name, StringComparison.CurrentCultureIgnoreCase) == 0;
                    });
                var queuedTeam = context.QueuedTeamManagement.QueuedTeams
                    .FirstOrDefault(x =>
                    {
                        if (string.IsNullOrEmpty(arguments.Name)) return true;
                        if (arguments.Name == x.Uid) return true;
                        return string.Compare(x.Name, arguments.Name, StringComparison.CurrentCultureIgnoreCase) == 0;
                    });
                if (string.CompareOrdinal(arguments.Command, "delete") == 0)
                {
                    if (team == null && queuedTeam == null)
                    {
                        Console.WriteLine($"Team \"{arguments.Name}\" not found");
                        return;
                    }

                    await context.EnterpriseData.DeleteTeam(team.Uid);
                }
                else if (string.CompareOrdinal(arguments.Command, "view") == 0)
                {
                    if (team == null && queuedTeam == null)
                    {
                        Console.WriteLine($"Team \"{arguments.Name}\" not found");
                        return;
                    }

                    var tab = new Tabulate(2)
                    {
                        DumpRowNo = false
                    };
                    tab.SetColumnRightAlign(0, true);
                    if (team != null)
                    {
                        tab.AddRow(" Team Name:", team.Name);
                        tab.AddRow(" Team UID:", team.Uid);
                        tab.AddRow(" Restrict Edit:", team.RestrictEdit ? "Yes" : "No");
                        tab.AddRow(" Restrict Share:", team.RestrictSharing ? "Yes" : "No");
                        tab.AddRow(" Restrict View:", team.RestrictView ? "Yes" : "No");
                    }
                    else if (queuedTeam != null)
                    {
                        tab.AddRow(" Queued Team Name:", queuedTeam.Name);
                        tab.AddRow(" Queued Team UID:", queuedTeam.Uid);
                    }

                    var teamUid = team != null ? team.Uid : queuedTeam.Uid;
                    if (team != null)
                    {
                        var users = context.EnterpriseData.GetUsersForTeam(teamUid) ?? Enumerable.Empty<long>(); ;
                        var userEmails = users
                            .Select(x => context.EnterpriseData.TryGetUserById(x, out var user) ? user.Email : null)
                            .Where(x => !string.IsNullOrEmpty(x))
                            .ToArray();
                        Array.Sort(userEmails);
                        tab.AddRow(" Users:", userEmails.Length > 0 ? userEmails[0] : "");
                        for (var i = 1; i < userEmails.Length; i++)
                        {
                            tab.AddRow("", userEmails[i]);
                        }
                    }
                    var queuedUsers = context.QueuedTeamManagement.GetQueuedUsersForTeam(teamUid) ?? Enumerable.Empty<long>(); ;
                    var queuedUserEmails = queuedUsers
                        .Select(x => context.EnterpriseData.TryGetUserById(x, out var user) ? user.Email : null)
                        .Where(x => !string.IsNullOrEmpty(x))
                        .ToArray();
                    Array.Sort(queuedUserEmails);
                    tab.AddRow(" Queued Users:", queuedUserEmails.Length > 0 ? queuedUserEmails[0] : "");
                    for (var i = 1; i < queuedUserEmails.Length; i++)
                    {
                        tab.AddRow("", queuedUserEmails[i]);
                    }


                    var parentNodeId = team != null ? team.ParentNodeId : queuedTeam.ParentNodeId;
                    if (context.EnterpriseData.TryGetNode(parentNodeId, out var node))
                    {
                        var nodes = context.EnterpriseData.GetNodePath(node).ToArray();
                        Array.Reverse(nodes);
                        tab.AddRow(" Node:", string.Join(" -> ", nodes));
                    }

                    tab.Dump();
                }
                else if (string.CompareOrdinal(arguments.Command, "update") == 0 || string.CompareOrdinal(arguments.Command, "add") == 0)
                {
                    if (team == null)
                    {
                        if (string.CompareOrdinal(arguments.Command, "update") == 0 ||
                            string.CompareOrdinal(arguments.Command, "view") == 0)
                        {
                            Console.WriteLine($"Team \"{arguments.Name}\" not found");
                            return;
                        }

                        team = new EnterpriseTeam
                        {
                            ParentNodeId = context.EnterpriseData.RootNode.Id
                        };
                    }
                    else
                    {
                        if (string.CompareOrdinal(arguments.Command, "add") == 0)
                        {
                            Console.WriteLine($"Team with name \"{arguments.Name}\" already exists.\nDo you want to create a new one? Yes/No");
                            var answer = await Program.GetInputManager().ReadLine();
                            if (string.Compare("y", answer, StringComparison.InvariantCultureIgnoreCase) == 0)
                            {
                                answer = "yes";
                            }

                            if (string.Compare(answer, "yes", StringComparison.InvariantCultureIgnoreCase) != 0)
                            {
                                return;
                            }
                        }
                    }

                    team.Name = arguments.Name;
                    if (CliCommands.ParseBoolOption(arguments.RestrictEdit, out var b))
                    {
                        team.RestrictEdit = b;
                    }

                    if (CliCommands.ParseBoolOption(arguments.RestrictShare, out b))
                    {
                        team.RestrictSharing = b;
                    }

                    if (CliCommands.ParseBoolOption(arguments.RestrictView, out b))
                    {
                        team.RestrictView = b;
                    }

                    if (!string.IsNullOrEmpty(arguments.Node))
                    {
                        long? asId = null;
                        if (arguments.Node.All(char.IsDigit))
                        {
                            if (long.TryParse(arguments.Node, out var l))
                            {
                                asId = l;
                            }
                        }

                        var node = context.EnterpriseData.Nodes
                            .FirstOrDefault(x =>
                            {
                                if (asId.HasValue && asId.Value == x.Id) return true;
                                return string.Compare(x.DisplayName, arguments.Node, StringComparison.CurrentCultureIgnoreCase) == 0;
                            });
                        if (node != null)
                        {
                            team.ParentNodeId = node.Id;
                        }
                    }

                    await context.EnterpriseData.UpdateTeam(team);
                }
                else
                {
                    Console.WriteLine($"Unsupported command \"{arguments.Command}\". Valid commands are  \"list\", \"view\", \"add\", \"delete\", \"update\"");
                }
            }
        }

        public static async Task EnterpriseDeviceCommand(this IEnterpriseContext context, EnterpriseDeviceOptions arguments)
        {
            if (arguments.AutoApprove.HasValue)
            {
                context.AutoApproveAdminRequests = arguments.AutoApprove.Value;
                Console.WriteLine($"Automatic Admin Device Approval is {(context.AutoApproveAdminRequests ? "ON" : "OFF")}");
            }

            if (string.IsNullOrEmpty(arguments.Command)) arguments.Command = "list";

            if (arguments.Force)
            {
                await context.Enterprise.Load();
            }

            var approvals = context.DeviceApproval.DeviceApprovalRequests.ToArray();

            if (approvals.Length == 0)
            {
                Console.WriteLine("There are no pending devices");
                return;
            }

            var cmd = arguments.Command.ToLowerInvariant();
            switch (cmd)
            {
                case "list":
                    var tab = new Tabulate(4)
                    {
                        DumpRowNo = false
                    };
                    Console.WriteLine();
                    tab.AddHeader("Email", "Device ID", "Device Name", "Client Version");
                    foreach (var device in approvals)
                    {
                        if (!context.EnterpriseData.TryGetUserById(device.EnterpriseUserId, out var user)) continue;

                        var deiceToken = device.EncryptedDeviceToken.ToByteArray();
                        tab.AddRow(user.Email, deiceToken.TokenToString(), device.DeviceName, device.ClientVersion);
                    }

                    tab.Sort(1);
                    tab.Dump();
                    break;

                case "approve":
                case "deny":
                    if (string.IsNullOrEmpty(arguments.Match))
                    {
                        Console.WriteLine($"{arguments.Command} command requires device ID or user email parameter.");
                    }
                    else
                    {
                        var devices = approvals
                            .Where(x =>
                            {
                                if (arguments.Match == "all") return true;
                                var deviceToken = x.EncryptedDeviceToken.ToByteArray();
                                var deviceId = deviceToken.TokenToString();
                                if (deviceId.StartsWith(arguments.Match)) return true;

                                if (!context.EnterpriseData.TryGetUserById(x.EnterpriseUserId, out var user)) return false;
                                return user.Email == arguments.Match;

                            }).ToArray();

                        if (devices.Length > 0)
                        {
                            if (cmd == "approve")
                            {
                                await context.ApproveAdminDeviceRequests(devices);
                            }
                            else
                            {
                                await context.DenyAdminDeviceRequests(devices);
                            }
                        }
                        else
                        {
                            Console.WriteLine($"No device found matching {arguments.Match}");
                        }
                    }

                    break;
            }
        }

        internal static async Task ApproveAdminDeviceRequests(this IEnterpriseContext context, DeviceRequestForAdminApproval[] devices)
        {
            var dataKeys = new Dictionary<long, byte[]>();
            foreach (var device in devices)
            {
                if (!dataKeys.ContainsKey(device.EnterpriseUserId))
                {
                    dataKeys[device.EnterpriseUserId] = context.UserDataKeys.TryGetValue(device.EnterpriseUserId, out var dk) ? dk : null;
                }
            }

            var toLoad = dataKeys.Where(x => x.Value == null).Select(x => x.Key).ToArray();
            if (toLoad.Any() && context.EnterprisePrivateKey != null)
            {
                var dataKeyRq = new UserDataKeyRequest();
                dataKeyRq.EnterpriseUserId.AddRange(toLoad);
                var dataKeyRs = await context.Enterprise.Auth.ExecuteAuthRest<UserDataKeyRequest, EnterpriseUserDataKeys>("enterprise/get_enterprise_user_data_key", dataKeyRq);
                foreach (var key in dataKeyRs.Keys)
                {
                    if (key.UserEncryptedDataKey.IsEmpty) continue;
                    try
                    {
                        var userDataKey = CryptoUtils.DecryptEc(key.UserEncryptedDataKey.ToByteArray(), context.EnterprisePrivateKey);
                        context.UserDataKeys[key.EnterpriseUserId] = userDataKey;
                        dataKeys[key.EnterpriseUserId] = userDataKey;
                    }
                    catch (Exception e)
                    {
                        Debug.WriteLine($"Data key decrypt error: {e.Message}");
                    }
                }
            }

            var rq = new ApproveUserDevicesRequest();
            foreach (var device in devices)
            {
                if (!dataKeys.TryGetValue(device.EnterpriseUserId, out var dk)) continue;
                if (device.DevicePublicKey.IsEmpty) continue;
                var devicePublicKey = CryptoUtils.LoadEcPublicKey(device.DevicePublicKey.ToByteArray());

                try
                {
                    var deviceRq = new ApproveUserDeviceRequest
                    {
                        EnterpriseUserId = device.EnterpriseUserId,
                        EncryptedDeviceToken = ByteString.CopyFrom(device.EncryptedDeviceToken.ToByteArray()),
                        EncryptedDeviceDataKey = ByteString.CopyFrom(CryptoUtils.EncryptEc(dk, devicePublicKey))
                    };
                    rq.DeviceRequests.Add(deviceRq);
                }
                catch (Exception e)
                {
                    Debug.WriteLine(e.Message);
                }
            }
            if (rq.DeviceRequests.Count == 0)
            {
                Console.WriteLine("No device to approve/deny");
            }
            else
            {
                var rs = await
                    context.Enterprise.Auth.ExecuteAuthRest<ApproveUserDevicesRequest, ApproveUserDevicesResponse>("enterprise/approve_user_devices", rq);
                if (rs.DeviceResponses?.Count > 0)
                {
                    foreach (var approveRs in rs.DeviceResponses)
                    {
                        if (!approveRs.Failed) continue;

                        if (context.EnterpriseData.TryGetUserById(approveRs.EnterpriseUserId, out var user))
                        {
                            Console.WriteLine($"Failed to approve {user.Email}: {approveRs.Message}");
                        }
                    }
                }
                await context.Enterprise.Load();
            }
        }

        internal static async Task DenyAdminDeviceRequests(this IEnterpriseContext context, DeviceRequestForAdminApproval[] devices)
        {
            var rq = new ApproveUserDevicesRequest();
            foreach (var device in devices)
            {
                var deviceRq = new ApproveUserDeviceRequest
                {
                    EnterpriseUserId = device.EnterpriseUserId,
                    EncryptedDeviceToken = ByteString.CopyFrom(device.EncryptedDeviceToken.ToByteArray()),
                    DenyApproval = true,
                };
                rq.DeviceRequests.Add(deviceRq);
                if (rq.DeviceRequests.Count == 0)
                {
                    Console.WriteLine("No device to approve/deny");
                }
                else
                {
                    var rs = await context.Enterprise.Auth
                        .ExecuteAuthRest<ApproveUserDevicesRequest, ApproveUserDevicesResponse>("enterprise/approve_user_devices", rq);
                    if (rs.DeviceResponses?.Count > 0)
                    {
                        foreach (var approveRs in rs.DeviceResponses)
                        {
                            if (!approveRs.Failed) continue;
                            if (context.EnterpriseData.TryGetUserById(approveRs.EnterpriseUserId, out var user))
                            {
                                Console.WriteLine($"Failed to approve {user.Email}: {approveRs.Message}");
                            }
                        }
                    }

                    await context.Enterprise.Load();
                }
            }
        }

        private static readonly HashSet<string> DestructiveDeviceActions =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "remove", "lock", "account-lock" };

        private static bool TryResolveEnterpriseUserByIdentifier(this IEnterpriseContext context, string identifier, out EnterpriseUser user)
        {
            if (long.TryParse(identifier, out var userId))
            {
                return context.EnterpriseData.TryGetUserById(userId, out user);
            }

            return context.EnterpriseData.TryGetUserByEmail(identifier, out user);
        }

        private static long[] ResolveAdminEnterpriseUsers(this IEnterpriseContext context, string identifier)
        {
            if (string.IsNullOrEmpty(identifier) || identifier.Equals("all", StringComparison.OrdinalIgnoreCase))
            {
                return context.EnterpriseData.Users.Select(x => x.Id).ToArray();
            }

            return context.TryResolveEnterpriseUserByIdentifier(identifier, out var user) ? new[] { user.Id } : Array.Empty<long>();
        }

        public static async Task DeviceAdminListCommand(this IEnterpriseContext context, DeviceAdminListOptions arguments)
        {
            var userIds = context.ResolveAdminEnterpriseUsers(arguments.User);
            if (userIds.Length == 0)
            {
                Console.WriteLine($"No enterprise user found matching \"{arguments.User}\"");
                return;
            }

            var userLists = (await context.Enterprise.Auth.GetAdminUserDevices(userIds)).ToArray();
            if (userLists.Length == 0)
            {
                Console.WriteLine("No devices available");
                return;
            }

            context.PrintAdminUserDevices(userLists, arguments.Format?.ToLowerInvariant());
        }

        private static readonly string[] AdminDeviceHeaderRow =
            { "Email", "Device Name", "ID", "Status", "Login State", "UI Category", "Last Modified" };

        private static void PrintAdminUserDevices(this IEnterpriseContext context, IEnumerable<DeviceManagement.DeviceUserList> userLists, string format = "table")
        {
            var rows = new List<object[]>();
            var jsonData = new List<Dictionary<string, object>>();
            foreach (var userList in userLists)
            {
                var email = context.EnterpriseData.TryGetUserById(userList.EnterpriseUserId, out var user) ? user.Email : userList.EnterpriseUserId.ToString();
                foreach (var device in userList.DeviceGroups.SelectMany(x => x.Devices))
                {
                    var deviceToken = device.EncryptedDeviceToken.ToByteArray();
                    var lastModified = device.LastModifiedTime > 0
                        ? DateTimeOffset.FromUnixTimeMilliseconds(device.LastModifiedTime).LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss")
                        : "";
                    var deviceId = deviceToken.TokenToString();
                    var status = device.DeviceStatus.DeviceStatusToString();
                    var loginState = device.LoginState.ToString();
                    var uiCategory = KeeperSecurity.Authentication.DeviceManagementExtensions.GetUiCategory(device);

                    rows.Add(new object[] { email, device.DeviceName, deviceId, status, loginState, uiCategory, lastModified });
                    jsonData.Add(new Dictionary<string, object>
                    {
                        ["email"] = email,
                        ["deviceName"] = device.DeviceName,
                        ["id"] = deviceId,
                        ["status"] = status,
                        ["loginState"] = loginState,
                        ["uiCategory"] = uiCategory,
                        ["lastModified"] = lastModified,
                    });
                }
            }

            Console.WriteLine();
            WriteFormattedOutput(Console.Out, format, AdminDeviceHeaderRow, rows, jsonData);
        }

        public static async Task DeviceAdminActionCommand(this IEnterpriseContext context, DeviceAdminActionOptions arguments)
        {
            if (string.IsNullOrEmpty(arguments.Action) ||
                !KeeperSecurity.Authentication.DeviceManagementExtensions.TryParseDeviceAction(arguments.Action, out var actionType))
            {
                Console.WriteLine($"Unsupported device action \"{arguments.Action}\". Valid actions: " +
                                   string.Join(", ", KeeperSecurity.Authentication.DeviceManagementExtensions.DeviceActionNameList));
                return;
            }

            if (string.IsNullOrEmpty(arguments.User))
            {
                Console.WriteLine("No enterprise user specified");
                return;
            }

            if (!context.TryResolveEnterpriseUserByIdentifier(arguments.User, out var enterpriseUser))
            {
                Console.WriteLine($"No enterprise user found matching \"{arguments.User}\"");
                return;
            }

            if (string.IsNullOrEmpty(arguments.Devices))
            {
                Console.WriteLine("No device Id(s) specified");
                return;
            }

            DeviceManagement.Device[] devices;
            try
            {
                var userLists = (await context.Enterprise.Auth.GetAdminUserDevices(new[] { enterpriseUser.Id })).ToArray();
                devices = userLists.SelectMany(x => x.DeviceGroups).SelectMany(x => x.Devices).ToArray();
            }
            catch (Exception e)
            {
                Console.WriteLine($"Failed to retrieve devices for user \"{enterpriseUser.Email}\": {e.Message}");
                return;
            }

            if (devices.Length == 0)
            {
                Console.WriteLine($"No devices found for user \"{enterpriseUser.Email}\"");
                return;
            }

            var identifiers = arguments.Devices.Split(',').Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();
            var resolved = KeeperSecurity.Authentication.DeviceManagementExtensions.ResolveDevicesByIdentifiers(
                devices, identifiers, token => token.TokenToString());
            foreach (var identifier in resolved.NotFound)
            {
                Console.WriteLine($"No device found for \"{identifier}\"");
            }
            foreach (var identifier in resolved.Ambiguous)
            {
                Console.WriteLine($"\"{identifier}\" matches more than one device. Use \"id:\", \"name:\", \"#<row>\", or \"all\" to disambiguate.");
            }

            if (resolved.Matched.Count == 0)
            {
                Console.WriteLine("No devices to act on");
                return;
            }

            Console.WriteLine($"The following device(s) will be \"{arguments.Action}\"'d for \"{enterpriseUser.Email}\":");
            foreach (var device in resolved.Matched)
            {
                Console.WriteLine($"  {device.EncryptedDeviceToken.ToByteArray().TokenToString()}  {device.DeviceName}");
            }

            if (DestructiveDeviceActions.Contains(arguments.Action) && !arguments.Yes)
            {
                Console.Write($"Do you want to \"{arguments.Action}\" {resolved.Matched.Count} device(s) (Yes/No)? > ");
                var answer = await Program.GetInputManager().ReadLine();
                if (string.Compare("y", answer, StringComparison.InvariantCultureIgnoreCase) == 0)
                {
                    answer = "yes";
                }

                if (!string.Equals(answer, "yes", StringComparison.InvariantCultureIgnoreCase))
                {
                    Console.WriteLine("Cancelled");
                    return;
                }
            }

            IEnumerable<DeviceManagement.DeviceAdminActionResult> results;
            try
            {
                results = await context.Enterprise.Auth.ExecuteAdminDeviceAction(actionType, enterpriseUser.Id, resolved.Matched.Select(x => x.EncryptedDeviceToken));
            }
            catch (Exception e)
            {
                Console.WriteLine($"Device action \"{arguments.Action}\" failed: {e.Message}");
                return;
            }

            var succeeded = 0;
            var failed = 0;
            foreach (var result in results)
            {
                var isSuccess = result.DeviceActionStatus == DeviceManagement.DeviceActionStatus.Success;
                if (isSuccess)
                {
                    succeeded += result.EncryptedDeviceToken.Count;
                }
                else
                {
                    failed += result.EncryptedDeviceToken.Count;
                }

                foreach (var token in result.EncryptedDeviceToken)
                {
                    var line = $"Device {token.ToByteArray().TokenToString()}: {result.DeviceActionStatus}";
                    if (isSuccess)
                    {
                        Console.WriteLine(line);
                    }
                    else
                    {
                        Console.Error.WriteLine(line);
                    }
                }
            }

            Console.WriteLine($"{succeeded} succeeded, {failed} failed");

            try
            {
                var updatedUserLists = (await context.Enterprise.Auth.GetAdminUserDevices(new[] { enterpriseUser.Id })).ToArray();
                if (updatedUserLists.Length > 0)
                {
                    context.PrintAdminUserDevices(updatedUserLists);
                }
            }
            catch (Exception e)
            {
                Console.WriteLine($"Device action completed, but failed to refresh the device list: {e.Message}");
            }
        }

        internal static async Task EnterpriseRegisterEcKey(this IEnterpriseContext context, Cli.CliCommands cli)
        {
            if (context.Enterprise.TreeKey == null)
            {
                Console.WriteLine("Cannot get tree key");
                return;
            }

            CryptoUtils.GenerateEcKey(out var privateKey, out var publicKey);
            var exportedPublicKey = CryptoUtils.UnloadEcPublicKey(publicKey);
            var exportedPrivateKey = CryptoUtils.UnloadEcPrivateKey(privateKey);
            var encryptedPrivateKey = CryptoUtils.EncryptAesV2(exportedPrivateKey, context.Enterprise.TreeKey);
            var request = new EnterpriseKeyPairRequest
            {
                KeyType = KeyType.Ecc,
                EnterprisePublicKey = ByteString.CopyFrom(exportedPublicKey),
                EncryptedEnterprisePrivateKey = ByteString.CopyFrom(encryptedPrivateKey),
            };

            await context.Enterprise.Auth.ExecuteAuthRest("enterprise/set_enterprise_key_pair", request);
            cli.Commands.Remove("enterprise-add-key");
            context.Enterprise.EcPrivateKey = exportedPrivateKey;
            context.EnterprisePrivateKey = privateKey;
        }

        //private static string IN_PATTERN = @"\s*in\s*\(\s*(.*)\s*\)";
        private static string BETWEEN_PATTERN = @"\s*between\s+(\S*)\s+and\s+(.*)";

        private static bool TryParseUtcDate(string text, out long epochInSec)
        {
            if (long.TryParse(text, out epochInSec))
            {
                var nowInCentis = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 10;
                if (epochInSec > nowInCentis)
                {
                    epochInSec /= 1000;
                    return true;
                }
            }

            const DateTimeStyles dtStyle = DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal;
            if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, dtStyle, out var dt))
            {
                epochInSec = dt.ToUnixTimeSeconds();
                return true;
            }

            return false;
        }

        private static object ParseDateCreatedFilter(string text)
        {
            if (string.IsNullOrEmpty(text)) return null;

            switch (text.ToLowerInvariant())
            {
                case "today":
                case "yesterday":
                case "last_7_days":
                case "last_30_days":
                case "month_to_date":
                case "last_month":
                case "year_to_date":
                case "last_year":
                    return text;
            }

            if (text.StartsWith(">") || text.StartsWith("<"))
            {
                var isGreater = text[0] == '>';
                text = text.Substring(1);
                var hasEqual = text.StartsWith("=");
                if (hasEqual)
                {
                    text = text.Substring(1);
                }

                if (TryParseUtcDate(text, out var dt))
                {
                    var filter = new CreatedFilter();
                    if (isGreater)
                    {
                        filter.Min = dt;
                        filter.ExcludeMin = !hasEqual;
                    }
                    else
                    {
                        filter.Max = dt;
                        filter.ExcludeMax = !hasEqual;
                    }
                    return filter;
                }
            }
            else
            {
                var match = Regex.Match(text, BETWEEN_PATTERN, RegexOptions.IgnoreCase);
                if (match.Success)
                {
                    if (TryParseUtcDate(match.Groups[1].Value, out var from) && TryParseUtcDate(match.Groups[2].Value, out var to))
                    {
                        return new CreatedFilter
                        {
                            Min = from,
                            Max = to,
                            ExcludeMin = false,
                            ExcludeMax = true,
                        };
                    }
                }
                else if (TryParseUtcDate(text, out var exactDt))
                {
                    return new CreatedFilter
                    {
                        Min = exactDt,
                        Max = exactDt + 1,
                        ExcludeMin = false,
                        ExcludeMax = true,
                    };
                }
            }


            return null;
        }

        private static string ParameterPattern = @"\${(\w+)}";

        private enum PatternType
        {
            Substring,
            Regex,
            Exact
        }

        private class PatternFilter
        {
            public PatternType Type { get; set; }
            public string Pattern { get; set; }
            public bool IsNegated { get; set; }
            public Regex CompiledRegex { get; set; }
        }

        private static PatternFilter ParsePattern(string pattern, bool useRegex = false)
        {
            if (string.IsNullOrEmpty(pattern))
                return null;

            var filter = new PatternFilter();
            var workingPattern = pattern.Trim();
            if (workingPattern.Length == 0)
                return null;

            if (workingPattern.StartsWith("not:", StringComparison.OrdinalIgnoreCase))
            {
                filter.IsNegated = true;
                workingPattern = workingPattern.Substring(4);
            }

            if (workingPattern.StartsWith("regex:", StringComparison.OrdinalIgnoreCase))
            {
                filter.Type = PatternType.Regex;
                filter.Pattern = workingPattern.Substring(6);
                try
                {
                    filter.CompiledRegex = new Regex(filter.Pattern, RegexOptions.IgnoreCase);
                }
                catch (Exception)
                {
                    filter.Type = PatternType.Substring;
                }
            }
            else if (workingPattern.StartsWith("exact:", StringComparison.OrdinalIgnoreCase))
            {
                filter.Type = PatternType.Exact;
                filter.Pattern = workingPattern.Substring(6);
            }
            else if (useRegex)
            {
                filter.Type = PatternType.Regex;
                filter.Pattern = workingPattern;
                try
                {
                    filter.CompiledRegex = new Regex(filter.Pattern, RegexOptions.IgnoreCase);
                }
                catch (Exception)
                {
                    filter.Type = PatternType.Substring;
                }
            }
            else
            {
                filter.Type = PatternType.Substring;
                filter.Pattern = workingPattern;
            }

            return filter;
        }

        private static string GetPatternText(object value)
        {
            if (value == null)
                return "";
            if (value is string text)
                return text;
            if (value is System.Collections.IEnumerable items)
            {
                var parts = new List<string>();
                foreach (var item in items)
                    parts.Add(GetPatternText(item));
                return string.Join(" ", parts);
            }
            return value.ToString() ?? "";
        }

        private static bool MatchesPattern(Dictionary<string, object> eventData, PatternFilter filter)
        {
            if (filter == null) return true;
            if (eventData == null) return false; 

            var fieldValues = eventData.Values.Select(GetPatternText).ToArray();
            var rowText = string.Join(" ", fieldValues);
            bool matches;
            switch (filter.Type)
            {
                case PatternType.Regex:
                    matches = filter.CompiledRegex != null && filter.CompiledRegex.IsMatch(rowText);
                    break;
                case PatternType.Exact:
                    matches = fieldValues.Any(value =>
                        value.Equals(filter.Pattern, StringComparison.OrdinalIgnoreCase));
                    break;
                default:
                    matches = rowText.IndexOf(filter.Pattern, StringComparison.OrdinalIgnoreCase) >= 0;
                    break;
            }

            return filter.IsNegated ? !matches : matches;
        }

        private static bool ApplyFilters(Dictionary<string, object> eventData, List<PatternFilter> filters, bool matchAll)
        {
            if (filters == null || !filters.Any())
                return true;

            if (matchAll)
            {
                return filters.All(f => MatchesPattern(eventData, f));
            }
            else
            {
                return filters.Any(f => MatchesPattern(eventData, f));
            }
        }

        private static string FormatAuditEventMessage(
            IEnterpriseContext context,
            string eventTypeName,
            string username,
            IDictionary<string, object> details)
        {
            if (context?.AuditEvents == null ||
                !context.AuditEvents.TryGetValue(eventTypeName ?? "", out var eventType) ||
                string.IsNullOrEmpty(eventType?.SyslogMessage))
            {
                return "";
            }

            var message = eventType.SyslogMessage;
            var match = Regex.Match(message, ParameterPattern);
            while (match.Success)
            {
                var parameter = match.Groups[1].Value;
                var value = "";
                if (string.Equals(parameter, "username", StringComparison.OrdinalIgnoreCase))
                {
                    value = username ?? "";
                }
                else if (details != null && details.TryGetValue(parameter, out var detailValue))
                {
                    value = detailValue?.ToString() ?? "";
                }
                message = message.Remove(match.Groups[0].Index, match.Groups[0].Length);
                message = message.Insert(match.Groups[0].Index, value);
                match = Regex.Match(message, ParameterPattern);
            }
            return message;
        }

        private static Dictionary<string, object> CreateAuditEntryFilterData(
            IEnterpriseContext context,
            AuditReportEntry entry)
        {
            var eventData = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);

            if (entry.Details != null)
            {
                foreach (var detail in entry.Details)
                    eventData[detail.Key] = detail.Value;
            }

            eventData["audit_event_type"] = entry.EventType;
            eventData["username"] = entry.Username;
            eventData["ip_address"] = entry.IpAddress;
            eventData["record_uid"] = entry.RecordUid;
            eventData["record_title"] = entry.RecordTitle;
            eventData["client_type"] = entry.ClientType;
            eventData["geo_location"] = entry.GeoLocation;
            eventData["created"] = entry.EventTime.ToString("O", CultureInfo.InvariantCulture);
            eventData["message"] = FormatAuditEventMessage(
                context, entry.EventType, entry.Username, entry.Details);
            return eventData;
        }

        private static string GetReportingCachePath(IEnterpriseContext context)
        {
            var auth = context.Enterprise?.Auth;
            var server = auth?.Endpoint?.Server ?? "keepersecurity.com";
            var safeServer = Regex.Replace(server, @"[^\w.-]", "_");
            var enterpriseId = context.EnterpriseData?.EnterpriseLicense?.EnterpriseLicenseId ?? 0;
            var scope = $"{server}|{enterpriseId}|{auth?.Username ?? string.Empty}";
            using var sha = System.Security.Cryptography.SHA256.Create();
            var scopeHash = string.Concat(sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(scope))
                .Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
            var cacheRoot = System.IO.Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Keeper", "compliance_cache", safeServer);
            return System.IO.Path.Combine(cacheRoot, $"enterprise_{enterpriseId}_{scopeHash}.sqlite");
        }

        private static bool IsRecordNameColumn(string column)
        {
            return string.Equals(column, "record_name", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(column, "record_title", StringComparison.OrdinalIgnoreCase);
        }

        private static string FormatAuditReportTime(object value, TimeZoneInfo timeZone)
        {
            if (value == null)
                return "";

            DateTimeOffset timestamp;
            if (long.TryParse(value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var epoch))
            {
                timestamp = DateTimeOffset.FromUnixTimeSeconds(epoch);
            }
            else if (!DateTimeOffset.TryParse(value.ToString(), CultureInfo.InvariantCulture,
                         DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out timestamp))
            {
                return value.ToString();
            }

            timestamp = timeZone == null
                ? timestamp.ToLocalTime()
                : TimeZoneInfo.ConvertTime(timestamp, timeZone);
            return timestamp.ToString("G", CultureInfo.CurrentCulture);
        }

        private static CreatedFilter ResolvePredefinedCreatedFilter(string value, TimeZoneInfo timeZone)
        {
            if (string.IsNullOrWhiteSpace(value))
                return null;

            var zone = timeZone ?? TimeZoneInfo.Utc;
            var now = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, zone);
            var today = DateTime.SpecifyKind(now.Date, DateTimeKind.Unspecified);
            DateTime start;
            DateTime end;
            switch (value.Trim().ToLowerInvariant())
            {
                case "today":
                    start = today;
                    end = today.AddDays(1);
                    break;
                case "yesterday":
                    start = today.AddDays(-1);
                    end = today;
                    break;
                case "last_7_days":
                    start = today.AddDays(-6);
                    end = today.AddDays(1);
                    break;
                case "last_30_days":
                    start = today.AddDays(-29);
                    end = today.AddDays(1);
                    break;
                case "month_to_date":
                    start = new DateTime(today.Year, today.Month, 1);
                    end = today.AddDays(1);
                    break;
                case "last_month":
                    end = new DateTime(today.Year, today.Month, 1);
                    start = end.AddMonths(-1);
                    break;
                case "year_to_date":
                    start = new DateTime(today.Year, 1, 1);
                    end = today.AddDays(1);
                    break;
                case "last_year":
                    start = new DateTime(today.Year - 1, 1, 1);
                    end = new DateTime(today.Year, 1, 1);
                    break;
                default:
                    return null;
            }

            return new CreatedFilter
            {
                Min = new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(start, zone)).ToUnixTimeSeconds(),
                Max = new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(end, zone)).ToUnixTimeSeconds(),
                ExcludeMin = false,
                ExcludeMax = true
            };
        }

        private static CreatedFilter CloneCreatedFilter(CreatedFilter source)
        {
            return source == null
                ? null
                : new CreatedFilter
                {
                    Min = source.Min,
                    Max = source.Max,
                    ExcludeMin = source.ExcludeMin,
                    ExcludeMax = source.ExcludeMax
                };
        }

        private static ReportFilter CloneReportFilter(ReportFilter source, CreatedFilter created)
        {
            if (source == null)
                return new ReportFilter { Created = created };
            return new ReportFilter
            {
                EventTypes = source.EventTypes,
                Username = source.Username,
                ToUsername = source.ToUsername,
                RecordUid = source.RecordUid,
                SharedFolderUid = source.SharedFolderUid,
                NodeId = source.NodeId,
                IpAddress = source.IpAddress,
                GeoLocation = source.GeoLocation,
                DeviceType = source.DeviceType,
                ParentId = source.ParentId,
                Created = created
            };
        }

        private static async Task<List<Dictionary<string, object>>> FetchAuditReportRowsAsync(
            IAuthentication auth,
            GetAuditEventReportsCommand request,
            int requestedLimit,
            TimeZoneInfo timeZone)
        {
            var isRaw = string.Equals(request.ReportType, "raw", StringComparison.OrdinalIgnoreCase);
            var pageSize = isRaw ? 1000 : 2000;
            if (requestedLimit <= pageSize)
            {
                request.Limit = requestedLimit;
                var response = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(request);
                AuditLogExtensions.EnsureAuditReportSuccess(response, "Audit report request");
                return response.Events ?? new List<Dictionary<string, object>>();
            }

            var originalCreated = request.Filter?.Created;
            var range = originalCreated as CreatedFilter ??
                ResolvePredefinedCreatedFilter(originalCreated as string, timeZone);
            if (range == null)
            {
                range = new CreatedFilter
                {
                    Min = 0,
                    Max = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    ExcludeMin = false,
                    ExcludeMax = false
                };
            }
            else
            {
                range = CloneCreatedFilter(range);
                range.Min ??= 0;
                range.Max ??= DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            }

            if (isRaw)
            {
                var rows = new List<Dictionary<string, object>>();
                var seenIds = new HashSet<string>(StringComparer.Ordinal);
                var ascending = string.Equals(request.Order, "ascending", StringComparison.OrdinalIgnoreCase);
                var cursor = ascending ? range.Min.Value : range.Max.Value;
                while (rows.Count < requestedLimit)
                {
                    var pageCreated = CloneCreatedFilter(range);
                    if (ascending)
                    {
                        pageCreated.Min = cursor;
                        pageCreated.ExcludeMin = rows.Count > 0 ? false : range.ExcludeMin;
                    }
                    else
                    {
                        pageCreated.Max = cursor;
                        pageCreated.ExcludeMax = rows.Count > 0 ? false : range.ExcludeMax;
                    }

                    var pageRequest = new GetAuditEventReportsCommand
                    {
                        ReportType = request.ReportType,
                        Order = request.Order,
                        Limit = Math.Min(pageSize, requestedLimit - rows.Count),
                        Filter = CloneReportFilter(request.Filter, pageCreated),
                        Columns = request.Columns,
                        Aggregate = request.Aggregate,
                        ReportFormat = request.ReportFormat,
                        Timezone = request.Timezone
                    };
                    var page = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(pageRequest);
                    AuditLogExtensions.EnsureAuditReportSuccess(page, "Audit report request");
                    var pageRows = page.Events ?? new List<Dictionary<string, object>>();
                    var added = 0;
                    foreach (var row in pageRows)
                    {
                        var id = row != null && row.TryGetValue("id", out var idValue) && idValue != null
                            ? idValue.ToString()
                            : string.Join("|", (row ?? new Dictionary<string, object>())
                                .OrderBy(pair => pair.Key, StringComparer.Ordinal)
                                .Select(pair => $"{pair.Key}={pair.Value}"));
                        if (seenIds.Add(id))
                        {
                            rows.Add(row);
                            added++;
                        }
                    }

                    if (pageRows.Count < pageRequest.Limit || rows.Count >= requestedLimit)
                        break;
                    if (added == 0)
                        throw new InvalidOperationException("Audit report pagination could not advance past events sharing the same timestamp.");

                    var timestamps = pageRows
                        .Where(row => row != null && row.TryGetValue("created", out var created) &&
                                      long.TryParse(created?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
                        .Select(row => long.Parse(row["created"].ToString(), CultureInfo.InvariantCulture))
                        .ToArray();
                    if (timestamps.Length == 0)
                        throw new InvalidOperationException("Audit report pagination cannot continue because the response has no event timestamps.");
                    cursor = ascending ? timestamps.Max() : timestamps.Min();
                }
                return rows.Take(requestedLimit).ToList();
            }

            var reportRows = new List<Dictionary<string, object>>();
            var min = range.Min.Value;
            var max = range.Max.Value;
            async Task FetchRange(long rangeMin, long rangeMax, bool excludeMin, bool excludeMax, int depth)
            {
                var pageRequest = new GetAuditEventReportsCommand
                {
                    ReportType = request.ReportType,
                    Order = request.Order,
                    Limit = pageSize,
                    Filter = CloneReportFilter(request.Filter, new CreatedFilter
                    {
                        Min = rangeMin,
                        Max = rangeMax,
                        ExcludeMin = excludeMin,
                        ExcludeMax = excludeMax
                    }),
                    Columns = request.Columns,
                    Aggregate = request.Aggregate,
                    ReportFormat = request.ReportFormat,
                    Timezone = request.Timezone
                };
                var page = await auth.ExecuteAuthCommand<GetAuditEventReportsCommand, GetAuditEventReportsResponse>(pageRequest);
                AuditLogExtensions.EnsureAuditReportSuccess(page, "Audit report request");
                var pageRows = page.Events ?? new List<Dictionary<string, object>>();
                if (pageRows.Count < pageSize)
                {
                    reportRows.AddRange(pageRows);
                    return;
                }
                if (depth >= 40 || rangeMax - rangeMin <= 1)
                    throw new InvalidOperationException("Aggregated audit report pagination reached a time interval that is still larger than the API page limit.");

                var midpoint = rangeMin + (rangeMax - rangeMin) / 2;
                await FetchRange(rangeMin, midpoint, excludeMin, true, depth + 1);
                await FetchRange(midpoint, rangeMax, false, excludeMax, depth + 1);
            }
            await FetchRange(min, max, range.ExcludeMin, range.ExcludeMax, 0);

            var aggregateColumns = new HashSet<string>(
                (request.Aggregate ?? new[] { "occurrences" }).Concat(new[] { "occurrences" }),
                StringComparer.OrdinalIgnoreCase);
            var merged = new Dictionary<string, Dictionary<string, object>>(StringComparer.Ordinal);
            foreach (var row in reportRows)
            {
                var groupingValues = row
                    .Where(pair => !aggregateColumns.Contains(pair.Key))
                    .OrderBy(pair => pair.Key, StringComparer.Ordinal)
                    .ToDictionary(pair => pair.Key, pair => pair.Value);
                var key = string.Join("|", groupingValues.Select(pair => $"{pair.Key}={pair.Value}"));
                if (!merged.TryGetValue(key, out var existing))
                {
                    existing = new Dictionary<string, object>(row, StringComparer.OrdinalIgnoreCase);
                    merged[key] = existing;
                    continue;
                }

                foreach (var aggregate in aggregateColumns)
                {
                    if (!row.TryGetValue(aggregate, out var newValue) || newValue == null)
                        continue;
                    if (!existing.TryGetValue(aggregate, out var oldValue) || oldValue == null)
                    {
                        existing[aggregate] = newValue;
                        continue;
                    }
                    if (!long.TryParse(oldValue.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var oldNumber) ||
                        !long.TryParse(newValue.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var newNumber))
                        continue;
                    existing[aggregate] = string.Equals(aggregate, "first_created", StringComparison.OrdinalIgnoreCase)
                        ? Math.Min(oldNumber, newNumber)
                        : string.Equals(aggregate, "last_created", StringComparison.OrdinalIgnoreCase)
                            ? Math.Max(oldNumber, newNumber)
                            : oldNumber + newNumber;
                }
            }
            var mergedRows = merged.Values.ToList();
            var sortColumn = request.Aggregate?.FirstOrDefault() ?? request.Columns?.FirstOrDefault();
            if (!string.IsNullOrEmpty(sortColumn))
            {
                var descending = !string.Equals(request.Order, "ascending", StringComparison.OrdinalIgnoreCase);
                mergedRows.Sort((left, right) =>
                {
                    left.TryGetValue(sortColumn, out var leftValue);
                    right.TryGetValue(sortColumn, out var rightValue);
                    var comparison = 0;
                    if (decimal.TryParse(leftValue?.ToString(), NumberStyles.Number, CultureInfo.InvariantCulture, out var leftNumber) &&
                        decimal.TryParse(rightValue?.ToString(), NumberStyles.Number, CultureInfo.InvariantCulture, out var rightNumber))
                    {
                        comparison = leftNumber.CompareTo(rightNumber);
                    }
                    else
                    {
                        comparison = string.Compare(
                            leftValue?.ToString(),
                            rightValue?.ToString(),
                            StringComparison.OrdinalIgnoreCase);
                    }
                    return descending ? -comparison : comparison;
                });
            }
            return mergedRows.Take(requestedLimit).ToList();
        }

        private static Dictionary<string, ComplianceContextInfo> GetCachedAuditComplianceContext(
            IEnterpriseContext context,
            IEnumerable<Dictionary<string, object>> rows)
        {
            // Compliance data is only available to users with the privilege and the add-on.
            if (!context.IsComplianceReportingEnabled())
                return new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal);

            var recordUids = rows?
                .Where(row => row != null &&
                              row.TryGetValue("record_uid", out var uid) &&
                              !string.IsNullOrWhiteSpace(uid?.ToString()))
                .Select(row => row["record_uid"].ToString().Trim())
                .Distinct(StringComparer.Ordinal)
                .ToList() ?? new List<string>();
            if (recordUids.Count == 0)
                return new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal);

            var dbPath = GetReportingCachePath(context);
            if (!System.IO.File.Exists(dbPath))
            {
                Trace.TraceInformation($"Audit record-name lookup: no compliance cache found at '{dbPath}'.");
                return new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal);
            }

            try
            {
                var connectionString = $"Data Source={dbPath};Pooling=True;";
                Func<IDbConnection> getConnection = () =>
                {
                    var connection = new Microsoft.Data.Sqlite.SqliteConnection(connectionString);
                    connection.Open();
                    return connection;
                };

                var dialect = SqliteDialect.Instance;
                var sqlStorage = new SqlComplianceStorage(getConnection, dialect);
                using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(connectionString))
                {
                    connection.Open();
                    SqliteReportingStorage.VerifyDatabase(connection, dialect);
                }

                var reportingStorage = new SqliteReportingStorage(sqlStorage, context.EnterprisePrivateKey);
                var complianceData = reportingStorage.GetComplianceData(recordUids);
                Trace.TraceInformation(
                    $"Audit record-name lookup: queried {recordUids.Count} UID(s) in compliance cache; found {complianceData?.Count ?? 0} record(s).");
                return complianceData ?? new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal);
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"Audit record-name lookup: failed to read compliance cache '{dbPath}': {ex.Message}");
                return new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal);
            }
        }

        private static async Task<Dictionary<string, ComplianceContextInfo>> FetchAuditComplianceDetailsAsync(
            IEnterpriseContext context,
            List<string> recordUids)
        {
            var result = new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal);
            if (recordUids == null || recordUids.Count == 0)
                return result;

            try
            {
                var dbPath = GetReportingCachePath(context);
                System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(dbPath));
                var connectionString = $"Data Source={dbPath};Pooling=True;";
                Func<IDbConnection> getConnection = () =>
                {
                    var connection = new Microsoft.Data.Sqlite.SqliteConnection(connectionString);
                    connection.Open();
                    return connection;
                };
                var dialect = SqliteDialect.Instance;
                var sqlStorage = new SqlComplianceStorage(getConnection, dialect);
                using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(connectionString))
                {
                    connection.Open();
                    SqliteReportingStorage.VerifyDatabase(connection, dialect);
                }

                var storage = new SqliteReportingStorage(sqlStorage, context.EnterprisePrivateKey);
                var reportingPlugin = new KeeperSecurity.Enterprise.ReportingPlugin.ReportingPlugin(
                    context.EnterpriseData,
                    storage,
                    context.EnterprisePrivateKey);
                var report = await reportingPlugin.GenerateComplianceReportAsync(
                    context.Enterprise.Auth,
                    new ComplianceReportConfig { Rebuild = true, CacheMaxAgeDays = 0 },
                    recordUids);
                if (!string.IsNullOrWhiteSpace(report.ErrorMessage))
                    throw new InvalidOperationException(report.ErrorMessage);

                foreach (var entry in report.Entries ?? new List<ComplianceReportEntry>())
                {
                    if (string.IsNullOrWhiteSpace(entry.RecordUid) || string.IsNullOrWhiteSpace(entry.Title))
                        continue;
                    result[entry.RecordUid] = new ComplianceContextInfo
                    {
                        RecordUid = entry.RecordUid,
                        Title = entry.Title
                    };
                }
                Trace.TraceInformation(
                    $"Audit max-record-details: fetched titles for {result.Count}/{recordUids.Count} missing compliance record(s).");
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"Audit max-record-details: unable to fetch compliance record details: {ex.Message}");
            }

            return result;
        }

        private static bool TryGetVaultRecordTitle(IEnterpriseContext context, string recordUid, out string title)
        {
            title = null;
            try
            {
                var vault = context?.GetVault();
                if (vault != null && vault.TryGetKeeperRecord(recordUid, out var vaultRecord))
                {
                    title = vaultRecord.Title ?? "";
                    return true;
                }
            }
            catch (Exception ex)
            {
                Trace.TraceInformation($"Audit record-name lookup: vault lookup failed for UID '{recordUid}': {ex.Message}");
            }

            return false;
        }

        private static string ResolveAuditRecordName(
            IEnterpriseContext context,
            Dictionary<string, object> row,
            Dictionary<string, ComplianceContextInfo> complianceContext)
        {
            if (row == null)
                return "";

            foreach (var column in new[] { "record_name", "record_title" })
            {
                if (row.TryGetValue(column, out var name) && !string.IsNullOrWhiteSpace(name?.ToString()))
                    return name.ToString();
            }

            if (!row.TryGetValue("record_uid", out var uidValue) ||
                string.IsNullOrWhiteSpace(uidValue?.ToString()))
                return "";

            var recordUid = uidValue.ToString().Trim();

            // Prefer the local vault (always current); use compliance data only for records
            // that are not in the vault.
            if (TryGetVaultRecordTitle(context, recordUid, out var vaultTitle))
                return vaultTitle;

            if (complianceContext != null &&
                complianceContext.TryGetValue(recordUid, out var complianceRecord) &&
                complianceRecord != null &&
                !string.IsNullOrWhiteSpace(complianceRecord.Title))
                return complianceRecord.Title;

            return "";
        }

        /// <summary>
        /// True when the user has the "run_compliance_reports" privilege and the "compliance_report" add-on is enabled.
        /// </summary>
        private static bool IsComplianceReportingEnabled(this IEnterpriseContext context)
        {
            if (context is McEnterpriseContext) return false;
            if (context?.EnterpriseData == null || !context.HasEnterprisePrivilege("RUN_COMPLIANCE_REPORTS")) return false;

            var license = context.EnterpriseData.EnterpriseLicense;
            return license?.AddOns?.Any(a =>
                string.Equals(a.Name, "compliance_report", StringComparison.OrdinalIgnoreCase) &&
                (a.Enabled || a.IncludedInProduct)) == true;
        }

        internal static async Task RunAuditEventsReport(this IEnterpriseContext context, AuditReportOptions options)
        {
            if (options == null)
                throw new ArgumentNullException(nameof(options));
            if (options.Limit <= 0)
            {
                Console.WriteLine("Error: --limit must be greater than 0.");
                return;
            }
            TimeZoneInfo reportTimeZone = null;
            if (!string.IsNullOrWhiteSpace(options.Timezone))
            {
                try
                {
                    reportTimeZone = TimeZoneInfo.FindSystemTimeZoneById(options.Timezone);
                }
                catch (TimeZoneNotFoundException)
                {
                    Console.WriteLine($"Error: unknown time zone '{options.Timezone}'.");
                    return;
                }
                catch (InvalidTimeZoneException)
                {
                    Console.WriteLine($"Error: invalid time zone '{options.Timezone}'.");
                    return;
                }
            }
            if (string.Equals(options.ReportType ?? "raw", "raw", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(options.ReportFormat) &&
                !string.Equals(options.ReportFormat, "message", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(options.ReportFormat, "fields", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Error: --report-format must be either 'message' or 'fields'.");
                return;
            }
            if (!string.IsNullOrWhiteSpace(options.Order) &&
                !string.Equals(options.Order, "asc", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(options.Order, "desc", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Error: --order must be either 'asc' or 'desc'.");
                return;
            }
            var selectedReportType = (options.ReportType ?? "raw").Trim().ToLowerInvariant();
            if (selectedReportType != "raw" && selectedReportType != "dim" &&
                selectedReportType != "hour" && selectedReportType != "day" &&
                selectedReportType != "week" && selectedReportType != "month" &&
                selectedReportType != "span")
            {
                Console.WriteLine("Error: --report-type must be raw, dim, hour, day, week, month, or span.");
                return;
            }
            if (selectedReportType != "raw" && options.Aggregate != null)
            {
                var validAggregates = new HashSet<string>(
                    new[] { "occurrences", "first_created", "last_created" },
                    StringComparer.OrdinalIgnoreCase);
                var invalidAggregates = options.Aggregate
                    .Where(aggregate => !validAggregates.Contains(aggregate ?? ""))
                    .ToArray();
                if (invalidAggregates.Length > 0)
                {
                    Console.WriteLine($"Error: unsupported aggregate column(s): {string.Join(", ", invalidAggregates)}.");
                    return;
                }
            }

            // Compliance data enriches record details absent from the local cache.
            // Run the compliance report pipeline only when explicitly requested.
            var complianceRequested = options.IncludeCompliance || options.IncludeAging || options.RebuildCompliance;
            if (complianceRequested)
            {
                if (!context.IsComplianceReportingEnabled())
                {
                    Console.WriteLine(
                        "Error: --include-compliance, --include-aging and --rebuild-compliance require the " +
                        "'compliance_report' add-on and the 'run_compliance_reports' privilege.");
                    return;
                }

                if (string.Equals(options.ReportType ?? "raw", "raw", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(options.Order, "asc", StringComparison.OrdinalIgnoreCase) &&
                    string.IsNullOrWhiteSpace(options.Timezone) &&
                    !string.Equals(options.ReportFormat, "fields", StringComparison.OrdinalIgnoreCase) &&
                    (options.GeoLocation == null || !options.GeoLocation.Any()) &&
                    (options.DeviceType == null || !options.DeviceType.Any()) &&
                    (options.Columns == null || !options.Columns.Any()) &&
                    (options.Aggregate == null || !options.Aggregate.Any()))
                {
                    await RunAuditEventsReportWithCompliance(context, options);
                    return;
                }
            }

            if (context.AuditEvents == null)
            {
                var auditEvents = await context.Enterprise.Auth.GetAvailableEvents();
                lock (context)
                {
                    context.AuditEvents = new ConcurrentDictionary<string, AuditEventType>();
                    foreach (var evt in auditEvents)
                    {
                        context.AuditEvents[evt.Name] = evt;
                    }
                }
            }

            var filter = new ReportFilter();
            if (!string.IsNullOrEmpty(options.Created))
            {
                filter.Created = ParseDateCreatedFilter(options.Created);
                if (filter.Created == null)
                {
                    Console.WriteLine($"Error: invalid --created value '{options.Created}'.");
                    return;
                }
            }

            if (options.EventType != null && options.EventType.Any())
            {
                filter.EventTypes = options.EventType.ToArray();
            }

            if (options.Username != null && options.Username.Any())
            {
                filter.Username = options.Username.ToArray();
            }

            if (!string.IsNullOrEmpty(options.ToUsername))
            {
                filter.ToUsername = new[] { options.ToUsername };
            }

            if (options.RecordUid != null && options.RecordUid.Any())
            {
                filter.RecordUid = options.RecordUid.ToArray();
            }

            if (options.SharedFolderUid != null && options.SharedFolderUid.Any())
            {
                filter.SharedFolderUid = options.SharedFolderUid.ToArray();
            }

            if (options.NodeId != null && options.NodeId.Any())
            {
                var nodeIds = new List<long>();
                foreach (var nodeIdOrName in options.NodeId)
                {
                    try
                    {
                        var node = context.EnterpriseData.ResolveNodeName(nodeIdOrName);
                        nodeIds.Add(node.Id);
                    }
                    catch (Exception e)
                    {
                        Console.WriteLine($"Warning: {e.Message}");
                    }
                }
                if (nodeIds.Any())
                {
                    filter.NodeId = nodeIds.Distinct().ToArray();
                }
                else
                {
                    Console.WriteLine("Error: No valid node IDs found. Report will not be filtered by node.");
                    return;
                }
            }

            if (options.IpAddress != null && options.IpAddress.Any())
            {
                filter.IpAddress = options.IpAddress.ToArray();
            }
            if (options.GeoLocation != null && options.GeoLocation.Any())
            {
                filter.GeoLocation = options.GeoLocation.ToArray();
            }
            if (options.DeviceType != null && options.DeviceType.Any())
            {
                filter.DeviceType = options.DeviceType.ToArray();
            }

            var rq = new GetAuditEventReportsCommand
            {
                Filter = filter,
                Limit = options.Limit,
                Timezone = options.Timezone,
            };

            if (!string.IsNullOrEmpty(options.Order)) 
            {
                if (options.Order == "asc") 
                {
                    rq.Order = "ascending";
                }
            }

            if (!string.IsNullOrEmpty(options.ReportType))
            {
                rq.ReportType = options.ReportType.Trim().ToLowerInvariant();
            }
            var reportType = options.ReportType ?? "raw";
            var isRawReport = string.Equals(reportType, "raw", StringComparison.OrdinalIgnoreCase);
            if (!isRawReport && options.Aggregate != null && options.Aggregate.Any())
            {
                rq.Aggregate = options.Aggregate.ToArray();
            }
            else if (!isRawReport)
            {
                rq.Aggregate = new[] { "occurrences" };
            }
            if (isRawReport)
            {
                var reportFormat = string.IsNullOrWhiteSpace(options.ReportFormat)
                    ? "message"
                    : options.ReportFormat.Trim().ToLowerInvariant();
                if (reportFormat != "message" && reportFormat != "fields")
                    throw new ArgumentException("--report-format must be either 'message' or 'fields'.");
                rq.ReportFormat = reportFormat;
            }

            var requestedColumns = isRawReport
                ? Array.Empty<string>()
                : options.Columns?.ToArray() ?? Array.Empty<string>();
            // Resolve names locally from compliance data; the audit API groups on record_uid.
            var apiColumns = requestedColumns
                .Select(column => IsRecordNameColumn(column)
                    ? "record_uid"
                    : column)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            if (apiColumns.Length > 0)
            {
                rq.Columns = apiColumns;
            }

            if (string.Equals(rq.ReportType, "dim", StringComparison.OrdinalIgnoreCase))
            {
                var dimColumns = (apiColumns.Length > 0)
                    ? apiColumns
                    : new[] { "audit_event_type" };
                var dimRq = new GetAuditEventDimensionsCommand
                {
                    Columns = dimColumns
                };
                var dimRs = await context.Enterprise.Auth.ExecuteAuthCommand<GetAuditEventDimensionsCommand, GetAuditEventDimensionsResponse>(dimRq);
                AuditLogExtensions.EnsureAuditReportSuccess(dimRs, "Audit dimensions request");

                bool hasData = false;
                int limit = options.Limit;
                var requestedRecordNames = requestedColumns.Any(IsRecordNameColumn);
                var dimComplianceContext = requestedRecordNames
                    ? GetCachedAuditComplianceContext(
                        context,
                        dimRs.Dimensions?.RecordUid?.Select(uid => new Dictionary<string, object>
                        {
                            ["record_uid"] = uid
                        }))
                    : new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal);

                void DisplayDimension<T>(T[] data, string title, string[] headers, Func<T, object[]> rowSelector)
                {
                    if (data != null && data.Length > 0)
                    {
                        hasData = true;
                        var items = data.Take(limit).ToArray();
                        Console.WriteLine($"\n=== {title} ({items.Length} of {data.Length}) ===");
                        var tab = new Tabulate(headers.Length) { DumpRowNo = true };
                        tab.AddHeader(headers);
                        foreach (var item in items)
                        {
                            tab.AddRow(rowSelector(item));
                        }
                        tab.Dump();
                    }
                }

                DisplayDimension(
                    dimRs.Dimensions?.AuditEventTypes,
                    "Audit Event Types",
                    new[] { "ID", "Name", "Category", "Critical" },
                    evt => new object[] { evt.Id, evt.Name, evt.Category, evt.Critical ? "Yes" : "" }
                );
                DisplayDimension(
                    dimRs.Dimensions?.KeeperVersions,
                    "Keeper Versions",
                    new[] { "Version ID", "Type ID", "Type Name", "Category" },
                    ver => new object[] { ver.VersionId, ver.TypeId, ver.TypeName, ver.TypeCategory }
                );
                DisplayDimension(
                    dimRs.Dimensions?.IpAddresses,
                    "IP Addresses",
                    new[] { "IP Address", "City", "Region", "Country", "Country Name" },
                    ip => new object[] { ip.IpAddress, ip.City, ip.Region, ip.Country, ip.CountryName }
                );
                DisplayDimension(dimRs.Dimensions?.GeoLocation,
                    "Geo Location",
                    new[] { "geo_location", "city", "region", "country_code", "ip_count" },
                    item => new object[] { item.GeoLocation, item.City, item.Region, item.CountryCode, item.IpCount}
                );
                DisplayDimension(dimRs.Dimensions?.Usernames, "Usernames", new[] { "Username" }, item => new object[] { item });
                DisplayDimension(dimRs.Dimensions?.NodeIds, "Node IDs", new[] { "Node ID" }, item => new object[] { item });
                DisplayDimension(dimRs.Dimensions?.ToUsername, "ToUsernames", new[] { "To Username" }, item => new object[] { item });
                DisplayDimension(dimRs.Dimensions?.FromUsername, "FromUsernames", new[] { "From Username" }, item => new object[] { item });
                DisplayDimension(dimRs.Dimensions?.Channel, "Channels", new[] { "channel" }, item => new object[] { item });
                if (requestedRecordNames)
                {
                    DisplayDimension(
                        dimRs.Dimensions?.RecordUid,
                        "Record Names",
                        new[] { "Record Name" },
                        uid => new object[]
                        {
                            dimComplianceContext.TryGetValue(uid, out var record) ? record.Title : ""
                        });
                }
                else
                {
                    DisplayDimension(dimRs.Dimensions?.RecordUid, "Record IDs", new[] { "Record ID" }, item => new object[] { item });
                }
                DisplayDimension(dimRs.Dimensions?.SharedFolderUid, "Shared Folder IDs", new[] { "Shared Folder ID" }, item => new object[] { item });
                DisplayDimension(dimRs.Dimensions?.TeamUid, "Team IDs", new[] { "Team Id" }, item => new object[] { item });

                if (!hasData)
                {
                    Console.WriteLine("No dimension data returned.");
                }
                return;
            }

            var reportRows = await FetchAuditReportRowsAsync(
                context.Enterprise.Auth,
                rq,
                options.Limit,
                reportTimeZone);

            List<PatternFilter> patternFilters = null;
            if (options.FilterPatterns != null && options.FilterPatterns.Any())
            {
                patternFilters = new List<PatternFilter>();
                foreach (var pattern in options.FilterPatterns)
                {
                    var patternFilter = ParsePattern(pattern, options.UseRegex);
                    if (patternFilter != null)
                    {
                        patternFilters.Add(patternFilter);
                    }
                }
            }

            var filteredEvents = reportRows;
            if (patternFilters != null && patternFilters.Any())
            {
                filteredEvents = reportRows.Where(evt => ApplyFilters(evt, patternFilters, options.MatchAll)).ToList();
            }

            var requestedRecordName = requestedColumns.Any(IsRecordNameColumn);
            var cachedAuditComplianceContext = requestedRecordName && rq.ReportType != "raw"
                ? GetCachedAuditComplianceContext(context, filteredEvents)
                : new Dictionary<string, ComplianceContextInfo>(StringComparer.Ordinal);
            if (options.MaxRecordDetails && requestedRecordName && rq.ReportType != "raw" &&
                context.IsComplianceReportingEnabled())
            {
                var missingRecordUids = filteredEvents
                    .Where(evt => evt != null &&
                                  evt.TryGetValue("record_uid", out var uid) &&
                                  !string.IsNullOrWhiteSpace(uid?.ToString()) &&
                                  !TryGetVaultRecordTitle(context, uid.ToString().Trim(), out _) &&
                                  (!cachedAuditComplianceContext.TryGetValue(uid.ToString().Trim(), out var cached) ||
                                   string.IsNullOrWhiteSpace(cached?.Title)))
                    .Select(evt => evt["record_uid"].ToString().Trim())
                    .Distinct(StringComparer.Ordinal)
                    .ToList();
                var fetchedDetails = await FetchAuditComplianceDetailsAsync(context, missingRecordUids);
                foreach (var detail in fetchedDetails)
                    cachedAuditComplianceContext[detail.Key] = detail.Value;
            }

            var headers = new List<string>();
            var rows = new List<object[]>();

            if (rq.ReportType == "raw")
            {
                var fieldsFormat = string.Equals(rq.ReportFormat, "fields", StringComparison.OrdinalIgnoreCase);
                headers.AddRange(fieldsFormat
                    ? new[] { "Created", "Audit Event Type", "Username", "IP Address", "Keeper Version", "Geo Location", "Record UID" }
                    : new[] { "Created", "Audit Event Type", "Username", "IP Address", "Keeper Version", "Geo Location", "Message" });
                foreach (var evt in filteredEvents)
                {
                    if (!evt.TryGetValue("audit_event_type", out var v)) continue;
                    var eventName = v.ToString();
                    var created = evt.TryGetValue("created", out var createdValue)
                        ? FormatAuditReportTime(createdValue, reportTimeZone)
                        : "";
                    var username = evt.TryGetValue("username", out var usernameValue) ? usernameValue?.ToString() ?? "" : "";
                    var ipAddress = evt.TryGetValue("ip_address", out var ipAddressValue) ? ipAddressValue?.ToString() ?? "" : "";
                    var keeperVersion = evt.TryGetValue("keeper_version", out var versionValue) ? versionValue?.ToString() ?? "" : "";
                    var geoLocation = evt.TryGetValue("geo_location", out var geoValue) ? geoValue?.ToString() ?? "" : "";

                    if (fieldsFormat)
                    {
                        var recordUid = evt.TryGetValue("record_uid", out var uidValue) ? uidValue?.ToString() ?? "" : "";
                        rows.Add(new object[] { created, eventName, username, ipAddress, keeperVersion, geoLocation, recordUid });
                    }
                    else
                    {
                        if (!context.AuditEvents.TryGetValue(eventName, out var eventType)) continue;
                        var message = eventType.SyslogMessage;
                        do
                        {
                            var match = Regex.Match(message, ParameterPattern);
                            if (!match.Success || match.Groups.Count != 2) break;
                            var parameter = match.Groups[1].Value;
                            var value = evt.TryGetValue(parameter, out var parameterValue)
                                ? parameterValue?.ToString() ?? ""
                                : "";
                            message = message.Remove(match.Groups[0].Index, match.Groups[0].Length);
                            message = message.Insert(match.Groups[0].Index, value);
                        } while (true);
                        rows.Add(new object[] { created, eventName, username, ipAddress, keeperVersion, geoLocation, message });
                    }
                }
            }
            else
            {
                var aggregateColumns = options.Aggregate != null && options.Aggregate.Any()
                    ? options.Aggregate
                    : rq.Aggregate;
                var columns = aggregateColumns.Concat(requestedColumns).ToArray();

                headers.AddRange(columns);
                foreach (var evt in filteredEvents)
                {
                    var values = columns.Select(x => {
                        object value = null;
                        if (IsRecordNameColumn(x))
                        {
                            value = ResolveAuditRecordName(context, evt, cachedAuditComplianceContext);
                        }
                        else
                        {
                            evt.TryGetValue(x, out value);
                        }
                        if (value != null &&
                            (string.Equals(x, "last_created", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(x, "first_created", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(x, "created", StringComparison.OrdinalIgnoreCase)))
                        {
                            value = FormatAuditReportTime(value, reportTimeZone);
                        }
                        return value;
                    }).ToArray();
                    rows.Add(values);
                }
            }

            var format = (options.Format ?? "table").ToLowerInvariant();
            switch (format)
            {
                case "json":
                    var jsonData = rows.Select(row => 
                    {
                        var dict = new Dictionary<string, object>();
                        for (int i = 0; i < headers.Count && i < row.Length; i++)
                        {
                            dict[headers[i]] = row[i];
                        }
                        return dict;
                    }).ToList();
                    var jsonBytes = JsonUtils.DumpJson(jsonData, true);
                    Console.WriteLine(System.Text.Encoding.UTF8.GetString(jsonBytes));
                    break;
                    
                case "csv":
                    string EscapeCsv(object val)
                    {
                        var s = val?.ToString() ?? "";
                        if (s.Contains(",") || s.Contains("\"") || s.Contains("\n") || s.Contains("\r"))
                        {
                            return "\"" + s.Replace("\"", "\"\"") + "\"";
                        }
                        return s;
                    }
                    
                    Console.WriteLine(string.Join(",", headers.Select(EscapeCsv)));
                    foreach (var row in rows)
                    {
                        Console.WriteLine(string.Join(",", row.Select(EscapeCsv)));
                    }
                    break;
                    
                case "table":
                default:
                    var tab = new Tabulate(headers.Count) { DumpRowNo = true, MaxColumnWidth = 100 };
                    tab.AddHeader(headers.ToArray());
                    foreach (var row in rows)
                    {
                        tab.AddRow(row);
                    }
                    tab.Dump();
                    break;
            }
        }

        private static async Task RunAuditEventsReportWithCompliance(this IEnterpriseContext context, AuditReportOptions options)
        {
            try
            {
                var auth = context.Enterprise.Auth;

                if (context.AuditEvents == null)
                {
                    var auditEvents = await context.Enterprise.Auth.GetAvailableEvents();
                    lock (context)
                    {
                        context.AuditEvents = new ConcurrentDictionary<string, AuditEventType>();
                        foreach (var evt in auditEvents)
                        {
                            context.AuditEvents[evt.Name] = evt;
                        }
                    }
                }

                IReportingStorage storage = null;
                try
                {
                    var dbPath = GetReportingCachePath(context);
                    var dbDirectory = System.IO.Path.GetDirectoryName(dbPath);
                    System.IO.Directory.CreateDirectory(dbDirectory);
                    var connectionString = $"Data Source={dbPath};Pooling=True;";

                    Func<System.Data.IDbConnection> getConnection = () =>
                    {
                        var connection = new Microsoft.Data.Sqlite.SqliteConnection(connectionString);
                        connection.Open();
                        return connection;
                    };

                    var dialect = SqliteDialect.Instance;
                    var sqlStorage = new SqlComplianceStorage(getConnection, dialect);

                    using (var conn = new Microsoft.Data.Sqlite.SqliteConnection(connectionString))
                    {
                        conn.Open();
                        SqliteReportingStorage.VerifyDatabase(conn, dialect);
                    }

                    storage = new SqliteReportingStorage(sqlStorage, context.EnterprisePrivateKey);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Warning: Could not initialize SQLite storage, using in-memory cache: {ex.Message}");
                    storage = new InMemoryReportingStorage();
                }

                var reportingPlugin = new KeeperSecurity.Enterprise.ReportingPlugin.ReportingPlugin(
                    context.EnterpriseData,
                    storage,
                    context.EnterprisePrivateKey);

                // Handle rebuild flag
                var cacheMaxAgeDays = 1;
                if (options.RebuildCompliance)
                {
                    cacheMaxAgeDays = 0;  // Force fresh fetch
                    Console.WriteLine("[AUDIT_REPORT] Compliance cache rebuild requested - fetching fresh data from API");
                }

                var config = new AuditReportConfig
                {
                    IncludeComplianceContext = options.IncludeCompliance,  // Now opt-in
                    IncludeAging = options.IncludeAging,                    // Now opt-in
                    CacheMaxAgeDays = cacheMaxAgeDays,
                    Limit = options.Limit,
                    Format = options.Format ?? "table",
                    ReportType = options.ReportType ?? "raw",
                    Order = options.Order,
                    CreatedFilter = string.IsNullOrWhiteSpace(options.Created) ? null : ParseDateCreatedFilter(options.Created)
                };

                if (!string.IsNullOrWhiteSpace(options.Created) && config.CreatedFilter == null)
                    throw new ArgumentException($"Invalid created filter: {options.Created}");

                if (options.EventType != null && options.EventType.Any())
                {
                    config.EventTypes = options.EventType.ToList();
                }
                if (options.Username != null && options.Username.Any())
                {
                    config.Usernames = options.Username.ToList();
                }

                // Add user filtering for compliance data
                if (options.IncludeCompliance)
                {
                    var complianceUserIds = new List<long>();

                    if (options.ComplianceUsernames != null && options.ComplianceUsernames.Any())
                    {
                        Console.WriteLine($"[AUDIT_REPORT] Filtering compliance data by usernames: {string.Join(", ", options.ComplianceUsernames)}");
                        foreach (var username in options.ComplianceUsernames)
                        {
                            if (context.EnterpriseData.TryGetUserByEmail(username, out var user))
                            {
                                complianceUserIds.Add(user.Id);
                                Console.WriteLine($"[AUDIT_REPORT] Added user {username} (ID: {user.Id}) to compliance filter");
                            }
                            else
                            {
                                Console.WriteLine($"[AUDIT_REPORT] WARNING: User not found: {username}");
                            }
                        }
                    }

                    if (options.ComplianceTeams != null && options.ComplianceTeams.Any())
                    {
                        Console.WriteLine($"[AUDIT_REPORT] Filtering compliance data by teams: {string.Join(", ", options.ComplianceTeams)}");
                        foreach (var teamName in options.ComplianceTeams)
                        {
                            var team = context.EnterpriseData.Teams.FirstOrDefault(t =>
                                t.Name == teamName || t.Uid == teamName);
                            if (team != null)
                            {
                                var teamUserIds = context.EnterpriseData.GetUsersForTeam(team.Uid);
                                foreach (var userId in teamUserIds)
                                {
                                    if (!complianceUserIds.Contains(userId))
                                        complianceUserIds.Add(userId);
                                }
                                Console.WriteLine($"[AUDIT_REPORT] Added {teamUserIds.Length} users from team '{teamName}' to compliance filter");
                            }
                            else
                            {
                                Console.WriteLine($"[AUDIT_REPORT] WARNING: Team not found: {teamName}");
                            }
                        }
                    }

                    if (complianceUserIds.Count > 0)
                    {
                        config.OwnerUserIds = complianceUserIds;
                        Console.WriteLine($"[AUDIT_REPORT] Compliance data filter: {complianceUserIds.Count} user(s)");
                    }
                }
                if (!string.IsNullOrEmpty(options.ToUsername))
                {
                    config.ToUsername = options.ToUsername;
                }
                if (options.RecordUid != null && options.RecordUid.Any())
                {
                    config.RecordUids = options.RecordUid.ToList();
                }
                if (options.SharedFolderUid != null && options.SharedFolderUid.Any())
                {
                    config.SharedFolderUids = options.SharedFolderUid.ToList();
                }
                if (options.IpAddress != null && options.IpAddress.Any())
                {
                    config.IpAddresses = options.IpAddress.ToList();
                }
                if (options.NodeId != null && options.NodeId.Any())
                {
                    var nodeIds = new List<long>();
                    foreach (var nodeIdOrName in options.NodeId)
                    {
                        try
                        {
                            if (long.TryParse(nodeIdOrName, out var parsedId))
                            {
                                if (!context.EnterpriseData.TryGetNode(parsedId, out _))
                                    throw new ArgumentException($"Node ID '{nodeIdOrName}' was not found.");
                                nodeIds.Add(parsedId);
                            }
                            else
                            {
                                var node = context.EnterpriseData.ResolveNodeName(nodeIdOrName);
                                nodeIds.Add(node.Id);
                            }
                        }
                        catch (Exception e)
                        {
                            Console.WriteLine($"Warning: Could not resolve node: {e.Message}");
                        }
                    }
                    if (nodeIds.Any())
                    {
                        config.NodeIds = nodeIds;
                    }
                    else
                    {
                        throw new ArgumentException("No valid node IDs were provided; refusing to run an unfiltered report.");
                    }
                }
                if (options.Columns != null && options.Columns.Any())
                {
                    config.Columns = options.Columns.ToList();
                }
                if (options.Aggregate != null && options.Aggregate.Any())
                {
                    config.Aggregate = options.Aggregate.ToList();
                }

                var report = await reportingPlugin.GenerateAuditReportAsync(auth, config);
                if (!string.IsNullOrWhiteSpace(report.ErrorMessage))
                    throw new InvalidOperationException(report.ErrorMessage);

                var filteredEntries = report.Entries;

                List<PatternFilter> patternFilters = null;
                if (options.FilterPatterns != null && options.FilterPatterns.Any())
                {
                    patternFilters = new List<PatternFilter>();
                    foreach (var pattern in options.FilterPatterns)
                    {
                        var patternFilter = ParsePattern(pattern, options.UseRegex);
                        if (patternFilter != null)
                        {
                            patternFilters.Add(patternFilter);
                        }
                    }
                }

                if (patternFilters != null && patternFilters.Any())
                {
                    var patternFilteredEntries = new List<AuditReportEntry>();
                    foreach (var evt in filteredEntries)
                    {
                        var eventData = CreateAuditEntryFilterData(context, evt);
                        if (ApplyFilters(eventData, patternFilters, options.MatchAll))
                        {
                            patternFilteredEntries.Add(evt);
                        }
                    }
                    filteredEntries = patternFilteredEntries;
                }

                var headers = new List<string>()
                {
                    "Created",
                    "Event Type",
                    "Username",
                    "IP Address",
                    "Keeper Version",
                    "Geo Location",
                    "Message"
                };

                var displayRows = new List<Dictionary<string, object>>();
                var tab = new Tabulate(headers.Count);
                tab.AddHeader(headers.ToArray());

                foreach (var evt in filteredEntries)
                {
                    var message = FormatAuditEventMessage(context, evt.EventType, evt.Username, evt.Details);

                    // Extract keeper_version from Details if available
                    string keeperVersion = "";
                    if (evt.Details != null && evt.Details.ContainsKey("keeper_version"))
                    {
                        keeperVersion = evt.Details["keeper_version"]?.ToString() ?? "";
                    }

                    var row = new object[]
                    {
                        evt.EventTime.ToString("O"),
                        evt.EventType,
                        evt.Username,
                        evt.IpAddress,
                        keeperVersion,
                        evt.GeoLocation,
                        message
                    };
                    tab.AddRow(row);
                    displayRows.Add(headers.Select((header, index) => new { header, value = row[index] })
                        .ToDictionary(x => x.header, x => x.value));
                }

                switch ((options.Format ?? "table").ToLowerInvariant())
                {
                    case "json":
                        Console.WriteLine(System.Text.Encoding.UTF8.GetString(JsonUtils.DumpJson(displayRows, true)));
                        break;
                    case "csv":
                        static string EscapeCsv(object value)
                        {
                            var text = value?.ToString() ?? string.Empty;
                            return text.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0
                                ? "\"" + text.Replace("\"", "\"\"") + "\""
                                : text;
                        }
                        Console.WriteLine(string.Join(",", headers.Select(EscapeCsv)));
                        foreach (var row in displayRows)
                            Console.WriteLine(string.Join(",", headers.Select(h => EscapeCsv(row[h]))));
                        break;
                    default:
                        tab.Dump();
                        break;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Error generating compliance report: {ex.Message}");
                throw;
            }
        }

        private static bool TryResolveCopyTargetNodeId(EnterpriseData enterpriseData, string nodeInput, out long nodeId, out string errorMessage)
        {
            errorMessage = null;
            nodeId = 0;
            if (long.TryParse(nodeInput, out var parsedId) && enterpriseData.TryGetNode(parsedId, out _))
            {
                nodeId = parsedId;
                return true;
            }
            var nodes = enterpriseData.Nodes
                .Where(x => string.Equals(x.DisplayName, nodeInput, StringComparison.InvariantCultureIgnoreCase))
                .ToArray();
            if (nodes.Length == 0)
            {
                errorMessage = $"Node \"{nodeInput}\" not found.";
                return false;
            }
            if (nodes.Length > 1)
            {
                errorMessage = $"Multiple nodes named \"{nodeInput}\". Use Node ID.";
                return false;
            }
            nodeId = nodes[0].Id;
            return true;
        }

        private static async Task CopyRoleEnforcementsToRole(RoleData roleData, EnterpriseRole sourceRole, EnterpriseRole newRole)
        {
            var sourceEnforcements = roleData.GetEnforcementsForRole(sourceRole.Id).ToArray();
            if (sourceEnforcements.Length == 0) return;
            var enforcementDict = new Dictionary<RoleEnforcementPolicies, string>();
            foreach (var re in sourceEnforcements)
            {
                if (string.IsNullOrEmpty(re.EnforcementType)) continue;
                var normalized = re.EnforcementType.Replace("_", "");
                if (Enum.TryParse(normalized, true, out RoleEnforcementPolicies policy))
                    enforcementDict[policy] = re.Value ?? "";
            }
            if (enforcementDict.Count == 0) return;
            await roleData.RoleEnforcementAddBatch(newRole, enforcementDict);
        }

        private static async Task<int> CopyRoleUsersToRole(RoleData roleData, EnterpriseData enterpriseData, EnterpriseRole sourceRole, EnterpriseRole newRole)
        {
            var count = 0;
            foreach (var userId in roleData.GetUsersForRole(sourceRole.Id))
            {
                if (!enterpriseData.TryGetUserById(userId, out var user)) continue;
                try
                {
                    await roleData.AddUserToRole(newRole, user);
                    count++;
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Could not add user \"{user.Email}\" to new role: {ex.Message}");
                }
            }
            return count;
        }

        private static async Task<int> CopyRoleTeamsToRole(RoleData roleData, EnterpriseData enterpriseData, EnterpriseRole sourceRole, EnterpriseRole newRole)
        {
            var count = 0;
            foreach (var teamUid in roleData.GetTeamsForRole(sourceRole.Id))
            {
                if (!enterpriseData.TryGetTeam(teamUid, out var team)) continue;
                try
                {
                    await roleData.AddTeamToRole(newRole, team);
                    count++;
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Could not add team \"{team.Name}\" to new role: {ex.Message}");
                }
            }
            return count;
        }

        public static async Task EnterpriseInfoCommand(this IEnterpriseContext context, EnterpriseInfoOptions options)
        {
            var hasPositionalPattern = !string.IsNullOrWhiteSpace(options.Pattern);
            var hasNamedPattern = !string.IsNullOrWhiteSpace(options.PatternOption);
            if (hasPositionalPattern && hasNamedPattern)
            {
                Console.Error.WriteLine("Error: specify either the positional search pattern or --pattern, not both.");
                return;
            }
            var effectivePattern = hasNamedPattern ? options.PatternOption : options.Pattern;
            WarnIfRegexLikeEnterpriseInfoPattern(effectivePattern);

            if (options.Force)
            {
                await context.Enterprise.Load();
            }

            if (context.EnterpriseData == null)
            {
                Console.WriteLine("Enterprise data is not available. Please run '--force' flag to load the data.");
                return;
            }

            EnterpriseNode filterNode = null;
            if (!string.IsNullOrEmpty(options.Node))
            {
                try
                {
                    filterNode = context.EnterpriseData.ResolveNodeName(options.Node);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Error: {ex.Message}");
                    return;
                }
            }

            var scopeNodes = filterNode != null
                ? CollectNodeAndDescendants(context.EnterpriseData, filterNode) 
                : context.EnterpriseData.Nodes;
            var nodeIds = new HashSet<long>(scopeNodes.Select(n => n.Id));

            if (options.Nodes)
            {
                DisplayNodesTable(context, options, nodeIds, effectivePattern);
            }
            else if (options.Users)
            {
                DisplayUsersTable(context, options, nodeIds, effectivePattern);
            }
            else if (options.Teams)
            {
                DisplayTeamsTable(context, options, nodeIds, effectivePattern);
            }
            else if (options.Roles)
            {
                DisplayRolesTable(context, options, nodeIds, effectivePattern);
            }
            else
            {
                DisplayEnterpriseTree(context, filterNode ?? context.EnterpriseData.RootNode, options.Verbose);
            }
        }

        internal static IEnumerable<EnterpriseNode> CollectNodeAndDescendants(EnterpriseData enterpriseData, EnterpriseNode node)
        {
            var result = new List<EnterpriseNode> { node };
            foreach (var childId in node.Subnodes)
            {
                if (enterpriseData.TryGetNode(childId, out var childNode))
                {
                    result.AddRange(CollectNodeAndDescendants(enterpriseData, childNode));
                }
            }
            return result;
        }

        private static void DisplayEnterpriseTree(IEnterpriseContext context, EnterpriseNode node, bool verbose)
        {
            DisplayEnterpriseTreeNode(context, node, "", verbose, true, true);
        }

        private static void DisplayEnterpriseTreeNode(IEnterpriseContext context, EnterpriseNode node, string indent, bool verbose, bool isLast, bool isRoot)
        {
            var nodeName = verbose ? $"{node.DisplayName} ({node.Id})" : node.DisplayName;
            var isolated = verbose && node.RestrictVisibility ? " [Isolated]" : "";
            var prefix = isRoot ? "" : (isLast ? "└── " : "├── ");
            var nodeLabel = isRoot ? nodeName : $"[{nodeName}]";
            Console.WriteLine($"{indent}{prefix}{nodeLabel}{isolated}");

            var childIndent = indent + (isRoot ? "" : (isLast ? "    " : "│   "));

            var users = context.EnterpriseData.Users.Where(u => u.ParentNodeId == node.Id).OrderBy(u => u.Email).ToArray();
            var teams = context.EnterpriseData.Teams.Where(t => t.ParentNodeId == node.Id).OrderBy(t => t.Name).ToArray();
            var roles = context.RoleManagement.Roles.Where(r => r.ParentNodeId == node.Id).OrderBy(r => r.DisplayName).ToArray();
            var subNodes = node.Subnodes
                .Select(id => context.EnterpriseData.TryGetNode(id, out var n) ? n : null)
                .Where(n => n != null)
                .OrderBy(n => n.DisplayName ?? "")
                .ToArray();

            var sections = new List<Action>();

            if (verbose)
            {
                AddVerboseEntitySections(sections, childIndent, users, teams, roles, subNodes.Length);
            }
            else
            {
                PrintNodeCountLines(childIndent, users.Length, teams.Length, roles.Length, subNodes.Length);
            }

            foreach (var section in sections) section();

            for (int i = 0; i < subNodes.Length; i++)
            {
                DisplayEnterpriseTreeNode(context, subNodes[i], childIndent, verbose, i == subNodes.Length - 1, false);
            }
        }

        private static void AddVerboseEntitySections(List<Action> sections, string childIndent,
            EnterpriseUser[] users, EnterpriseTeam[] teams, EnterpriseRole[] roles, int subNodeCount)
        {
            var noSubNodes = subNodeCount == 0;
            if (users.Length > 0)
                sections.Add(() => PrintEntitySection(childIndent, "User(s)", users.Select(u => $"{u.Email} ({u.Id})").ToArray(), noSubNodes && teams.Length == 0 && roles.Length == 0));
            if (teams.Length > 0)
                sections.Add(() => PrintEntitySection(childIndent, "Team(s)", teams.Select(t => $"{t.Name} ({t.Uid})").ToArray(), noSubNodes && roles.Length == 0));
            if (roles.Length > 0)
                sections.Add(() => PrintEntitySection(childIndent, "Role(s)", roles.Select(r => $"{r.DisplayName} ({r.Id})").ToArray(), noSubNodes));
        }

        private static void PrintNodeCountLines(string childIndent, int userCount, int teamCount, int roleCount, int subNodeCount)
        {
            var counts = new List<string>();
            if (userCount > 0) counts.Add($"{userCount} user(s)");
            if (teamCount > 0) counts.Add($"{teamCount} team(s)");
            if (roleCount > 0) counts.Add($"{roleCount} role(s)");

            for (int i = 0; i < counts.Count; i++)
            {
                var isLastCount = i == counts.Count - 1 && subNodeCount == 0;
                var countPrefix = isLastCount ? "└── " : "├── ";
                Console.WriteLine($"{childIndent}{countPrefix}{counts[i]}");
            }
        }

        private static void PrintEntitySection(string indent, string header, string[] items, bool isLastSection)
        {
            var sectionPrefix = isLastSection ? "└── " : "├── ";
            Console.WriteLine($"{indent}{sectionPrefix}{header}");
            var itemIndent = indent + (isLastSection ? "    " : "│   ");
            for (int i = 0; i < items.Length; i++)
            {
                var itemPrefix = i == items.Length - 1 ? "└── " : "├── ";
                Console.WriteLine($"{itemIndent}{itemPrefix}{items[i]}");
            }
        }

        private static void DisplayNodesTable(
            IEnterpriseContext context,
            EnterpriseInfoOptions options,
            HashSet<long> nodeIds,
            string pattern)
        {
            var nodes = context.EnterpriseData.Nodes
                .Where(n => nodeIds.Contains(n.Id))
                .OrderBy(n => n.DisplayName ?? "")
                .ToList();

            var allColumns = new Dictionary<string, Func<EnterpriseNode, object>>(StringComparer.OrdinalIgnoreCase)
            {
                { "node_id", n => n.Id },
                { "name", n => n.DisplayName ?? "" },
                { "parent_node_id", n => n.ParentNodeId },
                { "parent_node", n => GetNodePath(context.EnterpriseData, n.ParentNodeId) },
                { "user_count", n => context.EnterpriseData.Users.Count(u => u.ParentNodeId == n.Id) },
                { "users", n => GetNodeUserNames(context, n.Id) },
                { "team_count", n => context.EnterpriseData.Teams.Count(t => t.ParentNodeId == n.Id) },
                { "teams", n => GetNodeTeamNames(context, n.Id) },
                { "role_count", n => context.RoleManagement.Roles.Count(r => r.ParentNodeId == n.Id) },
                { "roles", n => GetNodeRoleNames(context, n.Id) },
                { "isolated", n => n.RestrictVisibility },
            };

            var defaultColumns = new[] { "node_id", "name", "parent_node", "parent_node_id", "user_count", "team_count", "role_count" };
            var selectedColumns = GetSelectedColumns(options.Columns, defaultColumns, allColumns.Keys);
            nodes = nodes
                .Where(n => MatchesPatternValues(pattern, selectedColumns, allColumns, n, n.Id, n.DisplayName))
                .ToList();

            if (options.Limit.HasValue)
            {
                var totalCount = nodes.Count;
                nodes = nodes.Take(options.Limit.Value).ToList();
                if (totalCount > options.Limit.Value)
                {
                    Console.WriteLine($"Showing {options.Limit.Value} of {totalCount} nodes (limit applied)");
                }
            }

            OutputData<KeeperSecurity.Enterprise.EnterpriseNode>(options, nodes, selectedColumns, allColumns, NodeHeaders);
        }

        private static void DisplayUsersTable(
            IEnterpriseContext context,
            EnterpriseInfoOptions options,
            HashSet<long> nodeIds,
            string pattern)
        {
            var users = context.EnterpriseData.Users
                .Where(u => nodeIds.Contains(u.ParentNodeId))
                .OrderBy(u => u.Email)
                .ToList();

            var allColumns = new Dictionary<string, Func<KeeperSecurity.Enterprise.EnterpriseUser, object>>(StringComparer.OrdinalIgnoreCase)
            {
                { "user_id", u => u.Id },
                { "email", u => u.Email },
                { "name", u => u.DisplayName ?? "" },
                { "status", u => u.UserStatus.ToString() },
                { "transfer_status", u => u.TransferAcceptanceStatus.ToString() },
                { "node", u => options.Verbose
                    ? (u.ParentNodeId > 0 ? u.ParentNodeId : context.EnterpriseData.RootNode.Id).ToString()
                    : GetNodePath(context.EnterpriseData, u.ParentNodeId) },
                { "role_count", u => context.RoleManagement.GetRolesForUser(u.Id)?.Count() ?? 0 },
                { "roles", u => options.Verbose ? FormatVerboseIds(GetUserRoleIds(context, u.Id), options) : GetUserRoleNames(context, u.Id) },
                { "team_count", u => context.EnterpriseData.GetTeamsForUser(u.Id)?.Length ?? 0 },
                { "teams", u => options.Verbose ? FormatVerboseIds(GetUserTeamIds(context, u.Id), options) : GetUserTeamNames(context, u.Id) },
                { "queued_team_count", u => GetQueuedTeamsForUser(context, u.Id).Count() },
                { "queued_teams", u => GetUserQueuedTeamNames(context, u.Id) },
                { "alias", u => u.Email },
                { "2fa_enabled", u => u.TwoFactorEnabled },
            };

            var defaultColumns = new[] { "user_id","email", "name", "status", "transfer_status", "node" };
            var selectedColumns = GetSelectedColumns(options.Columns, defaultColumns, allColumns.Keys);
            users = users
                .Where(u => MatchesPatternValues(pattern, selectedColumns, allColumns, u, u.Id, u.Email))
                .ToList();

            if (options.Limit.HasValue)
            {
                var totalCount = users.Count;
                users = users.Take(options.Limit.Value).ToList();
                if (totalCount > options.Limit.Value)
                {
                    Console.WriteLine($"Showing {options.Limit.Value} of {totalCount} users (limit applied)");
                }
            }

            OutputData<KeeperSecurity.Enterprise.EnterpriseUser>(options, users, selectedColumns, allColumns, UserHeaders);
        }

        private static void DisplayTeamsTable(
            IEnterpriseContext context,
            EnterpriseInfoOptions options,
            HashSet<long> nodeIds,
            string pattern)
        {
            var teams = context.EnterpriseData.Teams
                .Where(t => nodeIds.Contains(t.ParentNodeId))
                .OrderBy(t => t.Name)
                .ToList();

            var allColumns = new Dictionary<string, Func<EnterpriseTeam, object>>(StringComparer.OrdinalIgnoreCase)
            {
                { "team_uid", t => t.Uid },
                { "name", t => t.Name ?? "" },
                { "restricts", t => GetTeamRestrictions(t) },
                { "node", t => GetNodePath(context.EnterpriseData, t.ParentNodeId) },
                { "user_count", t => context.EnterpriseData.GetUsersForTeam(t.Uid)?.Length ?? 0 },
                { "users", t => GetTeamUserNames(context, t.Uid) },
                { "queued_user_count", t => context.QueuedTeamManagement.GetQueuedUsersForTeam(t.Uid)?.Count() ?? 0 },
                { "queued_users", t => GetTeamQueuedUserNames(context, t.Uid) },
                { "role_count", t => context.RoleManagement.GetRolesForTeam(t.Uid)?.Count() ?? 0 },
                { "roles", t => GetTeamRoleNames(context, t.Uid) },
            };

            var defaultColumns = new[] { "team_uid", "name", "restricts", "node", "user_count", "queued_user_count" };
            var selectedColumns = GetSelectedColumns(options.Columns, defaultColumns, allColumns.Keys);
            teams = teams
                .Where(t => MatchesPatternValues(pattern, selectedColumns, allColumns, t, t.Uid, t.Name))
                .ToList();

            if (options.Limit.HasValue)
            {
                var totalCount = teams.Count;
                teams = teams.Take(options.Limit.Value).ToList();
                if (totalCount > options.Limit.Value)
                {
                    Console.WriteLine($"Showing {options.Limit.Value} of {totalCount} teams (limit applied)");
                }
            }

            OutputData<KeeperSecurity.Enterprise.EnterpriseTeam>(options, teams, selectedColumns, allColumns, TeamHeaders);
        }

        private static void DisplayRolesTable(
            IEnterpriseContext context,
            EnterpriseInfoOptions options,
            HashSet<long> nodeIds,
            string pattern)
        {
            var roles = context.RoleManagement.Roles
                .Where(r => nodeIds.Contains(r.ParentNodeId))
                .OrderBy(r => r.DisplayName ?? "")
                .ToList();
            var managedNodeInfoByRole = new Lazy<Dictionary<long, RoleManagedNodeInfo[]>>(
                () => BuildRoleManagedNodeInfoByRole(context));

            var allColumns = new Dictionary<string, Func<EnterpriseRole, object>>(StringComparer.OrdinalIgnoreCase)
            {
                { "role_id", r => r.Id },
                { "name", r => r.DisplayName ?? "" },
                { "visible_below", r => r.VisibleBelow },
                { "default_role", r => r.NewUserInherit },
                { "admin", r => context.RoleManagement.GetRolePermissions(r.Id).Any() },
                { "node", r => GetNodePath(context.EnterpriseData, r.ParentNodeId) },
                { "user_count", r => context.RoleManagement.GetUsersForRole(r.Id)?.Count() ?? 0 },
                { "users", r => GetRoleUserNames(context, r.Id) },
                { "team_count", r => context.RoleManagement.GetTeamsForRole(r.Id)?.Count() ?? 0 },
                { "teams", r => GetRoleTeamNames(context, r.Id) },
                { "enforcements", r => FormatRoleEnforcements(context, r.Id, options.Format) },
                { "managed_nodes", r => FormatRoleManagedNodeNames(managedNodeInfoByRole.Value, r.Id, options.Format) },
                { "managed_nodes_permissions", r => FormatRoleManagedNodePermissions(managedNodeInfoByRole.Value, r.Id, options.Format) },
            };

            var defaultColumns = new[] { "role_id", "name", "default_role", "admin", "node", "user_count" };
            var selectedColumns = GetSelectedColumns(options.Columns, defaultColumns, allColumns.Keys);
            roles = roles
                .Where(r => MatchesPatternValues(pattern, selectedColumns, allColumns, r, r.Id, r.DisplayName))
                .ToList();

            if (options.Limit.HasValue)
            {
                var totalCount = roles.Count;
                roles = roles.Take(options.Limit.Value).ToList();
                if (totalCount > options.Limit.Value)
                {
                    Console.WriteLine($"Showing {options.Limit.Value} of {totalCount} roles (limit applied)");
                }
            }

            OutputData<KeeperSecurity.Enterprise.EnterpriseRole>(options, roles, selectedColumns, allColumns, RoleHeaders);
        }

        private static string[] GetSelectedColumns(string columnsOption, string[] defaultColumns, IEnumerable<string> allColumnKeys)
        {
            var requiredColumns = new HashSet<string>(defaultColumns.Take(2), StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(columnsOption))
            {
                return defaultColumns;
            }

            var allKeys = new HashSet<string>(allColumnKeys, StringComparer.OrdinalIgnoreCase);
            var requested = columnsOption.Split(',').Select(c => c.Trim()).ToArray();

            var invalidColumns = requested.Where(c => !allKeys.Contains(c)).ToArray();
            if (invalidColumns.Length > 0)
            {
                Console.WriteLine($"Invalid columns: {string.Join(", ", invalidColumns)}. Valid columns: {string.Join(", ", allKeys)}");
            }

            var validColumns = requested.Where(c => allKeys.Contains(c));
            return requiredColumns
                    .Concat(validColumns)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();
        }

        private static void OutputData<T>(EnterpriseInfoOptions options, List<T> data, string[] columns, Dictionary<string, Func<T, object>> columnGetters, Dictionary<string, string> headers)
        {
            var format = options.Format?.ToLowerInvariant() ?? "table";
            var headerRow = columns.Select(c => headers.TryGetValue(c, out var h) ? h : c).ToArray();
            
            var rows = data.Select(item => 
                columns.Select(c => columnGetters.TryGetValue(c, out var getter) ? getter(item) : "").ToArray()
            ).ToList();

            var jsonData = format == "json" 
                ? rows.Select((row, i) => columns.Zip(row, (col, val) => new { col, val }).ToDictionary(x => x.col, x => x.val)).ToList()
                : null;

            if (!string.IsNullOrEmpty(options.Output))
            {
                using var writer = new System.IO.StreamWriter(options.Output);
                WriteFormattedOutput(writer, format, headerRow, rows, jsonData);
                Console.WriteLine($"Output written to {options.Output}");
            }
            else
            {
                WriteFormattedOutput(Console.Out, format, headerRow, rows, jsonData);
            }
        }

        // Shared formatter used by enterprise sub-commands (table/csv/json).
        // Kept `internal` to avoid duplicating output formatting logic across command modules.
        internal static string FieldToTitle(string field)
        {
            var acronyms = new HashSet<string>(StringComparer.Ordinal) { "Id", "Uid", "Ip", "Url", "Scim", "2fa" };
            return string.Join(" ", (field ?? "").Split('_').Where(x => x.Length > 0).Select(x =>
            {
                var word = char.ToUpperInvariant(x[0]) + x.Substring(1).ToLowerInvariant();
                return acronyms.Contains(word) ? word.ToUpperInvariant() : word;
            }));
        }

        internal static string ReportOutputPath(string output, string format)
        {
            if (string.IsNullOrWhiteSpace(output) || format == "table") return null;
            if (Path.HasExtension(output)) return output;
            return output + (format == "csv" ? ".csv" : ".json");
        }

        internal static void WriteFormattedOutput(System.IO.TextWriter writer, string format, string[] headerRow, List<object[]> rows, List<Dictionary<string, object>> jsonData, bool rowNumber = true)
        {
            switch (format)
            {
                case "json":
                    var jsonBytes = KeeperSecurity.Utils.JsonUtils.DumpJson(jsonData, true);
                    writer.WriteLine(System.Text.Encoding.UTF8.GetString(jsonBytes));
                    break;

                case "csv":
                    writer.WriteLine(string.Join(",", headerRow.Select(EscapeCsvValue)));
                    foreach (var row in rows)
                    {
                        writer.WriteLine(string.Join(",", row.Select(EscapeCsvValue)));
                    }
                    break;

                default:
                    var tab = new Tabulate(headerRow.Length) { DumpRowNo = rowNumber };
                    tab.AddHeader(headerRow);
                    foreach (var row in rows)
                    {
                        tab.AddRow(row);
                    }
                    if (writer != Console.Out)
                    {
                        var originalOut = Console.Out;
                        Console.SetOut(writer);
                        tab.Dump();
                        Console.SetOut(originalOut);
                    }
                    else
                    {
                        tab.Dump();
                    }
                    break;
            }
        }

        private static string EscapeCsvValue(object val)
        {
            var s = val is IEnumerable<string> strings ? string.Join("\n", strings) : val?.ToString() ?? "";
            if (s.Contains(",") || s.Contains("\"") || s.Contains("\n") || s.Contains("\r"))
            {
                return "\"" + s.Replace("\"", "\"\"") + "\"";
            }
            return s;
        }

        private static int _enterpriseInfoRegexWarningReported;

        private static void WarnIfRegexLikeEnterpriseInfoPattern(string pattern)
        {
            if (string.IsNullOrEmpty(pattern)
                || pattern.IndexOfAny(new[] { '\\', '.', '^', '$', '*', '+', '?', '(', ')', '[', ']', '{', '}', '|' }) < 0
                || System.Threading.Interlocked.Exchange(ref _enterpriseInfoRegexWarningReported, 1) != 0)
            {
                return;
            }

            Console.Error.WriteLine("Warning: enterprise-info patterns are literal, case-insensitive substrings; regular expressions are not supported.");
        }

        private static bool MatchesPattern(string value, string pattern)
        {
            if (string.IsNullOrEmpty(pattern)) return true;
            if (string.IsNullOrEmpty(value)) return false;
            return value.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool MatchesPatternValues<T>(
            string pattern,
            IEnumerable<string> selectedColumns,
            IDictionary<string, Func<T, object>> columnGetters,
            T item,
            params object[] baseValues)
        {
            if (string.IsNullOrEmpty(pattern)) return true;

            if (baseValues.Any(value => ValueMatchesPattern(value, pattern)))
            {
                return true;
            }

            foreach (var column in selectedColumns)
            {
                if (columnGetters.TryGetValue(column, out var getter)
                    && ValueMatchesPattern(getter(item), pattern))
                {
                    return true;
                }
            }

            return false;
        }

        private const int MaxEnterpriseInfoPatternDepth = 10;

        private static bool ValueMatchesPattern(object value, string pattern, int depth = 0)
        {
            if (value == null || depth > MaxEnterpriseInfoPatternDepth) return false;

            if (value is string text)
            {
                return MatchesPattern(text, pattern);
            }

            if (value is IDictionary dictionary)
            {
                foreach (DictionaryEntry entry in dictionary)
                {
                    if (ValueMatchesPattern(entry.Key, pattern, depth + 1)
                        || ValueMatchesPattern(entry.Value, pattern, depth + 1))
                    {
                        return true;
                    }
                }

                return false;
            }

            if (value is IEnumerable values)
            {
                foreach (var item in values)
                {
                    if (ValueMatchesPattern(item, pattern, depth + 1))
                    {
                        return true;
                    }
                }

                return false;
            }

            return MatchesPattern(Convert.ToString(value, CultureInfo.InvariantCulture), pattern);
        }

        internal static string GetNodePath(EnterpriseData enterpriseData, long nodeId)
        {
            if (nodeId == 0) return "";
            
            var path = new List<string>();
            var currentId = nodeId;
            
            while (currentId != 0 && enterpriseData.TryGetNode(currentId, out var node))
            {
                path.Add(node.DisplayName ?? "");
                currentId = node.ParentNodeId;
            }
            
            path.Reverse();
            return string.Join("\\", path);
        }

        private static string JoinNames<T>(IEnumerable<T> items, Func<T, string> nameSelector)
        {
            var names = items
                .Select(nameSelector)
                .Where(n => !string.IsNullOrEmpty(n))
                .OrderBy(n => n);
            return string.Join(", ", names);
        }

        private static string GetNodeUserNames(IEnterpriseContext context, long nodeId)
        {
            return JoinNames(
                context.EnterpriseData.Users.Where(u => u.ParentNodeId == nodeId),
                u => u.Email);
        }

        private static string GetNodeTeamNames(IEnterpriseContext context, long nodeId)
        {
            return JoinNames(
                context.EnterpriseData.Teams.Where(t => t.ParentNodeId == nodeId),
                t => t.Name);
        }

        private static string GetNodeRoleNames(IEnterpriseContext context, long nodeId)
        {
            return JoinNames(
                context.RoleManagement.Roles.Where(r => r.ParentNodeId == nodeId),
                r => r.DisplayName);
        }

        private static string GetUserTeamNames(IEnterpriseContext context, long userId)
        {
            var teamUids = context.EnterpriseData.GetTeamsForUser(userId) ?? Array.Empty<string>();
            return JoinNames(teamUids, uid => 
                context.EnterpriseData.TryGetTeam(uid, out var team) ? team.Name : null);
        }

        private static string GetUserRoleNames(IEnterpriseContext context, long userId)
        {
            var roleIds = context.RoleManagement.GetRolesForUser(userId) ?? Enumerable.Empty<long>();
            return JoinNames(roleIds, id => 
                context.RoleManagement.TryGetRole(id, out var role) ? role.DisplayName : null);
        }

        private static string[] GetUserTeamIds(IEnterpriseContext context, long userId)
        {
            return (context.EnterpriseData.GetTeamsForUser(userId) ?? Array.Empty<string>())
                .OrderBy(uid => uid)
                .ToArray();
        }

        private static string[] GetUserRoleIds(IEnterpriseContext context, long userId)
        {
            return (context.RoleManagement.GetRolesForUser(userId) ?? Enumerable.Empty<long>())
                .OrderBy(id => id)
                .Select(id => id.ToString())
                .ToArray();
        }

        private static object FormatVerboseIds(string[] ids, EnterpriseInfoOptions options)
        {
            return string.Equals(options.Format, "json", StringComparison.OrdinalIgnoreCase)
                ? ids
                : string.Join(", ", ids);
        }

        private static IEnumerable<EnterpriseQueuedTeam> GetQueuedTeamsForUser(IEnterpriseContext context, long userId)
        {
            return context.QueuedTeamManagement.QueuedTeams
                .Where(qt => context.QueuedTeamManagement.GetQueuedUsersForTeam(qt.Uid)?.Contains(userId) == true);
        }

        private static string GetUserQueuedTeamNames(IEnterpriseContext context, long userId)
        {
            return JoinNames(GetQueuedTeamsForUser(context, userId), qt => qt.Name);
        }

        private static string GetTeamRestrictions(EnterpriseTeam team)
        {
            var restrictions = new List<string>(3);
            if (team.RestrictView) restrictions.Add("RestrictView");
            if (team.RestrictEdit) restrictions.Add("RestrictEdit");
            if (team.RestrictSharing) restrictions.Add("RestrictSharing");
            return string.Join(", ", restrictions);
        }

        private static string GetTeamUserNames(IEnterpriseContext context, string teamUid)
        {
            var userIds = context.EnterpriseData.GetUsersForTeam(teamUid) ?? Array.Empty<long>();
            return JoinNames(userIds, id => 
                context.EnterpriseData.TryGetUserById(id, out var user) ? user.Email : null);
        }

        private static string GetTeamQueuedUserNames(IEnterpriseContext context, string teamUid)
        {
            var userIds = context.QueuedTeamManagement.GetQueuedUsersForTeam(teamUid) ?? Enumerable.Empty<long>();
            return JoinNames(userIds, id => 
                context.EnterpriseData.TryGetUserById(id, out var user) ? user.Email : null);
        }

        private static string GetTeamRoleNames(IEnterpriseContext context, string teamUid)
        {
            var roleIds = context.RoleManagement.GetRolesForTeam(teamUid) ?? Enumerable.Empty<long>();
            return JoinNames(roleIds, id => 
                context.RoleManagement.TryGetRole(id, out var role) ? role.DisplayName : null);
        }

        private static string GetRoleUserNames(IEnterpriseContext context, long roleId)
        {
            var userIds = context.RoleManagement.GetUsersForRole(roleId) ?? Enumerable.Empty<long>();
            return JoinNames(userIds, id => 
                context.EnterpriseData.TryGetUserById(id, out var user) ? user.Email : null);
        }

        private static string GetRoleTeamNames(IEnterpriseContext context, long roleId)
        {
            var teamUids = context.RoleManagement.GetTeamsForRole(roleId) ?? Enumerable.Empty<string>();
            return JoinNames(teamUids, uid => 
                context.EnterpriseData.TryGetTeam(uid, out var team) ? team.Name : null);
        }

        private static object FormatRoleEnforcements(IEnterpriseContext context, long roleId, string format)
        {
            var enforcementItems = (context.RoleManagement.GetEnforcementsForRole(roleId)
                    ?? Enumerable.Empty<RoleEnforcement>())
                .Where(x => x != null && !string.IsNullOrWhiteSpace(x.EnforcementType))
                .OrderBy(x => x.EnforcementType, StringComparer.Ordinal)
                .ToArray();

            if (string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
            {
                return enforcementItems.ToDictionary(
                    x => x.EnforcementType,
                    x => (object)(x.Value ?? string.Empty),
                    StringComparer.Ordinal);
            }

            return string.Join(", ", enforcementItems.Select(x => x.EnforcementType));
        }

        private sealed class RoleManagedNodeInfo
        {
            public long NodeId { get; }
            public string NodeName { get; }
            public string[] Permissions { get; }
            public bool Cascade { get; }

            public RoleManagedNodeInfo(long nodeId, string nodeName, string[] permissions, bool cascade)
            {
                NodeId = nodeId;
                NodeName = nodeName;
                Permissions = permissions ?? Array.Empty<string>();
                Cascade = cascade;
            }
        }

        private static Dictionary<long, RoleManagedNodeInfo[]> BuildRoleManagedNodeInfoByRole(IEnterpriseContext context)
        {
            var result = new Dictionary<long, List<RoleManagedNodeInfo>>();
            var managedNodes = context.RoleManagement.GetManagedNodes();
            if (managedNodes == null)
            {
                return new Dictionary<long, RoleManagedNodeInfo[]>();
            }

            foreach (var managedNode in managedNodes)
            {
                if (managedNode == null) continue;

                var nodeName = context.EnterpriseData.TryGetNode(managedNode.ManagedNodeId, out var node)
                    ? node.DisplayName
                    : null;
                if (string.IsNullOrWhiteSpace(nodeName))
                {
                    nodeName = managedNode.ManagedNodeId.ToString(CultureInfo.InvariantCulture);
                }

                var permissions = (context.RoleManagement.GetPrivilegesForRoleAndNode(
                        managedNode.RoleId, managedNode.ManagedNodeId) ?? Enumerable.Empty<RolePrivilege>())
                    .Where(x => x != null && !string.IsNullOrWhiteSpace(x.PrivilegeType))
                    .Select(x => x.PrivilegeType.ToLowerInvariant())
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(x => x, StringComparer.Ordinal)
                    .ToArray();

                if (!result.TryGetValue(managedNode.RoleId, out var roleManagedNodes))
                {
                    roleManagedNodes = new List<RoleManagedNodeInfo>();
                    result.Add(managedNode.RoleId, roleManagedNodes);
                }

                roleManagedNodes.Add(new RoleManagedNodeInfo(
                    managedNode.ManagedNodeId, nodeName, permissions, managedNode.CascadeNodeManagement));
            }

            return result.ToDictionary(
                x => x.Key,
                x => x.Value.OrderBy(y => y.NodeId).ToArray());
        }

        private static object FormatRoleManagedNodeNames(
            Dictionary<long, RoleManagedNodeInfo[]> managedNodeInfoByRole,
            long roleId,
            string format)
        {
            var managedNodeNames = managedNodeInfoByRole.TryGetValue(roleId, out var infos)
                ? infos.Select(x => x.NodeName).ToArray()
                : Array.Empty<string>();

            return string.Equals(format, "json", StringComparison.OrdinalIgnoreCase)
                ? managedNodeNames
                : string.Join(", ", managedNodeNames);
        }

        private static object FormatRoleManagedNodePermissions(
            Dictionary<long, RoleManagedNodeInfo[]> managedNodeInfoByRole,
            long roleId,
            string format)
        {
            var managedNodes = managedNodeInfoByRole.TryGetValue(roleId, out var infos)
                ? infos.Select(x => new Dictionary<string, object>
                {
                    { "node", x.NodeName },
                    { "permissions", x.Permissions ?? Array.Empty<string>() },
                    { "cascade", x.Cascade },
                }).ToArray()
                : Array.Empty<Dictionary<string, object>>();

            if (string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
            {
                return managedNodes;
            }

            return string.Join("; ", infos?.Select(x =>
                $"{x.NodeName} [{string.Join(", ", x.Permissions ?? Array.Empty<string>())}] (cascade: {x.Cascade})")
                ?? Enumerable.Empty<string>());
        }

        private static readonly Dictionary<string, string> NodeHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "node_id", "Node ID" }, { "name", "Name" }, { "parent_node", "Parent Node" }, { "parent_node_id", "Parent Node ID" },{ "user_count", "User Count" },
            { "users", "Users" }, { "team_count", "Team Count" }, { "teams", "Teams" }, { "role_count", "Role Count" }, { "roles", "Roles" }, { "isolated", "Isolated" },
        };

        private static readonly Dictionary<string, string> UserHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "user_id", "User ID" }, { "email", "Email" }, { "name", "Name" },
            { "status", "Status" }, { "transfer_status", "Transfer Status" }, { "node", "Node" },
            { "role_count", "Role Count" }, { "roles", "Roles" },
            { "team_count", "Team Count" }, { "teams", "Teams" },
            { "queued_team_count", "Queued Team Count" }, { "queued_teams", "Queued Teams" },
            { "alias", "Alias" }, { "2fa_enabled", "2FA Enabled" },
        };

        private static readonly Dictionary<string, string> TeamHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "team_uid", "Team UID" }, { "name", "Name" }, { "restricts", "Restricts" }, { "node", "Node" },
            { "user_count", "User Count" }, { "users", "Users" },
            { "queued_user_count", "Queued User Count" }, { "queued_users", "Queued Users" },
            { "role_count", "Role Count" }, { "roles", "Roles" },
        };

        private static readonly Dictionary<string, string> RoleHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "role_id", "Role ID" }, { "name", "Name" }, 
            { "visible_below", "Visible Below" }, { "default_role", "Default Role" }, { "admin", "Admin" }, { "node", "Node" },
            { "user_count", "User Count" }, { "users", "Users" },
            { "team_count", "Team Count" }, { "teams", "Teams" },
            { "enforcements", "Enforcements" }, { "managed_nodes", "Managed Nodes" },
            { "managed_nodes_permissions", "Managed Node Permissions" },
        };
    }

    internal class McEnterpriseContext : StateCommands, IEnterpriseContext, IPamContext
    {
        IAuthentication IPamContext.Auth => Enterprise?.Auth;
        KeeperSecurity.Vault.VaultOnline IPamContext.Vault => null;

        public EnterpriseLoader Enterprise { get; }
        public EnterpriseData EnterpriseData { get; }
        public DeviceApprovalData DeviceApproval { get; }
        public RoleData RoleManagement { get; }
        public QueuedTeamDataManagement QueuedTeamManagement { get; }
        public UserAliasData UserAliasData { get; }

        public McEnterpriseContext(ManagedCompanyAuth auth)
        {
            if (auth.AuthContext.IsEnterpriseAdmin)
            {
                DeviceApproval = new DeviceApprovalData();
                EnterpriseData = new EnterpriseData();
                RoleManagement = new RoleData { AuthorizationData = EnterpriseData };
                QueuedTeamManagement = new QueuedTeamDataManagement();
                UserAliasData = new UserAliasData();

                Enterprise = new EnterpriseLoader(auth, new EnterpriseDataPlugin[] { EnterpriseData, RoleManagement, DeviceApproval, QueuedTeamManagement, UserAliasData });

                Commands.Add("switch-to-msp",
                    new Cli.SimpleCommand
                    {
                        Order = 70,
                        Description = "Switch context back to MSP",
                        Action = _ =>
                        {
                            if (BackStateCommands != null)
                                NextStateCommands = BackStateCommands;
                            return Task.CompletedTask;
                        },
                    });
                Aliases["msp"] = "switch-to-msp";

                Task.Run(async () =>
                {
                    try
                    {
                        await Enterprise.LoadKeys(auth.TreeKey);
                        await Enterprise.Load();
                        this.AppendEnterpriseCommands(this);
                    }
                    catch (Exception e)
                    {
                        Debug.WriteLine(e);
                    }
                });
            }
        }

        public bool AutoApproveAdminRequests { get; set; }
        public EcPrivateKey EnterprisePrivateKey { get; set; }
        public Dictionary<long, byte[]> UserDataKeys { get; } = new Dictionary<long, byte[]>();
        public IDictionary<string, AuditEventType> AuditEvents { get; set; }

        public override string GetPrompt()
        {
            return "Managed Company";
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                this.ReleaseEnterprisePlugins();
            }

            base.Dispose(disposing);
        }
    }

    public partial class ConnectedContext : IEnterpriseContext, IPamContext
    {
        IAuthentication IPamContext.Auth => _auth;
        KeeperSecurity.Vault.VaultOnline IPamContext.Vault => _vaultContext?.Vault;

        public EnterpriseLoader Enterprise { get; private set; }
        public EnterpriseData EnterpriseData { get; private set; }
        public RoleData RoleManagement { get; private set; }
        public QueuedTeamDataManagement QueuedTeamManagement { get; private set; }
        public UserAliasData UserAliasData { get; internal set; }

        public DeviceApprovalData DeviceApproval { get; private set; }
        public bool AutoApproveAdminRequests { get; set; }
        public Dictionary<long, byte[]> UserDataKeys { get; } = new Dictionary<long, byte[]>();


        public EcPrivateKey EnterprisePrivateKey { get; set; }
        public IDictionary<string, AuditEventType> AuditEvents { get; set; }

        private ManagedCompanyData _managedCompanies;

        private void CheckIfEnterpriseAdmin()
        {
            if (_auth.AuthContext.IsEnterpriseAdmin)
            {
                EnterpriseData = new EnterpriseData();
                RoleManagement = new RoleData { AuthorizationData = EnterpriseData };
                DeviceApproval = new DeviceApprovalData();
                _managedCompanies = new ManagedCompanyData();
                QueuedTeamManagement = new QueuedTeamDataManagement();
                UserAliasData = new UserAliasData();

                Enterprise = new EnterpriseLoader(_auth, new EnterpriseDataPlugin[] { EnterpriseData, RoleManagement, DeviceApproval, _managedCompanies, QueuedTeamManagement, UserAliasData });

                _auth.PushNotifications?.RegisterCallback(EnterpriseNotificationCallback);
                Task.Run(async () =>
                {
                    try
                    {
                        await Enterprise.Load();

                        this.AppendEnterpriseCommands(this);

                        if (!string.IsNullOrEmpty(EnterpriseData.EnterpriseLicense?.LicenseStatus) && EnterpriseData.EnterpriseLicense.LicenseStatus.StartsWith("msp"))
                        {
                            Commands.Add("msp-info",
                                new Cli.SimpleCommand
                                {
                                    Order = 72,
                                    Description = "Display MSP details",
                                    Action = ListManagedCompanies,
                                });
                            Commands.Add("msp-down",
                                new Cli.SimpleCommand
                                {
                                    Order = 73,
                                    Description = "Refresh local MSP data from server",
                                    Action = async _ => { await Enterprise.Load(); },
                                });
                            Commands.Add("msp-add",
                                new ParseableCommand<ManagedCompanyCreateOptions>
                                {
                                    Order = 74,
                                    Description = "Create managed company",
                                    Action = CreateManagedCompany,
                                });
                            Commands.Add("msp-update",
                                new ParseableCommand<ManagedCompanyUpdateOptions>
                                {
                                    Order = 75,
                                    Description = "Modify managed company licenses",
                                    Action = UpdateManagedCompany,
                                });
                            Commands.Add("msp-remove",
                                new ParseableCommand<ManagedCompanyRemoveOptions>
                                {
                                    Order = 76,
                                    Description = "Remove managed company",
                                    Action = RemoveManagedCompany,
                                });
                            Commands.Add("msp-legacy-report", new ParseableCommand<MspLegacyReportOptions> { Order = 77, Description = "Generate MSP legacy billing report", Action = MspLegacyReport });
                            Commands.Add("msp-convert-node", new ParseableCommand<MspConvertNodeOptions> { Order = 78, Description = "Convert an MSP node subtree to a managed company", Action = MspConvertNode });
                            Commands.Add("switch-to-mc",
                                new ParseableCommand<ManagedCompanyLoginOptions>
                                {
                                    Order = 79,
                                    Description = "Switch context to managed company",
                                    Action = LoginToManagedCompany,
                                });
                            Aliases["mi"] = "msp-info";
                            Aliases["md"] = "msp-down";
                            Aliases["ma"] = "msp-add";
                            Aliases["mrm"] = "msp-remove";
                            Aliases["mu"] = "msp-update";
                            Aliases["mlr"] = "msp-legacy-report";
                            Aliases["mc-list"] = "msp-info";
                            Aliases["mc-create"] = "msp-add";
                            Aliases["mc-update"] = "msp-update";
                            Aliases["mc-delete"] = "msp-remove";
                            Aliases["mc-login"] = "switch-to-mc";
                        }
                    }
                    catch (Exception e)
                    {
                        Debug.WriteLine(e);
                    }
                });
            }
        }

        private bool EnterpriseNotificationCallback(NotificationEvent evt)
        {
            if (evt.Event == "request_device_admin_approval")
            {
                if (AutoApproveAdminRequests)
                {
                    Task.Run(async () =>
                    {
                        await Enterprise.Load();
                        if (!EnterpriseData.TryGetUserByEmail(evt.Email, out var user)) return;

                        var devices = DeviceApproval.DeviceApprovalRequests
                            .Where(x => x.EnterpriseUserId == user.Id)
                            .ToArray();
                        await this.ApproveAdminDeviceRequests(devices);
                        Console.WriteLine($"Auto approved {evt.Email} at IP Address {evt.IPAddress}.");
                    });
                }
                else
                {
                    Console.WriteLine($"\n{evt.Email} requested Device Approval\nIP Address: {evt.IPAddress}\nDevice Name: {evt.DeviceName}");
                }
            }

            return false;
        }

        private async Task LoginToManagedCompany(ManagedCompanyLoginOptions options)
        {
            var mc = _managedCompanies.ManagedCompanies.FirstOrDefault(x => x.EnterpriseId == options.CompanyId);
            var mcName = mc?.EnterpriseName ?? $"ID {options.CompanyId}";
            var mcAuth = new ManagedCompanyAuth();
            await mcAuth.LoginToManagedCompany(Enterprise, options.CompanyId);
            var mcContext = new McEnterpriseContext(mcAuth);
            mcContext.BackStateCommands = this;
            NextStateCommands = mcContext;
            Console.WriteLine($"Switched to Managed Company \"{mcName}\" (ID: {options.CompanyId}).");
        }

        private Task ListManagedCompanies(string _)
        {
            var tab = new Tabulate(9);
            tab.AddHeader("Company Name", "Company ID", "Node", "Plan", "Storage", "Addons", "Seats Allowed", "Seats Used", "Paused");
            foreach (var mc in _managedCompanies.ManagedCompanies)
            {
                string nodeName = "";
                if (EnterpriseData.TryGetNode(mc.ParentNodeId, out var node))
                {
                    if (node.ParentNodeId > 0)
                    {
                        nodeName = node.DisplayName;
                    }
                    else
                    {
                        nodeName = EnterpriseData.Enterprise.EnterpriseName;
                    }
                }
                var plan = ManagedCompanyConstants.MspProducts.FirstOrDefault(x => x.ProductCode == mc.ProductId);
                var filePlan = ManagedCompanyConstants.MspFilePlans.FirstOrDefault(x => x.FilePlanCode == mc.FilePlanType);
                var addons = mc.AddOns.Select(x =>
                {
                    var addon = ManagedCompanyConstants.MspAddons.FirstOrDefault(y => x.Name == y.AddonCode);
                    return addon?.AddonName ?? x.Name;
                }).ToArray();
                tab.AddRow(mc.EnterpriseName, mc.EnterpriseId, nodeName, plan?.ProductName ?? mc.ProductId, filePlan?.FilePlanName ?? mc.FilePlanType,
                    addons, mc.NumberOfSeats < 2000000 ? mc.NumberOfSeats : (object)"Unlimited", mc.NumberOfUsers, mc.IsExpired ? "Yes" : "");
            }
            tab.Sort(0);
            tab.DumpRowNo = true;
            tab.SetColumnRightAlign(6, true);
            tab.SetColumnRightAlign(7, true);
            tab.Dump();
            return Task.CompletedTask;
        }


        private void PopulateMspCommonOptions(ManagedCompanyCommonOptions arguments, ManagedCompanyOptions options)
        {
            if (!string.IsNullOrEmpty(arguments.Node))
            {
                var n = EnterpriseData.ResolveNodeName(arguments.Node);
                options.NodeId = n.Id;
            }

            if (!string.IsNullOrEmpty(arguments.Product))
            {
                var plan = ManagedCompanyConstants.MspProducts.FirstOrDefault(x => string.Equals(arguments.Product, x.ProductCode, StringComparison.InvariantCultureIgnoreCase));
                if (plan == null)
                {
                    throw new Exception($"Invalid license plan: {arguments.Product}. Supported plans are {string.Join(", ", ManagedCompanyConstants.MspProducts.Select(x => x.ProductCode))}");
                }
                options.ProductId = plan.ProductCode;
            }

            if (arguments.Seats != null)
            {
                options.NumberOfSeats = arguments.Seats.Value >= 0 ? arguments.Seats.Value : -1;
            }

            if (!string.IsNullOrEmpty(arguments.Storage))
            {
                var filePlan = ManagedCompanyConstants.MspFilePlans.FirstOrDefault(x =>
                string.Equals(arguments.Storage, x.FilePlanName, StringComparison.InvariantCultureIgnoreCase) ||
                string.Equals(arguments.Storage, x.FilePlanCode, StringComparison.InvariantCultureIgnoreCase));

                if (filePlan == null)
                {
                    throw new Exception($"Invalid storage plan: {arguments.Storage}. Supported plans are {string.Join(", ", ManagedCompanyConstants.MspProducts.Select(x => x.ProductName))}");
                }
                options.FilePlanType = filePlan.FilePlanCode;
            }

            if (!string.IsNullOrEmpty(arguments.Addons))
            {
                var addonList = new List<ManagedCompanyAddonOptions>();
                foreach (var aon in arguments.Addons.Split(','))
                {
                    string addonName = aon.Trim();
                    if (string.IsNullOrEmpty(addonName))
                    {
                        continue;
                    }
                    int addonSeats = 0;
                    var pos = addonName.IndexOf(':');
                    if (pos > 0)
                    {
                        var seats = addonName.Substring(pos + 1);
                        addonName = addonName.Substring(0, pos);
                        if (!int.TryParse(seats, out addonSeats))
                        {
                            throw new Exception($"Invalid number of seats \"{seats}\" for addon \"{addonName}\"");
                        }
                    }
                    var addon = ManagedCompanyConstants.MspAddons.FirstOrDefault(x => string.Equals(x.AddonCode, addonName, StringComparison.InvariantCultureIgnoreCase));
                    if (addon == null)
                    {
                        throw new Exception($"Invalid addon {addonName}. Supported addons are {string.Join(", ", ManagedCompanyConstants.MspAddons.Select(x => x.AddonCode))}");
                    }
                    addonList.Add(new ManagedCompanyAddonOptions
                    {
                        Addon = addon.AddonCode,
                        NumberOfSeats = addonSeats > 0 ? addonSeats : (int?) null
                    });
                }
                options.Addons = addonList.ToArray();
            }
        }

        private async Task CreateManagedCompany(ManagedCompanyCreateOptions arguments)
        {
            var mcOptions = new ManagedCompanyOptions
            {
                NodeId = EnterpriseData.RootNode.Id,
                Name = arguments.Name,
            };

            PopulateMspCommonOptions(arguments, mcOptions);

            if (string.IsNullOrEmpty(mcOptions.ProductId))
            {
                throw new Exception($"License plan is required.");
            }

            if (mcOptions.NumberOfSeats == null)
            {
                mcOptions.NumberOfSeats = 0;
            }

            var mc = await _managedCompanies.CreateManagedCompany(mcOptions);
            Console.WriteLine($"Managed Company \"{mc.EnterpriseName}\", ID:{mc.EnterpriseId} has been created.");
        }


        private async Task UpdateManagedCompany(ManagedCompanyUpdateOptions arguments)
        {
            int companyId = -1;
            int.TryParse(arguments.Company, out companyId);

            var mc = _managedCompanies.ManagedCompanies.FirstOrDefault(x =>
            {
                if (companyId > 0)
                {
                    if (companyId == x.EnterpriseId)
                    {
                        return true;
                    }
                }

                return string.Equals(x.EnterpriseName, arguments.Company, StringComparison.InvariantCultureIgnoreCase);
            });

            if (mc == null)
            {
                Console.WriteLine($"Managed company {arguments.Company} not found.");
            }

            var mcOptions = new ManagedCompanyOptions
            {
                ProductId = mc.ProductId,
                NumberOfSeats = mc.NumberOfSeats
            };
            PopulateMspCommonOptions(arguments, mcOptions);

            if (!string.IsNullOrEmpty(arguments.Name))
            {
                mcOptions.Name = arguments.Name;
            }

            var mc1 = await _managedCompanies.UpdateManagedCompany(mc.EnterpriseId, mcOptions);

            Console.WriteLine($"Managed Company \"{mc1.EnterpriseName}\", ID:{mc1.EnterpriseId} has been updated.");
        }

        private async Task RemoveManagedCompany(ManagedCompanyRemoveOptions options)
        {
            int companyId = -1;
            int.TryParse(options.Company, out companyId);

            var mc = _managedCompanies.ManagedCompanies.FirstOrDefault(x =>
            {
                if (companyId > 0)
                {
                    if (companyId == x.EnterpriseId)
                    {
                        return true;
                    }
                }

                return string.Equals(x.EnterpriseName, options.Company, StringComparison.InvariantCultureIgnoreCase);
            });

            if (mc != null)
            {
                await _managedCompanies.RemoveManagedCompany(mc.EnterpriseId);
                Console.WriteLine($"Managed Company \"{mc.EnterpriseName}\", ID:{mc.EnterpriseId} has been removed.");
            }
            else
            {
                Console.WriteLine($"Managed company {options.Company} not found.");
            }
        }

        private async Task MspLegacyReport(MspLegacyReportOptions options)
        {
            var format = (options.Format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Invalid report format. Supported formats are table, csv, json.", nameof(options.Format));
            if (format == "table" && !string.IsNullOrWhiteSpace(options.Output))
                throw new ArgumentException("--output is supported only with csv or json format.", nameof(options.Output));

            var range = (options.Range ?? "last_30_days").ToLowerInvariant();
            var validRanges = new HashSet<string>(StringComparer.Ordinal)
            {
                "today", "yesterday", "last_7_days", "last_30_days", "month_to_date", "last_month", "year_to_date", "last_year"
            };
            if (!validRanges.Contains(range))
                throw new ArgumentException($"Invalid report range: {options.Range}.", nameof(options.Range));
            if ((options.From.HasValue || options.To.HasValue) && range != "last_30_days")
                throw new ArgumentException("Custom --from or --to dates cannot be combined with a named --range.");
            var now = DateTimeOffset.Now;
            var to = options.To ?? now;
            var from = options.From ?? range switch
            {
                "today" => new DateTimeOffset(to.Year, to.Month, to.Day, 0, 0, 0, to.Offset),
                "yesterday" => new DateTimeOffset(to.Year, to.Month, to.Day, 0, 0, 0, to.Offset).AddDays(-1),
                "last_7_days" => to.AddDays(-7),
                "month_to_date" => new DateTimeOffset(to.Year, to.Month, 1, 0, 0, 0, to.Offset),
                "last_month" => new DateTimeOffset(to.Year, to.Month, 1, 0, 0, 0, to.Offset).AddMonths(-1),
                "year_to_date" => new DateTimeOffset(to.Year, 1, 1, 0, 0, 0, to.Offset),
                "last_year" => new DateTimeOffset(to.Year - 1, 1, 1, 0, 0, 0, to.Offset),
                "last_30_days" => to.AddDays(-30),
                _ => throw new ArgumentException($"Invalid report range: {options.Range}.", nameof(options.Range)),
            };
            if (!options.To.HasValue && range == "yesterday") to = new DateTimeOffset(now.Year, now.Month, now.Day, 0, 0, 0, now.Offset).AddTicks(-1);
            if (!options.To.HasValue && range == "last_month") to = from.AddMonths(1).AddTicks(-1);
            if (!options.To.HasValue && range == "last_year") to = from.AddYears(1).AddTicks(-1);
            if (from > to) throw new ArgumentException("The report start date must not be after the end date.");
            var entries = await _managedCompanies.GetMspLegacyReport(from.ToUnixTimeMilliseconds(), to.ToUnixTimeMilliseconds());
            if (format == "json")
            {
                var json = System.Text.Encoding.UTF8.GetString(JsonUtils.DumpJson(entries.Select(entry => new Dictionary<string, object>
                {
                    ["id"] = entry.Id, ["time"] = entry.Date, ["company_id"] = entry.EnterpriseId,
                    ["company_name"] = entry.EnterpriseName, ["status"] = entry.Status,
                    ["number_of_allocations"] = entry.NewNumberOfSeats, ["plan"] = entry.NewProductType,
                    ["transaction_notes"] = entry.Note, ["price_estimate"] = entry.Price,
                }).ToArray(), true));
                if (!string.IsNullOrWhiteSpace(options.Output)) File.WriteAllText(options.Output, json, System.Text.Encoding.UTF8);
                else Console.WriteLine(json);
                return;
            }
            string EscapeCsv(object value)
            {
                var text = value?.ToString() ?? string.Empty;
                if (value is string && text.Length > 0 && "=+-@\t\r".IndexOf(text[0]) >= 0)
                    text = "'" + text;
                return text.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0 ? $"\"{text.Replace("\"", "\"\"")}\"" : text;
            }
            var headers = new[] { "ID", "Time", "Company ID", "Company Name", "Status", "Number Of Allocations", "Plan", "Transaction Notes", "Price Estimate" };
            if (format == "csv")
            {
                var lines = new List<string> { string.Join(",", headers.Select(EscapeCsv)) };
                lines.AddRange(entries.Select(entry => string.Join(",", new object[] { entry.Id, entry.Date, entry.EnterpriseId, entry.EnterpriseName, entry.Status, entry.NewNumberOfSeats, entry.NewProductType, entry.Note, entry.Price }.Select(EscapeCsv))));
                var csv = string.Join(Environment.NewLine, lines);
                if (!string.IsNullOrWhiteSpace(options.Output)) File.WriteAllText(options.Output, csv, System.Text.Encoding.UTF8);
                else Console.WriteLine(csv);
                return;
            }
            var table = new Tabulate(9); table.AddHeader("ID", "Time", "Company ID", "Company Name", "Status", "Number Of Allocations", "Plan", "Transaction Notes", "Price Estimate");
            foreach (var entry in entries) table.AddRow(entry.Id, entry.Date, entry.EnterpriseId, entry.EnterpriseName, entry.Status, entry.NewNumberOfSeats, entry.NewProductType, entry.Note, entry.Price);
            table.Dump();
        }

        private async Task MspConvertNode(MspConvertNodeOptions options)
        {
            var node = EnterpriseData.ResolveNodeName(options.Node);
            if (!options.Force)
            {
                Console.Write($"Convert node subtree \"{node.DisplayName}\" to a new managed company? This operation cannot be undone. (yes/No) ");
                var answer = (await Program.GetInputManager().ReadLine())?.Trim();
                if (!string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase) && !string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase))
                {
                    Console.WriteLine("Conversion cancelled.");
                    return;
                }
            }
            var company = await _managedCompanies.ConvertNodeToManagedCompany(EnterpriseData, RoleManagement, QueuedTeamManagement, node.Id, options.Seats, options.Plan);
            Console.WriteLine($"Node \"{node.DisplayName}\" was converted to managed company id={company.EnterpriseId}");
        }
    }

    class EnterpriseGenericOptions
    {
        [Option('f', "force", Required = false, Default = false, HelpText = "force reload enterprise data")]
        public bool Force { get; set; }
    }


    class EnterpriseNodeOptions : EnterpriseGenericOptions
    {
        [Value(0, Required = false, HelpText = "enterprise-node command: \"--command=[tree, add, update, delete, wipe-out, set-custom-invitation, get-custom-invitation, upload-custom-logo]\" <Node name or ID>")]
        public string Node { get; set; }

        [Option("command", Required = false, HelpText = "[tree, add, update, delete, wipe-out, set-custom-invitation, get-custom-invitation, upload-custom-logo]")]
        public string Command { get; set; }

        [Option("parent", Required = false, HelpText = "parent node name or ID")]
        public string Parent { get; set; }

        [Option("name", Required = false, HelpText = "new node display name")]
        public string Name { get; set; }

        [Option('v', "verbose", Required = false, HelpText = "verbose output")]
        public bool Verbose { get; set; }

        [Option("toggle-isolated", Required = false, HelpText = "toggle node isolation flag")]
        public bool RestrictVisibility { get; set; }

        [Option("json-file-path", Required = false, HelpText = "Path to JSON file containing invitation template")]
        public string JsonFilePath { get; set; }

        [Option("logo-type", Required = false, HelpText = "Custom logo type")]
        public string LogoType { get; set; }

        [Option("logo-path", Required = false, HelpText = "Custom logo path")]
        public string LogoPath { get; set; }
    }

    class EnterpriseUserOptions : EnterpriseGenericOptions
    {
        [Option("team", Required = false, HelpText = "team name or UID. \"team-add\", \"team-remove\", \"team-user-update\"")]
        public string Team { get; set; }

        [Option("alias", Required = false, HelpText = "user alias. \"alias-add\", \"alias-remove\"")]
        public string Alias { get; set; }

        [Option("node", Required = false, HelpText = "node name or ID. \"invite\"")]
        public string Node { get; set; }

        [Option("name", Required = false, HelpText = "user full name. \"invite\", \"user-update\"")]
        public string FullName { get; set; }

        [Option("yes", Required = false, HelpText = "delete user without confirmation prompt. \"delete\"")]
        public bool Confirm { get; set; }

        [Option("user-type", Required = false, HelpText = "user type. \"team-user-update\"")]
        public int UserType { get; set; }

        [Option("job-title", Required = false, HelpText = "user job title. \"user-update\"")]
        public string JobTitle { get; set; }

        [Option("invitee-locale", Required = false, HelpText = "user invitee locale. \"user-update\"")]
        public string InviteeLocale { get; set; }

        [Value(0, Required = false, HelpText = "enterprise-user command: \"list\", \"view\", \"invite\", \"lock\", \"unlock\", \"team-add\", \"team-remove\", " +
            "\"delete\", \"alias-add\", \"alias-remove\", \"resend-invite\", \"set-master-password-expire\", \"team-user-update\", \"user-update\"")]
        public string Command { get; set; }

        [Value(1, Required = false, HelpText = "enterprise user email, ID (except \"invite\", \"resend-invite\", \"set-master-password-expire\")")]
        public string User { get; set; }
    }

    class EnterpriseTransferUserOptions : EnterpriseGenericOptions 
    {
        [Value(0, Required = true, HelpText = "email or user ID to transfer vault from user")]
        public string FromUser { get; set; }

        [Value(1, Required = true, HelpText = "email or user ID to transfer vault to user")]
        public string TargetUser { get; set; }
    }

    class EnterpriseTeamOptions : EnterpriseGenericOptions
    {
        [Option("node", Required = false, HelpText = "node name or ID. \"add\", \"update\"")]
        public string Node { get; set; }

        [Option('q', "queued", Required = false, HelpText = "include queued team/user information. \"list\", \"view\"")]
        public bool Queued { get; set; }

        [Option("restrict-edit", Required = false, HelpText = "ON | OFF:  disable record edits. \"add\", \"update\"")]
        public string RestrictEdit { get; set; }

        [Option("restrict-share", Required = false, HelpText = "ON | OFF:  disable record re-shares. \"add\", \"update\"")]
        public string RestrictShare { get; set; }

        [Option("restrict-view", Required = false, HelpText = "ON | OFF:  disable view/copy passwords. \"add\", \"update\"")]
        public string RestrictView { get; set; }

        [Value(0, Required = false, HelpText = "enterprise-team command: \"list\", \"view\", \"add\", \"delete\", \"update\"")]
        public string Command { get; set; }

        [Value(1, Required = false, HelpText = "enterprise team Name, UID, list match")]
        public string Name { get; set; }
    }

    class EnterpriseRoleOptions : EnterpriseGenericOptions
    {
        [Option("add", Required = false, HelpText = "Create role.")]
        public string AddRole { get; set; }

        [Option("node", Required = false, HelpText = "Node Name or ID. \"add\", \"managed-node-add\", \"managed-node-update\", \"managed-node-delete\", \"add-privileges\", \"remove-privileges\"")]
        public string Node { get; set; }

        [Option('n', "new-user", Required = false, Default = false, HelpText = "New users automatically get this role assigned. \"add\", \"update\"")]
        public bool? NewUser { get; set; }

        [Option("visible-below", Required = false, HelpText = "ON | OFF: Set role visibility to subnodes. \"update\"")]
        public bool? VisibleBelow { get; set; }

        [Option("new-role-name", Required = false, HelpText = "New role display name. \"update\"")]
        public string NewRoleName { get; set; }

        [Option("cascade", Required = false, Default = false, HelpText = "Cascade node management to subnodes. \"add\", \"managed-node-add\", \"managed-node-update\"")]
        public bool Cascade { get; set; }

        [Option("add-admin", Required = false, Separator = ',', HelpText = "Managed node name or ID to add to a new role. Can be specified multiple times. \"add\"")]
        public IEnumerable<string> AddAdmin { get; set; }

        [Option("privileges", Required = false, Separator = ',', HelpText = "Comma-separated list of privileges. Valid values: MANAGE_NODES, MANAGE_USER, MANAGE_LICENCES, MANAGE_ROLES, MANAGE_TEAMS, TRANSFER_ACCOUNT, RUN_REPORTS, VIEW_TREE, MANAGE_BRIDGE, MANAGE_COMPANIES, SHARING_ADMINISTRATOR, APPROVE_DEVICE, MANAGE_RECORD_TYPES, RUN_COMPLIANCE_REPORTS")]
        public IEnumerable<string> Privileges { get; set; }

        [Option("enforcements", Required = false, Separator = ';', HelpText = "Semicolon or comma-separated list of enforcements: KEY=value; KEY2=value2 or KEY=value,KEY2=value2 (values can contain commas). For remove operations, use KEY only (no value). Possible parameters are provided at https://docs.keeper.io/en/keeperpam/commander-cli/command-reference/enterprise-management-commands#changing-role-enforcements-and-privileges")]
        public IEnumerable<string> Enforcement { get; set; }

        [Value(0, Required = false, HelpText = "command: \"list\", \"view\", \"add\", \"delete\", \"update\", \"copy\", \"membership\", \"add-members\", \"remove-members\", \"managed-node-add\", \"managed-node-update\", \"managed-node-delete\", \"add-privileges\", \"remove-privileges\", \"add-enforcements\", \"update-enforcements\", \"remove-enforcements\"")]
        public string Command { get; set; }

        [Value(1, Required = false, HelpText = "Role Name or ID (source role for \"copy\")")]
        public string Role { get; set; }

        [Value(2, Required = false, HelpText = "Command parameters:\n\"add-members\", \"remove-members\", \"add-users-to-admin-role\": list of User Emails, Team Names, User IDs, or Team UIDs.\n\"copy\": use --node and --new-role-name.\n\"membership\": additional Role Name(s) or ID(s).")]
        public IEnumerable<string> Parameters { get; set; }
    }

    class EnterpriseDeviceOptions : EnterpriseGenericOptions
    {
        [Option("auto-approve", Required = false, Default = null, HelpText = "auto approve devices")]
        public bool? AutoApprove { get; set; }

        [Value(0, Required = false, HelpText = "command: \"list\", \"approve\", \"decline\"")]
        public string Command { get; set; }

        [Value(1, Required = false, HelpText = "device approval request: \"all\", email, or device id")]
        public string Match { get; set; }
    }

    class DeviceAdminListOptions : EnterpriseGenericOptions
    {
        [Value(0, Required = false, HelpText = "enterprise user email, ID, or \"all\"")]
        public string User { get; set; }

        [Option("format", Required = false, Default = "table", HelpText = "Output format: table, json")]
        public string Format { get; set; }
    }

    class DeviceAdminActionOptions : EnterpriseGenericOptions
    {
        [Value(0, Required = true, HelpText = "device action: \"logout\", \"remove\", \"lock\", \"unlock\", \"account-lock\", \"account-unlock\"")]
        public string Action { get; set; }

        [Value(1, Required = true, HelpText = "enterprise user email or ID")]
        public string User { get; set; }

        [Value(2, Required = true, HelpText = "comma separated list of device id(s), name(s), \"#<row>\" (row number resolved against this user's devices only), or \"all\"")]
        public string Devices { get; set; }

        [Option("yes", Required = false, Default = false, HelpText = "skip the confirmation prompt")]
        public bool Yes { get; set; }
    }

    class AuditReportOptions 
    {
        [Value(0, Required = false, HelpText = "Filter patterns. Supports: regex:<pattern>, exact:<text>, not:<pattern>, not:regex:<pattern>, not:exact:<text>")]
        public IEnumerable<string> FilterPatterns { get; set; }
        
        [Option("limit", Required = false, Default = 50, HelpText = "maximum number of returned events; must be greater than 0")]
        public int Limit { get; set; }

        [Option("order", Required = false, Default = null, HelpText = "sort order: asc, desc")]
        public string Order { get; set; }

        [Option("created", Required = false, Default = null, HelpText = "event creation datetime")]
        public string Created { get; set; }

        [Option("event-type", Required = false, Default = null, Separator = ',', HelpText = "audit event type")]
        public IEnumerable<string> EventType { get; set; }

        [Option("username", Required = false, Default = null, HelpText = "username of event originator")]
        public IEnumerable<string> Username { get; set; }

        [Option("to-username", Required = false, Default = null, HelpText = "username of event target")]
        public string ToUsername { get; set; }

        [Option("record-uid", Required = false, Default = null, HelpText = "record UID")]
        public IEnumerable<string> RecordUid { get; set; }

        [Option("shared-folder-uid", Required = false, Default = null, HelpText = "shared folder UID")]
        public IEnumerable<string> SharedFolderUid { get; set; }

        [Option("node-id", Required = false, Default = null, HelpText = "node name or ID (enterprise events only)")]
        public IEnumerable<string> NodeId { get; set; }

        [Option("ip-address", Required = false, Default = null, HelpText = "filter by IP address")]
        public IEnumerable<string> IpAddress { get; set; }

        [Option("geo-location", Required = false, Default = null, HelpText = "Geo location (city, region, and/or country)")]
        public IEnumerable<string> GeoLocation { get; set; }

        [Option("device-type", Required = false, Default = null, HelpText = "Keeper device/application and optional version")]
        public IEnumerable<string> DeviceType { get; set; }

        [Option("report-type", Required = false, Default = "raw", HelpText = "report type")]
        public string ReportType { get; set; }

        [Option("report-format", Required = false, Default = "message", HelpText = "raw report format: message or fields")]
        public string ReportFormat { get; set; }

        [Option("timezone", Required = false, Default = null, HelpText = "time zone for report periods and displayed timestamps")]
        public string Timezone { get; set; }

        [Option("aggregate", Required = false, HelpText = "aggregate columns")]
        public IEnumerable<string> Aggregate { get; set; }

        [Option("columns", Required = false, HelpText = "summary/dimension columns; includes audit_event_type, username, ip_address, keeper_version, geo_location, message, created, record_uid, record_name (or record_title)")]
        public IEnumerable<string> Columns { get; set; }

        [Option("match-all", Required = false, Default = false, HelpText = "Use AND logic (all patterns must match). Default is OR logic.")]
        public bool MatchAll { get; set; }

        [Option("regex", Required = false, Default = false, HelpText = "use regular expressions as row filter")]
        public bool UseRegex { get; set; }
        
        [Option("format", Required = false, Default = "table", HelpText = "format of the output: table, csv, json")]
        public string Format { get; set; }

        [Option("max-record-details", Required = false, Default = false, HelpText = "allow retrieval of additional record-detail data if not found in local cache")]
        public bool MaxRecordDetails { get; set; }

        [Option("include-compliance", Required = false, Default = false, HelpText = "Include compliance context data for record titles (optional)")]
        public bool IncludeCompliance { get; set; }

        [Option("include-aging", Required = false, Default = false, HelpText = "Include record aging data - created, modified, password change dates (optional)")]
        public bool IncludeAging { get; set; }

        [Option("filter-username", Required = false, Separator = ',', HelpText = "Filter compliance data to specific username(s)")]
        public IEnumerable<string> ComplianceUsernames { get; set; }

        [Option("filter-team", Required = false, Separator = ',', HelpText = "Filter compliance data to specific team(s)")]
        public IEnumerable<string> ComplianceTeams { get; set; }

        [Option("rebuild-compliance", Required = false, Default = false, HelpText = "Rebuild compliance data from source instead of using cache")]
        public bool RebuildCompliance { get; set; }
    }

    class EnterpriseUsersOptions : EnterpriseGenericOptions
    {
        [Value(0, Required = false, HelpText = "Email, User ID, or email pattern")]
        public IEnumerable<string> Users { get; set; }
    }

    class ManagedCompanyLoginOptions : EnterpriseGenericOptions
    {
        [Value(0, Required = true, HelpText = "mc-login <mc-company-id>")]
        public int CompanyId { get; set; }
    }

    class MspLegacyReportOptions
    {
        [Option("range", Default = "last_30_days", HelpText = "today, yesterday, last_7_days, last_30_days, month_to_date, last_month, year_to_date, last_year")] public string Range { get; set; }
        [Option("from", HelpText = "Start date in ISO 8601 format")] public DateTimeOffset? From { get; set; }
        [Option("to", HelpText = "End date in ISO 8601 format")] public DateTimeOffset? To { get; set; }
        [Option("format", Default = "table", HelpText = "Output format: table, csv, json")] public string Format { get; set; }
        [Option("output", HelpText = "Output file for csv or json format")] public string Output { get; set; }
    }

    class MspConvertNodeOptions
    {
        [Value(0, Required = true, HelpText = "Subtree root node name or ID")]
        public string Node { get; set; }

        [Option('s', "seats", HelpText = "Seat count; defaults to the subtree user count")]
        public int? Seats { get; set; }

        [Option('p', "plan", Default = "business", HelpText = "Product plan")]
        public string Plan { get; set; }

        [Option('f', "force", HelpText = "Skip the irreversible-operation confirmation prompt")]
        public bool Force { get; set; }
    }

    class ManagedCompanyRemoveOptions : EnterpriseGenericOptions
    {
        [Value(0, Required = true, HelpText = "Managed company name or ID")]
        public string Company { get; set; }
    }

    class ManagedCompanyCommonOptions : EnterpriseGenericOptions
    {
        [Option("product", Required = false, HelpText = "Product Plan: business, businessPlus, enterprise, enterprisePlus")]
        public string Product { get; set; }

        [Option("seats", Required = false, HelpText = "Maximum number of seats. -1 unlimited.")]
        public int? Seats { get; set; }

        [Option("node", Required = false, HelpText = "Node Name or ID.")]
        public string Node { get; set; }

        [Option("storage", Required = false, HelpText = "Storage Plan: 100GB, 1TB, 10TB")]
        public string Storage { get; set; }

        [Option("addons", Required = false, HelpText = "Comma-separated list of addons: \nenterprise_breach_watch, compliance_report, enterprise_audit_and_reporting, \nmsp_service_and_support, secrets_manager, connection_manager:N, chat")]
        public string Addons { get; set; }
    }

    class ManagedCompanyCreateOptions : ManagedCompanyCommonOptions
    {

        [Value(0, Required = true, HelpText = "Managed Company Name")]
        public string Name { get; set; }
    }

    class ManagedCompanyUpdateOptions : ManagedCompanyCommonOptions
    {
        [Option("name", Required = false, HelpText = "New Managed Company Name.")]
        public string Name { get; set; }

        [Value(0, Required = true, HelpText = "Managed company name or ID")]
        public string Company { get; set; }
    }

    class EnterpriseInfoOptions : EnterpriseGenericOptions
    {
        [Option('n', "nodes", Required = false, Default = false, HelpText = "Show nodes table")]
        public bool Nodes { get; set; }

        [Option('u', "users", Required = false, Default = false, HelpText = "Show users table")]
        public bool Users { get; set; }

        [Option('t', "teams", Required = false, Default = false, HelpText = "Show teams table")]
        public bool Teams { get; set; }

        [Option('r', "roles", Required = false, Default = false, HelpText = "Show roles table")]
        public bool Roles { get; set; }

        [Option('v', "verbose", Required = false, Default = false, HelpText = "Verbose output with IDs")]
        public bool Verbose { get; set; }

        [Option("node", Required = false, HelpText = "Filter by node name or ID")]
        public string Node { get; set; }

        [Value(0, Required = false, HelpText = "Optional literal, case-insensitive search substring (regex is not supported)")]
        public string Pattern { get; set; }

        [Option("pattern", Required = false, HelpText = "Literal, case-insensitive search substring (regex is not supported)")]
        public string PatternOption { get; set; }

        [Option("columns", Required = false, HelpText = "Comma-separated list of columns to display")]
        public string Columns { get; set; }

        [Option("format", Required = false, Default = "table", HelpText = "Output format: table, json, csv")]
        public string Format { get; set; }

        [Option('o', "output", Required = false, HelpText = "Output file path")]
        public string Output { get; set; }

        [Option("limit", Required = false, HelpText = "Limit number of records")]
        public int? Limit { get; set; }
    }
}
