using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Cli;
using CommandLine;
using Commander.Enterprise;

namespace Commander
{
    public class AliasedParseableCommand<T> : ParseableCommandMeta<T>, ICommand where T : class
    {
        public Func<T, Task> Action { get; set; }
        public IReadOnlyDictionary<string, string> OptionAliases { get; set; }

        public Task ExecuteCommand(string args)
        {
            var tokens = args.TokenizeArguments()
                .Select(token =>
                {
                    if (OptionAliases == null) return token;
                    if (OptionAliases.TryGetValue(token, out var full)) return full;
                    var separator = token.IndexOf('=');
                    return separator > 0 && OptionAliases.TryGetValue(token.Substring(0, separator), out full)
                        ? full + token.Substring(separator) : token;
                }).ToArray();
            T options = null;
            CommandExtensions.DefaultParser.ParseArguments<T>(tokens).WithParsed(value => options = value);
            if (options == null && tokens.Any(token => token == "--help" || token == "-h") &&
                OptionAliases != null)
            {
                foreach (var alias in OptionAliases.OrderBy(x => x.Key, StringComparer.Ordinal))
                    Console.Error.WriteLine($"  {alias.Key}    Alias for {alias.Value}");
            }
            return options != null ? Action?.Invoke(options) : Task.CompletedTask;
        }
    }

    public sealed class ReportGroupCommand : ICommandMeta, ICommand
    {
        public int Order { get; set; }
        public string Description { get; set; }
        public Dictionary<string, ICommand> Commands { get; } = new Dictionary<string, ICommand>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> Aliases { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public Task ExecuteCommand(string args)
        {
            var input = (args ?? "").Trim();
            var separator = input.IndexOfAny(new[] { ' ', '\t', '\r', '\n' });
            var name = separator < 0 ? input : input.Substring(0, separator);
            var rest = separator < 0 ? "" : input.Substring(separator + 1).TrimStart();
            if (string.IsNullOrEmpty(name) || name == "?" || name == "-h" || name == "--help")
            {
                PrintCommands();
                return Task.CompletedTask;
            }
            if (Aliases.TryGetValue(name, out var fullName)) name = fullName;
            if (Commands.TryGetValue(name, out var command)) return command.ExecuteCommand(rest);
            Console.WriteLine($"Invalid subcommand: {name}");
            PrintCommands();
            return Task.CompletedTask;
        }

        private void PrintCommands()
        {
            var table = new Tabulate(3);
            table.AddHeader("Command", "Alias", "Description");
            foreach (var entry in Commands.OrderBy(x => (x.Value as ICommandMeta)?.Order ?? 0).ThenBy(x => x.Key))
            {
                var aliases = Aliases.Where(x => string.Equals(x.Value, entry.Key, StringComparison.OrdinalIgnoreCase))
                    .Select(x => x.Key);
                table.AddRow(entry.Key, string.Join(", ", aliases), (entry.Value as ICommandMeta)?.Description ?? "");
            }
            table.DumpRowNo = false;
            table.Dump();
        }
    }

    internal static class ReportCommandRegistration
    {
        internal static void AppendEnterpriseReportCommands(this IEnterpriseContext context, CliCommands cli)
        {
            cli.Commands.Add("audit-log", new ParseableCommand<AuditLogCommandOptions>
            {
                Order = 79, Description = "Export enterprise audit events",
                Action = options => AuditLogCommand.ExecuteAsync(context, options)
            });
            cli.Aliases["al"] = "audit-log";
            cli.Aliases["ar"] = "audit-report";
            var risk = new ReportGroupCommand { Order = 79, Description = "Risk management reports" };
            AddRisk(risk, "enterprise-stat", "es", "Show recent enterprise login count", context);
            AddRisk(risk, "enterprise-stat-details", "esd", "Show user logins and records", context);
            AddRisk(risk, "security-alerts-summary", "sas", "Show security event summary", context);
            AddRisk(risk, "security-alerts-detail", "sad", "Show security event details", context);
            AddRisk(risk, "security-benchmarks-get", "sbg", "Get security benchmarks", context);
            AddRisk(risk, "security-benchmarks-set", "sbs", "Set security benchmarks", context);
            AddRisk(risk, "user", "u", "Show enterprise stat details", context);
            AddRisk(risk, "alert", "a", "Show security alerts summary", context);
            cli.Commands.Add("risk-management", risk);
            cli.Aliases["rmd"] = "risk-management";
            var security = new ReportGroupCommand { Order = 73, Description = "Security audit reports and sync" };
            security.Commands["report"] = new AliasedParseableCommand<SecurityAuditReportOptions>
            {
                Order = 1, Description = "Generate the security audit report",
                OptionAliases = new Dictionary<string, string>
                {
                    ["-su"] = "--show-updated", ["-st"] = "--score-type"
                },
                Action = options => context.SecurityAuditReportCommand(options, Program.GetInputManager())
            };
            security.Commands["sync"] = new ParseableCommand<SecurityAuditSyncOptions>
            {
                Order = 2, Description = "Sync security audit data",
                Action = options => context.SecurityAuditSyncCommand(options, Program.GetInputManager())
            };
            cli.Commands.Add("security-audit", security);
            cli.Commands.Add("security-audit-sync", new ParseableCommand<SecurityAuditSyncOptions>
            {
                Order = 74, Description = "Sync security audit data",
                Action = options => context.SecurityAuditSyncCommand(options, Program.GetInputManager())
            });
            cli.Aliases["sar"] = "security-audit-report";
            cli.Aliases["sas"] = "security-audit-sync";
            var compliance = new ReportGroupCommand { Order = 80, Description = "Enterprise compliance reports" };
            compliance.Commands["report"] = CreateComplianceDefault(context);
            compliance.Commands["team-report"] = CreateComplianceTeam(context, "team-report");
            compliance.Commands["record-access-report"] = CreateComplianceAccess(context);
            compliance.Commands["summary-report"] = CreateComplianceSummary(context);
            compliance.Commands["shared-folder-report"] = CreateComplianceTeam(context, "shared-folder-report");
            compliance.Aliases["rar"] = "record-access-report";
            compliance.Aliases["sfr"] = "shared-folder-report";
            cli.Commands.Add("compliance", compliance);
            cli.Commands.Add("compliance-report", CreateComplianceDefault(context));
            cli.Commands.Add("record-access-report", CreateComplianceAccess(context));
            cli.Commands.Add("shared-folder-report", CreateComplianceTeam(context, "shared-folder-report"));
            cli.Aliases["cr"] = "compliance-report";
            cli.Aliases["rar"] = "record-access-report";
            cli.Aliases["sfr"] = "shared-folder-report";
        }

        private static Dictionary<string, string> ComplianceAliases() => new Dictionary<string, string>
        {
            ["-nr"] = "--no-rebuild", ["-nc"] = "--no-cache",
            ["-jt"] = "--job-title", ["-tu"] = "--show-team-users"
        };

        private static AliasedParseableCommand<ComplianceDefaultOptions> CreateComplianceDefault(
            IEnterpriseContext context) => new AliasedParseableCommand<ComplianceDefaultOptions>
        {
            Order = 80, Description = "Run a compliance report", OptionAliases = ComplianceAliases(),
            Action = options => ComplianceReportCommand.ExecuteAsync(context, "report", options)
        };

        private static AliasedParseableCommand<ComplianceTeamOptions> CreateComplianceTeam(
            IEnterpriseContext context, string command) => new AliasedParseableCommand<ComplianceTeamOptions>
        {
            Order = 80, Description = command == "team-report"
                ? "Report enterprise team shared folder access" : "Report enterprise shared folders",
            OptionAliases = ComplianceAliases(),
            Action = options => ComplianceReportCommand.ExecuteAsync(context, command, options)
        };

        private static AliasedParseableCommand<ComplianceAccessOptions> CreateComplianceAccess(
            IEnterpriseContext context) => new AliasedParseableCommand<ComplianceAccessOptions>
        {
            Order = 80, Description = "Report record access for enterprise users",
            OptionAliases = ComplianceAliases(),
            Action = options => ComplianceReportCommand.ExecuteAsync(context, "record-access-report", options)
        };

        private static AliasedParseableCommand<ComplianceBaseOptions> CreateComplianceSummary(
            IEnterpriseContext context) => new AliasedParseableCommand<ComplianceBaseOptions>
        {
            Order = 80, Description = "Report enterprise compliance summary",
            OptionAliases = ComplianceAliases(),
            Action = options => ComplianceReportCommand.ExecuteAsync(context, "summary-report", options)
        };

        private static void AddRisk(ReportGroupCommand group, string name, string alias, string description,
            IEnterpriseContext context)
        {
            if (name == "security-alerts-detail")
                group.Commands[name] = new ParseableCommand<RiskManagementDetailOptions>
                {
                    Order = 1, Description = description,
                    Action = options => RiskManagementCommand.ExecuteAsync(context, name, options)
                };
            else if (name == "security-benchmarks-get")
                group.Commands[name] = new ParseableCommand<RiskManagementGetOptions>
                {
                    Order = 1, Description = description,
                    Action = options => RiskManagementCommand.ExecuteAsync(context, name, options)
                };
            else if (name == "security-benchmarks-set")
                group.Commands[name] = new ParseableCommand<RiskManagementSetOptions>
                {
                    Order = 1, Description = description,
                    Action = options => RiskManagementCommand.ExecuteAsync(context, name, options)
                };
            else
                group.Commands[name] = new ParseableCommand<RiskManagementOptions>
                {
                    Order = 1, Description = description,
                    Action = options => RiskManagementCommand.ExecuteAsync(context, name, options)
                };
            group.Aliases[alias] = name;
        }

        internal static void AppendVaultReportCommands(this VaultContext context, CliCommands cli)
        {
            cli.Commands.Add("ext-shares-report", new ParseableCommand<ExternalSharesReportCommandOptions>
            {
                Order = 75, Description = "Report external record and shared folder access",
                Action = options => ExternalSharesReportCommand.ExecuteAsync(context, options)
            });
            cli.Aliases["external-shares-report"] = "ext-shares-report";
            cli.Aliases["esr"] = "ext-shares-report";
            cli.Commands.Add("aging-report", new AliasedParseableCommand<AgingReportCommandOptions>
            {
                Order = 75, Description = "Report passwords older than a cutoff date",
                OptionAliases = new Dictionary<string, string> { ["-nc"] = "--no-cache" },
                Action = options => AgingReportCommand.ExecuteAsync(context, options)
            });
            cli.Commands.Add("share-report", new AliasedParseableCommand<ShareReportCommandOptions>
            {
                Order = 75, Description = "Report shared records and folders",
                OptionAliases = new Dictionary<string, string>
                {
                    ["-sf"] = "--shared-folders", ["-tu"] = "--show-team-users"
                },
                Action = options => ShareReportCommand.ExecuteAsync(context, options)
            });
        }

        internal static void WriteReport(string format, string output, string[] fields, IEnumerable<object[]> source)
        {
            format = (format ?? "table").ToLowerInvariant();
            if (format != "table" && format != "csv" && format != "json")
                throw new ArgumentException("Format must be table, csv, or json.", nameof(format));
            var rows = source.Select(row => format == "json" ? row : row.Select(value =>
                value is IEnumerable<string> list && value is not string
                    ? (object)string.Join(", ", list) : value).ToArray()).ToList();
            var json = rows.Select(row => fields.Select((field, index) => (field, index))
                .ToDictionary(x => x.field, x => row[x.index])).ToList();
            var headers = format == "table" ? fields.Select(EnterpriseExtensions.FieldToTitle).ToArray() : fields;
            var path = EnterpriseExtensions.ReportOutputPath(output, format);
            if (path == null)
                EnterpriseExtensions.WriteFormattedOutput(Console.Out, format, headers, rows, json, rowNumber: true);
            else
            {
                using var writer = new StreamWriter(path);
                EnterpriseExtensions.WriteFormattedOutput(writer, format, headers, rows, json, rowNumber: true);
            }
        }
    }
}
