using System;
using System.Collections.Generic;
using System.Linq;
using KeeperSecurity.Vault;

namespace KeeperSecurity.Plugins.PAM
{
  /// <summary>
  /// PAM vault record type names used by rotation and configuration commands.
  /// </summary>
  public static class PamRecordTypes
  {
    public static readonly HashSet<string> Rotation = Create(
      "pamUser",
      "pamDirectory",
      "pamDatabase",
      "pamMachine",
      "pamRemoteBrowser");

    public static readonly HashSet<string> Resource = Create(
      "pamMachine",
      "pamDatabase",
      "pamDirectory",
      "pamRemoteBrowser");

    public const string RemoteBrowser = "pamRemoteBrowser";
    public const string CloudResource = "pamCloudResource";

    public static readonly HashSet<string> ConnectionResource = Create(
      "pamMachine", "pamDatabase", "pamDirectory", RemoteBrowser, CloudResource);

    public static readonly HashSet<string> RemoteBrowserIsolation = Create(
      RemoteBrowser, CloudResource);

    public static bool IsOfType(string recordType, ISet<string> set)
    {
      return !string.IsNullOrEmpty(recordType) && set?.Contains(recordType) == true;
    }

    public static void EnsureRecordType(
      TypedRecord record, string operation, Func<string, Exception> createError,
      params ISet<string>[] allowedSets)
    {
      var type = record?.TypeName;
      if (allowedSets != null && allowedSets.Any(set => IsOfType(type, set)))
      {
        return;
      }

      var supported = allowedSets == null
        ? Enumerable.Empty<string>()
        : allowedSets.Where(set => set != null).SelectMany(set => set);
      var names = string.Join(", ", supported.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal));
      throw createError($"Record {record?.Uid ?? "(none)"} of type \"{(string.IsNullOrEmpty(type) ? "(none)" : type)}\" "
                        + $"is not supported for {operation}. Supported record types: {names}.");
    }

    /// <summary>
    /// PAM resource types that support workflow configuration.
    /// </summary>
    public static readonly HashSet<string> Workflow = Create(
      CloudResource,
      "pamMachine",
      "pamDirectory",
      "pamDatabase",
      "pamRemoteBrowser");

    public static readonly HashSet<string> Script = Create(
      "pamUser",
      "pamDirectory");

    public static readonly HashSet<string> Configuration = Create(
      "pamAwsConfiguration",
      "pamAzureConfiguration",
      "pamGcpConfiguration",
      "pamDomainConfiguration",
      "pamNetworkConfiguration",
      "pamOciConfiguration",
      "pamGitHubConfiguration");

    private static HashSet<string> Create(params string[] types)
    {
      return new HashSet<string>(types, StringComparer.Ordinal);
    }
  }
}
