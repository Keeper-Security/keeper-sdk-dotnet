using System;
using System.Collections.Generic;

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

    /// <summary>PAM resources with remote browser connection settings.</summary>
    public static readonly HashSet<string> BrowserSettings = Create(
      "pamRemoteBrowser",
      "pamCloudResource");

    public static bool SupportsBrowserSettings(string recordType)
    {
      return BrowserSettings.Contains(recordType ?? "");
    }

    /// <summary>
    /// PAM resource types that support workflow configuration.
    /// </summary>
    public static readonly HashSet<string> Workflow = Create(
      "pamCloudResource",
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
