using System.Linq;
using KeeperSecurity.Authentication;

namespace KeeperSecurity.Plugins.PAM
{
  /// <summary>
  /// Role enforcement gates for PAM features.
  /// <c>is_pam_action_allowed_by_enforcement</c> and the Web Vault enforcement selectors.
  /// Users without any boolean enforcements (non-enterprise) are allowed; for enterprise users
  /// a missing key is treated as "not granted". The server/gateway remains authoritative.
  /// </summary>
  public static class PamEnforcement
  {
    public const string AllowPamGateway = "allow_pam_gateway";
    public const string AllowRotateCredentials = "allow_rotate_credentials";
    public const string AllowLaunchPamOnCloudConnection = "allow_launch_pam_on_cloud_connection";
    public const string AllowLaunchPamTunnels = "allow_launch_pam_tunnels";
    public const string AllowConfigureRotationSettings = "allow_configure_rotation_settings";
    public const string AllowConfigurePamCloudConnectionSettings = "allow_configure_pam_cloud_connection_settings";
    public const string AllowConfigurePamTunnelingSettings = "allow_configure_pam_tunneling_settings";
    public const string AllowConfigureRbi = "allow_configure_rbi";
    public const string AllowLaunchRbi = "allow_launch_rbi";
    public const string AllowConfigureWorkflowSettings = "allow_configure_workflow_settings";

    public static bool IsAllowed(IAuthContext authContext, string enforcementKey)
    {
      var enforcements = authContext?.Enforcements;
      if (enforcements == null || !enforcements.Values.Any(x => x is bool))
      {
        return true;
      }

      if (!enforcements.TryGetValue(enforcementKey, out var value) || value == null)
      {
        return false;
      }

      if (value is bool b)
      {
        return b;
      }

      return value is string s && bool.TryParse(s, out var parsed) && parsed;
    }

    public static bool IsAllowed(IAuthentication auth, string enforcementKey)
      => IsAllowed(auth?.AuthContext, enforcementKey);

    public static void EnsureAllowed(IAuthentication auth, string enforcementKey, string message)
    {
      if (!IsAllowed(auth, enforcementKey))
      {
        throw new KeeperApiException("access_denied", $"{message} by your enterprise enforcement ({enforcementKey}).");
      }
    }
  }
}
