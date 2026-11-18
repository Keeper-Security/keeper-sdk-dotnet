using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Runtime.Serialization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AccountSummary;
using Authentication;
using BreachWatch;
using Google.Protobuf;
using KeeperSecurity.Commands;
using KeeperSecurity.Configuration;
using KeeperSecurity.Utils;
using PasswordRule = KeeperSecurity.Commands.PasswordRule;
using Push;

namespace KeeperSecurity.Authentication
{
    /// <summary>
    /// Specifies login type
    /// </summary>
    public enum AccountAuthType
    {
        /// <summary>
        /// Regular account
        /// </summary>
        Regular = 1,

        /// <summary>
        /// Cloud SSO account
        /// </summary>
        CloudSso = 2,

        /// <summary>
        /// On-Premises SSO account
        /// </summary>
        OnsiteSso = 3,

        /// <summary>
        /// MSP logged in to MC
        /// </summary>
        ManagedCompany = 4
    }

    /// <summary>
    /// Defines the basic properties of Keeper endpoint object.
    /// </summary>
    public interface IAuthEndpoint
    {
        /// <exclude/>
        object AuthCallback { get; }

        /// <summary>
        /// Gets a keeper server endpoint
        /// </summary>
        IKeeperEndpoint Endpoint { get; }

        /// <summary>
        /// Enables or disables push notifications.
        /// </summary>
        bool UsePushNotifications { get; set; }

        /// <exclude/>
        IFanOut<NotificationEvent> PushNotifications { get; }

        /// <summary>
        /// Gets user email address.
        /// </summary>
        /// <remarks>
        /// This property is set by <c>Login</c> method
        /// </remarks>
        string Username { get; }

        /// <summary>
        /// Gets device token
        /// </summary>
        byte[] DeviceToken { get; }
    }

    /// <summary>
    /// Defines user or team keys
    /// </summary>
    public class UserKeys
    {
        /// <excluded />
        public UserKeys(byte[] aes = null, byte[] rsa = null, byte[] ec = null)
        {
            AesKey = aes;
            RsaPublicKey = rsa;
            EcPublicKey = ec;
        }

        /// <summary>
        /// AES key
        /// </summary>
        public byte[] AesKey { get; }

        /// <summary>
        /// RSA public key
        /// </summary>
        public byte[] RsaPublicKey { get; }

        /// <summary>
        /// ECC public key
        /// </summary>
        public byte[] EcPublicKey { get; }
    }

    /// <summary>
    /// Defines methods for loading public keys
    /// </summary>
    public interface IKeyLoader
    {
        /// <summary>
        /// Loads user's keys
        /// </summary>
        /// <param name="users">list of user emails</param>
        /// <returns></returns>
        Task<IEnumerable<string>> LoadUsersKeys(IEnumerable<string> users);

        /// <summary>
        /// Gets user's keys.
        /// </summary>
        /// <param name="username">Username</param>
        /// <param name="keys">user's keys</param>
        /// <returns>true if keys exist false if does not</returns>
        bool TryGetUserKeys(string username, out UserKeys keys);

        /// <summary>
        /// Gets team's keys.
        /// </summary>
        /// <param name="teamUid">Team UID</param>
        /// <param name="keys">team's keys</param>
        /// <returns>true if keys exist false if does not</returns>
        bool TryGetTeamKeys(string teamUid, out UserKeys keys);

        /// <summary>
        /// Load team's keys
        /// </summary>
        /// <param name="teamUids">list of team Uids</param>
        /// <returns>List of unknown teams</returns>
        Task<IEnumerable<string>> LoadTeamKeys(IEnumerable<string> teamUids);

    }

    /// <summary>
    /// Defines the properties and methods of not connected Keeper authentication object.
    /// </summary>
    public interface IAuth : IAuthEndpoint
    {
        /// <summary>
        /// Gets or sets username.
        /// </summary>
        new string Username { get; set; }

        /// <exclude />
        void SetPushNotifications(IFanOut<NotificationEvent> pushNotifications);

        /// <summary>
        /// Gets or sets device token
        /// </summary>
        new byte[] DeviceToken { get; set; }

        /// <summary>
        /// Gets configuration storage 
        /// </summary>
        IConfigurationStorage Storage { get; }

        /// <summary>
        /// Gets or sets session resumption flag
        /// </summary>
        bool ResumeSession { get; set; }

        /// <summary>
        /// Forces master password login for SSO accounts.
        /// </summary>
        bool AlternatePassword { get; set; }

        /// <summary>
        /// Uses a configured device token without requiring a stored device private key.
        /// </summary>
        public bool NoNewDevice { get; set; }

        /// <summary>
        /// Login to Keeper account with email.
        /// </summary>
        /// <param name="username">Keeper account email address.</param>
        /// <param name="passwords">Master password(s)</param>
        /// <returns>Awaitable task</returns>
        /// <seealso cref="LoginSso(string, bool)"/>
        /// <exception cref="KeeperStartLoginException">Unrecoverable login error.</exception>
        /// <exception cref="KeeperCanceled">Login cancelled.</exception>
        /// <exception cref="Exception">Other exceptions.</exception>
        Task Login(string username, params string[] passwords);

        /// <summary>
        /// Login to Keeper account with SSO Provider.
        /// </summary>
        /// <param name="providerName">SSO provider name.</param>
        /// <param name="forceLogin">Force new login with SSO IdP.</param>
        /// <returns>Awaitable task.</returns>
        /// <exception cref="KeeperStartLoginException">Unrecoverable login error.</exception>
        /// <exception cref="KeeperCanceled">Login cancelled.</exception>
        /// <exception cref="Exception">Other exceptions.</exception>
        /// <seealso cref="Login(string, string[])" />
        Task LoginSso(string providerName, bool forceLogin = false);
    }

    /// <summary>
    /// Defines properties and methods of connected Keeper authentication object.
    /// </summary>
    public interface IAuthentication : IAuthEndpoint, IKeyLoader
    {
        /// <summary>
        /// Gets authentication context
        /// </summary>
        IAuthContext AuthContext { get; }

        /// <summary>
        /// Executes Keeper JSON command.
        /// </summary>
        /// <param name="command">Keeper JSON command.</param>
        /// <param name="responseType">Type of response.</param>
        /// <param name="throwOnError">throws exception on error.</param>
        /// <returns>Task returning JSON response.</returns>
        /// <seealso cref="AuthExtensions.ExecuteAuthCommand"/>
        Task<KeeperApiResponse> ExecuteAuthCommand(AuthenticatedCommand command, Type responseType, bool throwOnError);

        /// <summary>
        /// Executes Keeper Protobuf request.
        /// </summary>
        /// <param name="endpoint">Request endpoint.</param>
        /// <param name="request">Protobuf request.</param>
        /// <param name="responseType">Expected response type</param>
        /// <param name="apiVersion">Request version</param>
        /// <returns>Task returning Protobuf response.</returns>
        /// <seealso cref="AuthExtensions.ExecuteAuthRest{TC,TR}"/>
        Task<IMessage> ExecuteAuthRest(string endpoint, IMessage request, Type responseType = null, int apiVersion = 0);

        /// <summary>
        /// Logout from Keeper server.
        /// </summary>
        /// <returns>Awaitable Task</returns>
        Task Logout();

        /// <summary>
        /// Gets or sets automatic keep session alive flag.
        /// </summary>
        bool AutoKeepAlive { get; set; }

        /// <summary>
        /// Opens the push notification WebSocket for the authenticated session.
        /// No-op if push is already connected or the session does not support it.
        /// </summary>
        /// <param name="messageSessionUid">Optional message session UID from login; a new UID is generated if omitted.</param>
        void ConnectPushNotifications(byte[] messageSessionUid = null);

        /// <summary>
        /// Gets logout timeout 
        /// </summary>
        TimeSpan LogoutTimeout { get; }

        /// <exclude/>
        [Obsolete("Use ScheduleAuditEventLogging followed by FlushAuditEvents")]
        Task AuditEventLogging(string eventType, AuditEventInput input = null);

        /// <exclude/>
        void ScheduleAuditEventLogging(string eventType, AuditEventInput input = null);

        /// <exclude/>
        Task FlushAuditEvents();

        Task FlushAuditEvents(CancellationToken cancellationToken);
    }

    /// <summary>
    /// Defines properties of connected user.
    /// </summary>
    public interface IAuthContext
    {
        /// <summary>
        /// Gets SSO provider information
        /// </summary>
        byte[] AccountUid { get; }

        /// <summary>
        /// User's Data Key.
        /// </summary>
        byte[] DataKey { get; }

        /// <summary>
        /// Connection Token.
        /// </summary>
        byte[] SessionToken { get; }

        /// <summary>
        /// User's Client Key.
        /// </summary>
        byte[] ClientKey { get; }

        /// <summary>
        /// User's RSA Private Key.
        /// </summary>
        RsaPrivateKey PrivateRsaKey { get; }

        /// <summary>
        /// User's EC Private key
        /// </summary>
        EcPrivateKey PrivateEcKey { get; }

        /// <summary>
        /// Enterprise EC Public key
        /// </summary>
        EcPublicKey EnterprisePublicEcKey { get; }

        /// <summary>
        /// Gets user's account license.
        /// </summary>
        AccountLicense License { get; }

        /// <summary>
        /// Gets user's account settings.
        /// </summary>
        AccountSettings Settings { get; }

        /// <summary>
        /// Gets user's enterprise enforcements.
        /// </summary>
        IDictionary<string, object> Enforcements { get; }

        /// <summary>
        /// Gets enterprise administrator flag.
        /// </summary>
        bool IsEnterpriseAdmin { get; }

        /// <summary>
        /// Gets account login type
        /// </summary>
        AccountAuthType AccountAuthType { get; }

        /// <summary>
        /// Gets SSO provider information
        /// </summary>
        SsoLoginInfo SsoLoginInfo { get; }

        /// <exclude/>
        bool CheckPasswordValid(string password);

        /// <exclude />
        bool ForbidKeyType2 { get; }

        /// <summary>
        /// Gets whether this session was created during account recovery and is restricted to
        /// changing the Master Password; it cannot be used to access the vault.
        /// </summary>
        bool IsAccountRecoverySession { get; }
    }

    [Flags]
    internal enum SessionTokenRestriction
    {
        AccountRecovery = 1 << 0,
        ShareAccount = 1 << 1,
        AcceptInvite = 1 << 2,
        AccountExpired = 1 << 3,
    }

    /// <summary>
    /// Describes SSO Provider connection parameters
    /// </summary>
    public class SsoLoginInfo
    {
        /// <summary>
        /// Gets SSO Provider name
        /// </summary>
        public string SsoProvider { get; internal set; }

        /// <summary>
        /// Gets SSO Provider base URL
        /// </summary>
        public string SpBaseUrl { get; internal set; }

        internal string IdpSessionId { get; set; }
    }

    internal class AuthContext : IAuthContext
    {
        public byte[] AccountUid { get; internal set; }
        public byte[] DataKey { get; internal set; }
        public byte[] ClientKey { get; internal set; }
        public RsaPrivateKey PrivateRsaKey { get; internal set; }
        public EcPrivateKey PrivateEcKey { get; internal set; }
        public EcPublicKey EnterprisePublicEcKey { get; internal set; }
        public byte[] SessionToken { get; internal set; }
        public SessionTokenRestriction SessionTokenRestriction { get; set; }
        public AccountLicense License { get; internal set; }
        public AccountSettings Settings { get; internal set; }
        public DeviceInfo DeviceInfo { get; internal set; }
        public IDictionary<string, object> Enforcements { get; internal set; }
        public bool IsEnterpriseAdmin { get; internal set; }
        public AccountAuthType AccountAuthType { get; set; }
        public SsoLoginInfo SsoLoginInfo { get; internal set; }
        internal byte[] PasswordValidator { get; set; }
        internal bool IsAccountRecoveryFlow { get; set; }

        public bool IsAccountRecoverySession =>
            (SessionTokenRestriction & SessionTokenRestriction.AccountRecovery) != 0;

        public bool CheckPasswordValid(string password)
        {
            if (PasswordValidator == null) return false;
            try
            {
                var rnd = CryptoUtils.DecryptEncryptionParams(password, PasswordValidator);
                return rnd?.Length == 32;
            }
            catch
            {
                return false;
            }
        }

        public bool ForbidKeyType2 { get; internal set; }
    }

    /// <summary>
    /// Represents base authentication class
    /// </summary>
    /// <seealso cref="Sync.AuthSync"/>
    public abstract partial class AuthCommon : IAuthentication, IDisposable
    {
        /// <inheritdoc/>
        public IKeeperEndpoint Endpoint { get; protected set; }

        /// <inheritdoc/>
        public string Username { get; protected set; }

        /// <inheritdoc/>
        public byte[] DeviceToken { get; protected set; }

        internal AuthContext authContext;

        /// <inheritdoc/>
        public IAuthContext AuthContext => authContext;

        private bool _autoKeepAlive;
        /// <inheritdoc/>
        public bool AutoKeepAlive
        {
            get => _autoKeepAlive;
            set
            {
                _autoKeepAlive = value;
                SetKeepAliveTimer();
            }
        }

        public bool UsePushNotifications { get; set; }

        /// <exclude/>
        public IFanOut<NotificationEvent> PushNotifications { get; private set; }

        /// <exclude/>
        public abstract object AuthCallback { get; }

        /// <summary>
        /// Optional post-login UI supplied independently of the authentication callback.
        /// </summary>
        /// <remarks>
        /// This allows hosts to provide password-change and confirmation UI without replacing
        /// the callback used by their login flow.
        /// </remarks>
        public IPostLoginTaskUI PostLoginTaskUI { get; set; }

        /// <summary>
        /// Optional security-key handler for hosts that need to provide WebAuthn
        /// independently of the regular authentication callback.
        /// </summary>
        public IAuthSecurityKeyUI SecurityKeyUI { get; set; }

        public TimeSpan LogoutTimeout { get; internal set; } = TimeSpan.FromHours(1);

        private void ResetKeepAliveTimer()
        {
            LastRequestTime = DateTimeOffset.UtcNow;
        }

        private Timer _timer;
        public DateTimeOffset LastRequestTime { get; private set; }

        private void SetKeepAliveTimer()
        {
            _timer?.Dispose();
            _timer = null;
            
            if (!_autoKeepAlive) return; 
            if (LogoutTimeout < TimeSpan.FromMinutes(10)) return;
            if (LogoutTimeout > TimeSpan.FromHours(12)) return;
            
            _timer = new Timer(Callback,
                null,
                (long) LogoutTimeout.TotalMilliseconds / 3,
                (long) LogoutTimeout.TotalMilliseconds / 3);
            return;

            void Callback(object _)
            {
                var now = DateTimeOffset.UtcNow;
                var interval = TimeSpan.FromTicks(LogoutTimeout.Ticks / 2);
                if (LastRequestTime + interval > now) return;

                ExecuteAuthRest("keep_alive", null).ContinueWith(t =>
                {
                    LastRequestTime = now;
                    if (!t.IsFaulted) return;
                    _timer?.Dispose();
                    _timer = null;
                });
            }
        }

        /// <inheritdoc/>
        public async Task<KeeperApiResponse> ExecuteAuthCommand(AuthenticatedCommand command, Type responseType,
            bool throwOnError)
        {
            command.username = Username;
            command.sessionToken = authContext.SessionToken.Base64UrlEncode();
            var response = await Endpoint.ExecuteV2Command(command, responseType);
            if (response.IsSuccess)
            {
                ResetKeepAliveTimer();
                return response;
            }

            if (response.resultCode == "auth_failed")
            {
                throw new KeeperAuthFailed(response.message);
            }

            if (throwOnError)
            {
                throw new KeeperApiException(response.resultCode, response.message);
            }

            return response;
        }

        /// <inheritdoc/>
        public async Task<IMessage> ExecuteAuthRest(string endpoint, IMessage request, Type responseType = null,
            int apiVersion = 0)
        {
#if DEBUG
            Debug.WriteLine($"REST Request: endpoint \"{endpoint}\": {request}");
#endif
            var rq = new ApiRequestPayload
            {
                EncryptedSessionToken = ByteString.CopyFrom(authContext.SessionToken),
                ApiVersion = apiVersion,
            };
            if (request != null)
            {
                rq.Payload = request.ToByteString();
            }

            var rsBytes = await Endpoint.ExecuteRest(endpoint, rq);
            ResetKeepAliveTimer();
            if (responseType == null) return null;

            var responseParser = responseType.GetProperty("Parser", BindingFlags.Static | BindingFlags.Public);
            if (responseParser == null)
                throw new KeeperInvalidParameter("ExecuteAuthRest", "responseType", responseType.Name,
                    "Google Protobuf class expected");
            var mp = (MessageParser) (responseParser.GetMethod.Invoke(null, null));

            var response = mp.ParseFrom(rsBytes);
#if DEBUG
            Debug.WriteLine($"REST response: endpoint \"{endpoint}\": {response}");
#endif
            return response;
        }

        /// <exclude/>
        public void SetPushNotifications(IFanOut<NotificationEvent> pushNotifications)
        {
            if (ReferenceEquals(PushNotifications, pushNotifications)) return;
            
            PushNotifications?.Dispose();
            PushNotifications = pushNotifications;
        }

        /// <inheritdoc/>
        public void ConnectPushNotifications(byte[] messageSessionUid = null)
        {
            if (PushNotifications != null) return;
            if (authContext?.SessionToken == null || authContext.SessionTokenRestriction != 0) return;
            if (DeviceToken == null || DeviceToken.Length == 0) return;

            UsePushNotifications = true;
            messageSessionUid ??= CryptoUtils.GetRandomBytes(16);

            var pushNotifications = new KeeperPushNotifications(Endpoint.WebProxy, Endpoint.IgnoreCertificateErrors);
            var sessionToken = authContext.SessionToken;
            var deviceToken = DeviceToken;

            async Task<Uri> PrepareWssUrl(byte[] transmissionKey)
            {
                await ExecuteAuthRest("keep_alive", null);
                var connectionRequest = new WssConnectionRequest
                {
                    EncryptedDeviceToken = ByteString.CopyFrom(deviceToken),
                    MessageSessionUid = ByteString.CopyFrom(messageSessionUid),
                    DeviceTimeStamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                };
                var apiRequest = Endpoint.PrepareApiRequest(connectionRequest, transmissionKey);
                var builder = new UriBuilder
                {
                    Scheme = "wss",
                    Host = Endpoint.PushServer(),
                    Path = "wss_open_connection/" + apiRequest.ToByteArray().Base64UrlEncode(),
                };
                return builder.Uri;
            }

            pushNotifications.ConnectToPushServer(PrepareWssUrl, sessionToken);
            SetPushNotifications(pushNotifications);
        }

        private static IWebProxy GetStoredProxy(Uri proxyUri, string[] proxyAuth)
        {
#if NET472_OR_GREATER
            if (CredentialManager.GetCredentials(proxyUri.DnsSafeHost, out var username, out var password))
            {
                return AuthUIExtensions.GetWebProxyForCredentials(proxyUri, proxyAuth, username, password);
            }
#endif
            return null;
        }

        /// <exclude />
        public async Task<bool> DetectProxy(Action<Uri, string[]> onProxyDetected)
        {
            var keeperUri = new Uri($"https://{Endpoint.Server}/api/rest/ping");
            string authHeader;
            try
            {
                await PingKeeperServer(keeperUri, Endpoint.WebProxy, Endpoint.IgnoreCertificateErrors);
                return true;
            }
            catch (ProxyAuthenticationRequired e)
            {
                authHeader = e.ProxyAuthenticate?.FirstOrDefault() ?? "";
            }

            var systemProxy = WebRequest.GetSystemWebProxy();
            var directUri = systemProxy.GetProxy(keeperUri);
            var proxyAuthenticate = KeeperSettings.ParseProxyAuthentication(authHeader).ToArray();

            var proxy = GetStoredProxy(directUri, proxyAuthenticate);
            if (proxy != null && !ReferenceEquals(proxy, Endpoint.WebProxy))
            {
                try
                {
                    await PingKeeperServer(keeperUri, proxy, Endpoint.IgnoreCertificateErrors);
                    Endpoint.WebProxy = proxy;
                    return true;
                }
                catch (ProxyAuthenticationRequired)
                {
                }
            }

            onProxyDetected?.Invoke(directUri, proxyAuthenticate);
            return false;
        }

        private static async Task PingKeeperServer(Uri keeperUri, IWebProxy proxy, bool ignoreCertificateErrors)
        {
            var handler = new HttpClientHandler();
            if (proxy != null)
            {
                handler.Proxy = proxy;
            }

            if (ignoreCertificateErrors)
            {
                handler.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;
            }

            using var client = new HttpClient(handler);
            using var rs = await client.GetAsync(keeperUri);
            if (rs.IsSuccessStatusCode)
            {
                var data = await rs.Content.ReadAsStringAsync();
            }
        }

        /// <exclude/>
        public bool SupportRestrictedSession { get; set; }

        /// <exclude/>
        public async Task<AccountSummaryElements> LoadAccountSummary()
        {
            var rq = new AccountSummaryRequest
            {
                SummaryVersion = 1
            };
            var accountSummaryResponse = await this.ExecuteAuthRest<AccountSummaryRequest, AccountSummaryElements>("login/account_summary", rq);
            
            string clientKey = null;
            var license = AccountLicense.LoadFromProtobuf(accountSummaryResponse.License);
            var settings = AccountSettings.LoadFromProtobuf(accountSummaryResponse.Settings);
            var keys = AccountKeys.LoadFromProtobuf(accountSummaryResponse.KeysInfo);

            authContext.AccountUid = accountSummaryResponse.License.AccountUid.ToByteArray();
            if (authContext.PasswordValidator == null &&
                !authContext.IsAccountRecoveryFlow &&
                !string.IsNullOrEmpty(keys.EncryptionParams))
            {
                // A trusted-device login can reach the restricted password-expired session
                // without running validate_auth_hash. The account summary contains the
                // password-wrapped data key, which can verify a re-entered password.
                authContext.PasswordValidator = keys.EncryptionParams.Base64UrlDecode();
            }

            if (accountSummaryResponse.ClientKey?.Length > 0)
            {
                clientKey = accountSummaryResponse.ClientKey.ToByteArray().Base64UrlEncode();
            }

            IDictionary<string, object> enforcements = new Dictionary<string, object>();
            if (accountSummaryResponse.Enforcements?.Booleans != null)
            {
                foreach (var kvp in accountSummaryResponse.Enforcements.Booleans)
                {
                    enforcements[kvp.Key] = kvp.Value;
                }
            }

            if (accountSummaryResponse.Enforcements?.Strings != null)
            {
                foreach (var kvp in accountSummaryResponse.Enforcements.Strings)
                {
                    enforcements[kvp.Key] = kvp.Value;
                }
            }

            if (accountSummaryResponse.Enforcements?.Longs != null)
            {
                foreach (var kvp in accountSummaryResponse.Enforcements.Longs)
                {
                    enforcements[kvp.Key] = kvp.Value;
                }
            }

            if (accountSummaryResponse.Enforcements?.Jsons != null)
            {
                foreach (var kvp in accountSummaryResponse.Enforcements.Jsons)
                {
                    try
                    {
                        switch (kvp.Key)
                        {
                            case "password_rules":
                                var rules = JsonUtils.ParseJson<PasswordRule[]>(Encoding.UTF8.GetBytes(kvp.Value));
                                enforcements[kvp.Key] = rules;
                                break;
                            case "master_password_reentry":
                                var mpr = JsonUtils.ParseJson<MasterPasswordReentry>(Encoding.UTF8.GetBytes(kvp.Value));
                                enforcements[kvp.Key] = mpr;
                                break;
                            case "generated_password_complexity":
                            case "restrict_record_types":
                                // These policies are interpreted by Commander clients.
                                enforcements[kvp.Key] = kvp.Value;
                                break;
                        }
                    }
                    catch (Exception e)
                    {
                        Debug.WriteLine(e.Message);
                    }
                }
            }

            var isEnterpriseAdmin = accountSummaryResponse.IsEnterpriseAdmin;
            if (!string.IsNullOrEmpty(keys.EncryptedPrivateKey))
            {
                var privateKeyData =
                    CryptoUtils.DecryptAesV1(keys.EncryptedPrivateKey.Base64UrlDecode(),
                        authContext.DataKey);
                authContext.PrivateRsaKey = CryptoUtils.LoadRsaPrivateKey(privateKeyData);
            }

            if (!string.IsNullOrEmpty(keys.EncryptedEcPrivateKey))
            {
                var privateKeyData =
                    CryptoUtils.DecryptAesV2(keys.EncryptedEcPrivateKey.Base64UrlDecode(),
                        authContext.DataKey);
                authContext.PrivateEcKey = CryptoUtils.LoadEcPrivateKey(privateKeyData);
            }

            if (!string.IsNullOrEmpty(clientKey))
            {
                authContext.ClientKey = CryptoUtils.DecryptAesV1(clientKey.Base64UrlDecode(), authContext.DataKey);
            }

            authContext.License = license;
            authContext.Settings = settings;
            authContext.Enforcements = enforcements;
            authContext.IsEnterpriseAdmin = isEnterpriseAdmin;
            authContext.ForbidKeyType2 = accountSummaryResponse.ForbidKeyType2;
         
            if (authContext.Settings.LogoutTimerInSec.HasValue)
            {
                LogoutTimeout = TimeSpan.FromSeconds(authContext.Settings.LogoutTimerInSec.Value);
            }

            if (authContext.Enforcements != null)
            {
                if (authContext.Enforcements.TryGetValue("logout_timer_desktop", out var lt))
                {
                    if (lt is IConvertible convertible)
                    {
                        try
                        {
                            var minutes = convertible.ToInt32(null);
                            if (minutes > 0)
                            {
                                var timeout = TimeSpan.FromMinutes(minutes);
                                if (timeout < LogoutTimeout)
                                {
                                    LogoutTimeout = timeout;
                                }
                            }
                        }
                        catch
                        {
                            // ignored
                        }
                    }
                }
            }

            return accountSummaryResponse;
        }

        protected async Task PostLogin()
        {
            await LoadAccountSummary();

            var accountSettings = authContext.Settings;
            var accountShareDeadline = accountSettings?.MustPerformAccountShareBy;
            var hasPendingAccountShare = accountShareDeadline.HasValue &&
                accountShareDeadline.Value > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() &&
                accountSettings.ShareAccountTo?.Length > 0;

            // A future account-summary deadline can request consent even when the login token
            // has no ShareAccount restriction. Expired summary data must not repeat the prompt.
            if (authContext.SessionTokenRestriction != 0 || hasPendingAccountShare)
            {
                var postUi = AuthCallback as IPostLoginTaskUI ?? PostLoginTaskUI;
                if (postUi != null)
                {
                    if ((authContext.SessionTokenRestriction & SessionTokenRestriction.AccountExpired) != 0)
                    {
                        var accountExpiredDescription =
                            "Your Keeper account has expired. Please open the Keeper app to renew " +
                            $"or visit the Web Vault at https://{Endpoint.Server}/vault";
                        await postUi.Confirmation(accountExpiredDescription);
                    }
                    else
                    {
                        if ((authContext.SessionTokenRestriction & SessionTokenRestriction.AccountRecovery) != 0)
                        {
                            const string passwordExpiredDescription =
                                "Your Master Password has expired, you are required to change it before you can login.";
                            if (await postUi.Confirmation(passwordExpiredDescription))
                            {
                                await this.ChangeMasterPassword();
                                authContext.SessionTokenRestriction &= ~SessionTokenRestriction.AccountRecovery;
                            }
                        }

                        if ((authContext.SessionTokenRestriction & SessionTokenRestriction.ShareAccount) != 0 ||
                            hasPendingAccountShare)
                        {
                            var accountTransferDescription =
                                "Your Keeper administrator has changed your account settings to enable the ability to transfer your vault records, " +
                                "in accordance with company operating procedures and policies.";
                            if (hasPendingAccountShare)
                            {
                                var deadline = DateTimeOffset
                                    .FromUnixTimeMilliseconds((long)accountShareDeadline.Value)
                                    .ToLocalTime();
                                accountTransferDescription +=
                                    $"\nPlease acknowledge this change by {deadline:ddd, MMM dd yyyy}. " +
                                    "If you do not accept by this date, you may be locked out of your account.";
                            }
                            accountTransferDescription += "\nDo you accept Account Transfer policy?";
                            if (await postUi.Confirmation(accountTransferDescription))
                            {
                                await this.ShareAccount(accountSettings?.ShareAccountTo);
                                authContext.SessionTokenRestriction &= ~SessionTokenRestriction.ShareAccount;
                            }
                        }
                    }
                }

                if (authContext.SessionTokenRestriction == 0)
                {
                    // ???? relogin
                }
                else
                {
                    if (!SupportRestrictedSession)
                    {
                        if ((authContext.SessionTokenRestriction & SessionTokenRestriction.AccountExpired) != 0)
                        {
                            if (authContext.License?.AccountType == 0 && authContext.License?.ProductTypeId == 1)
                            {
                                throw new KeeperPostLoginErrors("free_trial_expired_please_purchase",
                                    "Your free trial has expired. Please purchase a subscription.");
                            }

                            throw new KeeperPostLoginErrors("expired_please_purchase",
                                "Your subscription has expired. Please purchase a subscription now.");
                        }

                        if ((authContext.SessionTokenRestriction & SessionTokenRestriction.AccountRecovery) != 0)
                        {
                            throw new KeeperPostLoginErrors("expired_master_password_description",
                                "Your Master Password has expired, you are required to change it before you can login.");
                        }

                        throw new KeeperPostLoginErrors("need_vault_settings_update",
                            "Please log into the web Vault to update your account settings.");
                    }
                }
            }
            else
            {
                if (authContext.License.AccountType == 2)
                {
                    try
                    {
                        var rs = (EnterprisePublicKeyResponse) await ExecuteAuthRest(
                            "enterprise/get_enterprise_public_key", null,
                            typeof(EnterprisePublicKeyResponse));
                        authContext.EnterprisePublicEcKey =
                            CryptoUtils.LoadEcPublicKey(rs.EnterpriseECCPublicKey.ToByteArray());
                    }
                    catch (Exception e)
                    {
                        Trace.TraceError($"Load enterprise private key: {e.Message}");
                    }
                }
                SetKeepAliveTimer();
            }
        }

        private const int AuditEventChunkSize = 99;
        private const int MaxAuditEventSendAttempts = 3;
        private readonly List<AuditEventItem> _auditEventQueue = new();
        private readonly SemaphoreSlim _auditSendLock = new(1, 1);
        private bool _auditDisposing;
        private bool _auditSendLockDisposed;
        private int _auditFlushCalls;

        /// <exclude/>
        public void ScheduleAuditEventLogging(string eventType, AuditEventInput input = null)
        {
            lock (_auditEventQueue)
            {
                if (_auditDisposing || AuthContext?.EnterprisePublicEcKey == null) return;
                _auditEventQueue.Add(new AuditEventItem
                {
                    AuditEventType = eventType,
                    Inputs = input
                });
            }
        }

        /// <exclude/>
        public Task FlushAuditEvents() => FlushAuditEvents(CancellationToken.None);

        /// <exclude/>
        public async Task FlushAuditEvents(CancellationToken cancellationToken)
        {
            lock (_auditEventQueue)
            {
                if (_auditDisposing || AuthContext?.EnterprisePublicEcKey == null) return;
                _auditFlushCalls++;
            }

            try
            {
                await _auditSendLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    while (true)
                    {
                        AuditEventItem[] chunk;
                        lock (_auditEventQueue)
                        {
                            chunk = _auditEventQueue.Take(AuditEventChunkSize).ToArray();
                        }
                        if (chunk.Length == 0) break;

                        var rq = new AuditEventLoggingCommand { ItemLogs = chunk };
                        for (var attempt = 0; attempt < MaxAuditEventSendAttempts; attempt++)
                        {
                            try
                            {
                                _ = await Task.Run(() =>
                                        this.ExecuteAuthCommand<AuditEventLoggingCommand, AuditEventLoggingResponse>(rq))
                                    .ConfigureAwait(false);
                                break;
                            }
                            catch when (attempt < MaxAuditEventSendAttempts - 1)
                            {
                                await Task.Delay(TimeSpan.FromSeconds(1 << attempt), cancellationToken)
                                    .ConfigureAwait(false);
                            }
                        }
                        lock (_auditEventQueue)
                        {
                            _auditEventQueue.RemoveRange(0, chunk.Length);
                        }
                    }
                }
                finally
                {
                    _auditSendLock.Release();
                }
            }
            finally
            {
                lock (_auditEventQueue)
                {
                    _auditFlushCalls--;
                    DisposeAuditSendLockIfIdle();
                }
            }
        }

        // Call only while holding _auditEventQueue, after new flushes are disabled.
        private void DisposeAuditSendLockIfIdle()
        {
            if (!_auditDisposing || _auditFlushCalls != 0 || _auditSendLockDisposed) return;
            _auditSendLockDisposed = true;
            _auditSendLock.Dispose();
        }

        /// <exclude/>
        [Obsolete("Use ScheduleAuditEventLogging followed by FlushAuditEvents")]
        public async Task AuditEventLogging(string eventType, AuditEventInput input = null)
        {
            ScheduleAuditEventLogging(eventType, input);
            await FlushAuditEvents().ConfigureAwait(false);
        }

        private async Task DoLogout()
        {
            try
            {
                try { await FlushAuditEvents().ConfigureAwait(false); }
                catch (Exception e) { Trace.TraceWarning($"Unable to send client audit events at logout: {e.Message}"); }
                _timer?.Dispose();
                _timer = null;
                SetPushNotifications(null);
                if (this.IsAuthenticated())
                {
                    await ExecuteAuthRest("vault/logout_v3", null);
                    this.SsoLogout();
                }
            }
            finally
            {
                authContext = null;
            }
        }

        /// <inheritdoc/>
        public virtual async Task Logout()
        {
            await DoLogout();
        }

        /// <inheritdoc/>
        public virtual void Dispose()
        {
            Task flush;
            lock (_auditEventQueue)
            {
                // Register the final flush before disabling new audit calls.
                flush = FlushAuditEvents();
                _auditDisposing = true;
            }
            try
            {
                if (!flush.Wait(TimeSpan.FromSeconds(10)))
                {
                    Trace.TraceWarning("Timed out sending client audit events at close");
                }
            }
            catch (Exception e)
            {
                Trace.TraceWarning($"Unable to send client audit events at close: {e.Message}");
            }
            lock (_auditEventQueue)
            {
                DisposeAuditSendLockIfIdle();
            }
            authContext = null;
            PushNotifications?.Dispose();
            _timer?.Dispose();
            if (Endpoint is IDisposable disposableEndpoint)
            {
                disposableEndpoint.Dispose();
            }
        }
    }
#pragma warning disable 0649
    /// <exclude/>
    [DataContract]
    public class NotificationEvent
    {
        [DataMember(Name = "command")] public string Command { get; set; }

        [DataMember(Name = "event")]
        public string Event
        {
            get => Command;
            set => Command = value;
        }

        [DataMember(Name = "message")]
        public string Message
        {
            get => Command;
            set => Command = value;
        }

        [DataMember(Name = "email")] public string Email { get; set; }

        [DataMember(Name = "username")]
        public string Username
        {
            get => Email;
            set => Email = value;
        }

        [DataMember(Name = "approved")] public bool Approved { get; set; }

        [DataMember(Name = "sync")]
        public bool Sync
        {
            get => Approved;
            set => Approved = value;
        }

        [DataMember(Name = "passcode")] public string Passcode { get; set; }

        [DataMember(Name = "deviceName")]
        public string DeviceName
        {
            get => Passcode;
            set => Passcode = value;
        }

        [DataMember(Name = "encryptedLoginToken")]
        public string EncryptedLoginToken { get; set; }

        [DataMember(Name = "encryptedDeviceToken")]
        public string EncryptedDeviceToken
        {
            get => EncryptedLoginToken;
            set => EncryptedLoginToken = value;
        }

        [DataMember(Name = "ipAddress")] public string IPAddress { get; set; }

    }
#pragma warning restore 0649

    /// <exclude/>
    [DataContract]
    public class MasterPasswordReentry
    {
        [DataMember(Name = "operations")] public string[] Operations;

        [DataMember(Name = "timeout")] internal string _timeout;

        public int Timeout
        {
            get
            {
                if (!string.IsNullOrEmpty(_timeout))
                {
                    if (int.TryParse(_timeout, NumberStyles.Integer, CultureInfo.InvariantCulture, out var i))
                    {
                        return i;
                    }
                }

                return 1;
            }
        }
    }
}
