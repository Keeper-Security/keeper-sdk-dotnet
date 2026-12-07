using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Authentication;
using Cli;
using CommandLine;
using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Authentication.Sync;
using KeeperSecurity.Configuration;
using KeeperSecurity.Utils;

namespace Commander
{
    public class NotConnectedCliContext : StateCommands
    {
        private readonly AuthSync _auth;

        private class CreateOptions
        {
            [Value(0, Required = true, MetaName = "email", HelpText = "account email")]
            public string Username { get; set; }
        }

        private class ProxyOptions
        {
            [Option("user", Required = false, HelpText = "proxy user")]
            public string User { get; set; }

            [Option("password", Required = false, HelpText = "proxy password")]
            public string Password { get; set; }
        }

        private class ServerOptions
        {
            [Option("ignore-certificate-errors", Required = false,
                HelpText = "accept any TLS certificate presented by this server. The server is not authenticated")]
            public bool IgnoreCertificateErrors { get; set; }

            [Option("verify-certificate", Required = false, HelpText = "verify TLS certificate presented by this server")]
            public bool VerifyCertificate { get; set; }

            [Value(0, Required = false, MetaName = "server",
                HelpText = "Keeper region: US, EU, AU, CA, JP, GOV with optional _DEV or _QA suffix. Self hosted instance: host name")]
            public string Server { get; set; }
        }

        private class LoginOptions
        {
            [Option("password", Required = false, HelpText = "master password")]
            public string Password { get; set; }

            [Option("resume", Required = false, HelpText = "resume last login")]
            public bool Resume { get; set; }

            [Option("sso", Required = false, HelpText = "login using sso provider")]
            public bool IsSsoProvider { get; set; }

            [Option("alt", Required = false, HelpText = "login using sso master password")]
            public bool IsSsoPassword { get; set; }

            [Option("keep-alive", Required = false, HelpText = "enable automatic session keep-alive")]
            public bool KeepAlive { get; set; }

            [Option("push-notifications", Required = false, HelpText = "enable push notifications")]
            public bool PushNotifications { get; set; }

            [Value(0, Required = true, MetaName = "email", HelpText = "account email")]
            public string Username { get; set; }
        }

        public NotConnectedCliContext(bool autologin)
        {
            var loader = Program.CommanderStorage.GetConfigurationLoader();
            var storage = new JsonConfigurationStorage(loader);

            _auth = new AuthSync(storage)
            {
                Endpoint = { DeviceName = "Commander C#", ClientVersion = "c18.0.0" } 
            };

            if (Environment.OSVersion.Platform == PlatformID.Win32NT)
            {
                _auth.SecurityKeyUI = new WindowsSecurityKeyUI(() => _auth.Endpoint.Server);
            }

#if NET472_OR_GREATER
            _auth.BiometricLoginProvider = new KeeperBiometrics.BiometricLoginProviderAdapter();
#endif
            Commands.Add("proxy", new ParseableCommand<ProxyOptions>
            {
                Order = 9,
                Description = "Detect and setup proxy",
                Action = DoProxy
            });

            Commands.Add("login", new ParseableCommand<LoginOptions>
            {
                Order = 10,
                Description = "Login to Keeper",
                Action = DoLogin
            });

            Commands.Add("create", new ParseableCommand<CreateOptions>
            {
                Order = 11,
                Description = "Create Keeper account",
                Action = DoCreateAccount
            });

            Commands.Add("server", new ParseableCommand<ServerOptions>
            {
                Order = 20,
                Description = "Display or change Keeper Server",
                Action = DoServer
            });

            Commands.Add("version", new SimpleCommand
            {
                Order = 21,
                Action = args =>
                {
                    if (!string.IsNullOrEmpty(args))
                    {
                        _auth.Endpoint.ClientVersion = args;
                    }

                    Console.WriteLine($"Keeper Client Version: {_auth.Endpoint.ClientVersion}");
                    return Task.FromResult(true);
                }
            });

            if (autologin)
            {
                var configuration = storage.Get();
                if (string.IsNullOrEmpty(configuration.LastServer))
                {
                    Console.WriteLine($"You are connected to the default Keeper server \"{_auth.Endpoint.Server}\".");
                    Console.WriteLine($"Please use \"server <keeper host name for your region>\" command to choose a different region.");
                }
                else
                {
                    Console.WriteLine($"Connected to \"{_auth.Endpoint.Server}\".");
                }
                Console.WriteLine();

                var lastLogin = configuration.LastLogin;
                if (!string.IsNullOrEmpty(lastLogin))
                {
                    Program.GetMainLoop().CommandQueue.Enqueue($"login --resume {lastLogin}");
                }
            }
        }

        private async Task DoCreateAccount(CreateOptions options)
        {
            var username = options.Username.ToLowerInvariant();
            Console.WriteLine($"Create {username} account in {_auth.Endpoint.Server} region.");

            var rulesRs = await _auth.Endpoint.GetNewUserParams(username);
            var matcher = PasswordRuleMatcher.FromNewUserParams(rulesRs);
            string password;
            while (true)
            {
                Console.Write("\nEnter Master Password: ");
                password = await Program.GetInputManager().ReadLine(new ReadLineParameters { IsSecured = true });
                var failedRules = matcher.MatchFailedRules(password);
                if (failedRules == null) break;
                if (failedRules.Length == 0) break;
                Console.WriteLine(string.Join("\n", failedRules));
            }

            try
            {
                var context = new LoginContext();
                await _auth.EnsureDeviceTokenIsRegistered(context, username);

                await _auth.RequestCreateUser(context, password);

                Task<string> verificationCodeTask = null;
                _auth.PushNotifications.RegisterCallback(evt =>
                {
                    if (evt.Command == "user_created" && evt.Username == username)
                    {
                        if (verificationCodeTask != null)
                        {
                            Program.GetInputManager().InterruptReadTask(verificationCodeTask);
                        }

                        return true;
                    }

                    return false;
                });
                while (true)
                {
                    Console.Write("\nEnter Verification Code: ");
                    try
                    {
                        verificationCodeTask = Program.GetInputManager().ReadLine();
                        var code = await verificationCodeTask;
                        verificationCodeTask = null;
                        if (string.IsNullOrEmpty(code)) break;
                        var verRq = new ValidateCreateUserVerificationCodeRequest
                        {
                            ClientVersion = _auth.Endpoint.ClientVersion,
                            Username = username,
                            VerificationCode = code,
                        };

                        var payload = new ApiRequestPayload
                        {
                            Payload = ByteString.CopyFrom(verRq.ToByteArray())
                        };
                        await _auth.Endpoint.ExecuteRest("authentication/validate_create_user_verification_code", payload);

                        break;
                    }
                    catch (TaskCanceledException)
                    {
                        break;
                    }
                    catch (KeeperApiException kae)
                    {
                        if (kae.Code == "link_or_code_expired")
                        {
                            Console.WriteLine(kae.Message);
                        }
                        else
                        {
                            throw;
                        }
                    }
                }
            }
            finally
            {
                _auth.PushNotifications?.Dispose();
                _auth.SetPushNotifications(null);
            }

            await DoLogin(new LoginOptions
            {
                Username = username,
                Password = password
            });
        }

        private Task DoServer(ServerOptions options)
        {
            var server = _auth.Endpoint.Server;
            if (!string.IsNullOrEmpty(options.Server))
            {
                server = KeeperRegions.ResolveServer(options.Server);
                if (server == null)
                {
                    if (!options.Server.Contains("."))
                    {
                        Console.WriteLine($"Invalid region: {options.Server}");
                        Console.WriteLine($"Valid regions: {string.Join(", ", KeeperRegions.Servers.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase))}");
                        Console.WriteLine("Self hosted instances are set by their host name.");
                        return Task.CompletedTask;
                    }

                    server = options.Server.Trim().ToLowerInvariant();
                }
            }

            if (options.IgnoreCertificateErrors && options.VerifyCertificate)
            {
                Console.WriteLine("\"--ignore-certificate-errors\" and \"--verify-certificate\" cannot be used together.");
                return Task.CompletedTask;
            }

            if (options.IgnoreCertificateErrors || options.VerifyCertificate)
            {
                var configuration = _auth.Storage.Get();
                var sc = configuration.Servers.Get(server);
                var serverConfiguration = sc != null ? new ServerConfiguration(sc) : new ServerConfiguration(server);
                serverConfiguration.IgnoreCertificateErrors = options.IgnoreCertificateErrors;
                configuration.Servers.Put(serverConfiguration);
                _auth.Storage.Put(configuration);
            }

            // Reloads the server key and TLS settings.
            _auth.Endpoint.Server = server;

            Console.WriteLine($"Keeper Server: {_auth.Endpoint.Server}");
            Console.WriteLine($"Server Key ID: {_auth.Endpoint.ServerKeyId}");
            Console.WriteLine($"TLS Verification: {(_auth.Endpoint.IgnoreCertificateErrors ? "OFF. The server is not authenticated" : "ON")}");
            return Task.CompletedTask;
        }

        private async Task DoProxy(ProxyOptions options)
        {
            Uri proxyUri = null;
            string[] proxyMethods = null;
            var hasProxy = await _auth.DetectProxy((uri, methods) =>
            {
                proxyUri = uri;
                proxyMethods = methods;
            });
            if (proxyUri == null || proxyMethods == null)
            {
                return;
            }
            var proxyUser = options.User;
            if (string.IsNullOrEmpty(proxyUser))
            {
                Console.Write("Enter Proxy username: ");
                proxyUser = await Program.GetInputManager().ReadLine();
            }
            if (string.IsNullOrEmpty(proxyUser))
            {
                return;
            }
            var proxyPassword = options.Password;
            if (string.IsNullOrEmpty(proxyPassword))
            {
                Console.Write("Enter Proxy password: ");
                proxyPassword = await Program.GetInputManager().ReadLine(new ReadLineParameters
                {
                    IsSecured = true,
                });
            }
            if (string.IsNullOrEmpty(proxyPassword))
            {
                return;
            }

            _auth.Endpoint.WebProxy = AuthUIExtensions.GetWebProxyForCredentials(proxyUri, proxyMethods, proxyUser, proxyPassword);
        }

        private async Task DoLogin(LoginOptions options)
        {
            var inputManager = Program.GetInputManager();
            _auth.PostLoginTaskUI = new CommanderPostLoginTaskUI(inputManager);

            var username = options.Username;
            var isSsoProvider = options.IsSsoProvider;
            if (isSsoProvider)
            {
                if (string.IsNullOrEmpty(username))
                {
                    Console.Write("Enter SSO Provider: ");
                    username = await inputManager.ReadLine();
                }
            }
            else
            {
                if (string.IsNullOrEmpty(username))
                {
                    Console.Write("Enter Username: ");
                    username = await inputManager.ReadLine();
                }
            }

            if (string.IsNullOrEmpty(username)) return;

            _auth.AutoKeepAlive = options.KeepAlive;
            _auth.UsePushNotifications = options.PushNotifications;

            try
            {
                if (isSsoProvider)
                {
                    await KeeperLoginFlow.LoginToSsoProvider(_auth, inputManager, username);
                }
                else
                {
                    _auth.ResumeSession = options.Resume;
                    if (options.IsSsoPassword)
                    {
                        _auth.AlternatePassword = true;
                    }
                    var passwords = new List<string>();

                    if (!string.IsNullOrEmpty(options.Password))
                    {
                        passwords.Add(options.Password);
                    }

                    var configuration = _auth.Storage.Get();
                    var uc = configuration.Users.Get(username);
                    if (!string.IsNullOrEmpty(uc?.Password))
                    {
                        passwords.Add(uc.Password);
                    }

                    await KeeperLoginFlow.LoginToKeeper(_auth, inputManager, username, passwords.ToArray());
                }

                if (_auth.IsAuthenticated())
                {
                    if (_auth.Endpoint is KeeperEndpoint endpoint
                        && !string.IsNullOrEmpty(endpoint.LastEncryptionMode))
                    {
                        Console.WriteLine(endpoint.LastEncryptionMode);
                    }

                    var connectedCommands = new ConnectedContext(_auth);
                    NextStateCommands = connectedCommands;
                }
            }
            catch (KeeperCanceled)
            {
            }
            catch (KeyboardInterrupt)
            {
            }
        }

#if NET472_OR_GREATER
        /// <summary>
        /// Matches Python Commander's sync_biometric_passkey_status: after a successful login, register the
        /// data key for this device so passkey (biometric) login does not require the master password.
        /// Failures are ignored; the login itself has already succeeded.
        /// </summary>
        internal static async Task SyncBiometricDeviceKey(IAuthentication auth, string username)
        {
            try
            {
                if (!KeeperBiometrics.CredentialStorage.HasCredential(username)) return;
                var summary = await auth.LoadAccountSummary();
                var device = summary?.Devices
                    .FirstOrDefault(x => x.EncryptedDeviceToken.ToByteArray().SequenceEqual(auth.DeviceToken));
                if (device != null && !device.EncryptedDataKeyPresent)
                {
                    await auth.RegisterDataKeyForDevice(device);
                }
            }
            catch (Exception e)
            {
                System.Diagnostics.Debug.WriteLine($"Sync biometric device key: {e.Message}");
            }
        }
#endif

        public override string GetPrompt()
        {
            return "Not logged in";
        }
    }
}
