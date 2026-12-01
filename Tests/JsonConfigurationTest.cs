using System;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Text;
using KeeperSecurity.Configuration;
using KeeperSecurity.Utils;
using Xunit;

namespace Tests;

public class JsonInMemoryLoader: IJsonConfigurationLoader
{
    private byte[] _data;
    public byte[] LoadJson()
    {
        return _data;
    }

    public void StoreJson(byte[] json)
    {
        _data = json;
    }
    
    public byte[] Data => _data;
}

public class JsonConfigurationTest
{
  [Fact]
  public void TestJsonLoader()
  {
    var loader = new JsonInMemoryLoader();
    loader.StoreJson(Encoding.UTF8.GetBytes(ConfigJson));
    var jsonStorage = new JsonConfigurationStorage(loader);
    var configuration = jsonStorage.Get();
    Assert.Equal(ServerName,configuration.LastServer);
    Assert.Equal(UserName, configuration.LastLogin);
    var uc = configuration.Users.Get(UserName);
    Assert.NotNull(uc);
    Assert.Equal(uc.Username, uc.Id);
    Assert.Equal(UserName, uc.Username);
    Assert.Equal(UserPassword, uc.Password);
    Assert.Equal(ServerName, uc.Server);
    Assert.NotNull(uc.LastDevice);
    Assert.Equal(DeviceToken, uc.LastDevice.DeviceToken);
    var dc = configuration.Devices.Get(DeviceToken);
    Assert.NotNull(dc);
    Assert.Equal(dc.DeviceToken, dc.Id);
    Assert.Equal(DeviceToken, dc.DeviceToken);
    Assert.Equal(dc.DeviceKey, "FrbPZYhfuch-qZR2wWgTIBa0FH0VimVm2hZwbX5BRPU".Base64UrlDecode());
    Assert.NotNull(dc.ServerInfo);
    var dsc = dc.ServerInfo.Get(ServerName);
    Assert.NotNull(dsc);
    Assert.Equal(ServerName, dsc.Server);
    Assert.Equal("62hNPvSGupRy62fyllHx2Q", dsc.CloneCode);
    var sc = configuration.Servers.Get(ServerName);
    Assert.NotNull(sc);
    Assert.Equal(ServerName, sc.Server);
    Assert.Equal(sc.Server, sc.Id);
    Assert.Equal(13, sc.ServerKeyId);
  }

  [Fact]
  public void TestJsonStore()
  {
    var loader = new JsonInMemoryLoader();
    loader.StoreJson(Encoding.UTF8.GetBytes(ConfigJson));
    var jsonStorage = new JsonConfigurationStorage(loader);
    var configuration = jsonStorage.Get();
    var uc = configuration.Users.Get(UserName);
    Assert.NotNull(uc);
    configuration.LastServer = UserName;
    configuration.LastLogin = ServerName;
    var dc = configuration.Devices.Get(DeviceToken);
    Assert.NotNull(dc);
    var newDeviceToken = DeviceToken.Reverse().ToString();
    var newPublicKey = dc.DeviceKey.Reverse().ToArray();
    var ndc = new DeviceConfiguration(newDeviceToken)
    {
      DeviceKey = newPublicKey
    };
    configuration.Devices.Put(ndc);
    configuration.Devices.Delete(DeviceToken);
    jsonStorage.Put(configuration);
    
    configuration = jsonStorage.Get();
    Assert.Equal(UserName, configuration.LastServer);
    Assert.Equal(ServerName, configuration.LastLogin);
    dc = configuration.Devices.Get(DeviceToken);
    Assert.Null(dc);
    dc = configuration.Devices.Get(newDeviceToken);
    Assert.NotNull(dc);
    Assert.Equal(dc.DeviceKey, newPublicKey);
  }

  [Fact]
  public void TestNotParsedValues()
  {
    var loader = new JsonInMemoryLoader();
    loader.StoreJson(Encoding.UTF8.GetBytes(ConfigJson));
    var jsonStorage = new JsonConfigurationStorage(loader);
    var configuration = jsonStorage.Get();
    configuration.LastServer = "";
    configuration.LastLogin = "";
    configuration.Devices.Delete(DeviceToken);
    jsonStorage.Put(configuration);

    var a = JsonUtils.ParseJson<A>(loader.Data);
    Assert.NotNull(a);
    Assert.False(a.Security);
    Assert.NotNull(a.Users);
    Assert.Single(a.Users);
    Assert.True(a.Users[0].VaultOnly);
  }

  // ---- Flat (single-user, Python-style) format ----

  private const string PlainKey = "FrbPZYhfuch-qZR2wWgTIBa0FH0VimVm2hZwbX5BRPU";

  private const string FlatPlainJson =
    """
    {
      "config_storage": "file",
      "user": "user@company.com",
      "server": "company.com",
      "device_token": "tok1",
      "private_key": "FrbPZYhfuch-qZR2wWgTIBa0FH0VimVm2hZwbX5BRPU",
      "clone_code": "cc1"
    }
    """;

  private const string FlatEncryptedJson =
    """
    {
      "config_storage": "file",
      "security": "AlgA",
      "user": "user@company.com",
      "server": "company.com",
      "device_token": "tok1",
      "private_key": "enc-AlgA:FrbPZYhfuch-qZR2wWgTIBa0FH0VimVm2hZwbX5BRPU",
      "clone_code": "enc-AlgA:cc1"
    }
    """;

  /// <summary>Reversible fake protector that tags ciphertext with the algorithm name.</summary>
  private class TaggedProtector : IConfigurationProtection
  {
    private readonly string _prefix;
    public TaggedProtector(string name) { _prefix = $"enc-{name}:"; }
    public string Obscure(string data) => string.IsNullOrEmpty(data) ? null : _prefix + data;
    public string Clarify(string data) =>
      data != null && data.StartsWith(_prefix) ? data.Substring(_prefix.Length) : throw new FormatException();
  }

  private static ConfigurationProtectionFactory Protection()
  {
    var factory = new ConfigurationProtectionFactory();
    factory.RegisterProtection("AlgA", new TaggedProtector("AlgA"));
    factory.RegisterProtection("AlgB", new TaggedProtector("AlgB"));
    return factory;
  }

  private static (JsonConfigurationStorage storage, JsonInMemoryLoader loader) Open(string json)
  {
    var loader = new JsonInMemoryLoader();
    loader.StoreJson(Encoding.UTF8.GetBytes(json));
    return (new JsonConfigurationStorage(loader), loader);
  }

  private static string Out(JsonInMemoryLoader loader) => Encoding.UTF8.GetString(loader.Data);

  [DataContract]
  public class FlatView
  {
    [DataMember(Name = "config_storage")] public string ConfigStorage { get; set; }
    [DataMember(Name = "security")] public string Security { get; set; }
    [DataMember(Name = "user")] public string User { get; set; }
    [DataMember(Name = "server")] public string Server { get; set; }
    [DataMember(Name = "device_token")] public string DeviceToken { get; set; }
    [DataMember(Name = "private_key")] public string PrivateKey { get; set; }
    [DataMember(Name = "clone_code")] public string CloneCode { get; set; }
    [DataMember(Name = "users")] public object[] Users { get; set; }
    [DataMember(Name = "devices")] public object[] Devices { get; set; }
  }

  [Fact]
  public void TestFlatPlainLoad()
  {
    var (storage, _) = Open(FlatPlainJson);
    var cfg = storage.Get();
    Assert.Equal("user@company.com", cfg.LastLogin);
    Assert.Equal("company.com", cfg.LastServer);
    var uc = cfg.Users.Get("user@company.com");
    Assert.NotNull(uc);
    Assert.Equal("tok1", uc.LastDevice.DeviceToken);
    var dc = cfg.Devices.Get("tok1");
    Assert.NotNull(dc);
    Assert.Equal(PlainKey.Base64UrlDecode(), dc.DeviceKey);
    Assert.Equal("cc1", dc.ServerInfo.Get("company.com").CloneCode);
  }

  [Fact]
  public void TestFlatPlainRoundTripStaysFlat()
  {
    var (storage, loader) = Open(FlatPlainJson);
    storage.Put(storage.Get());
    var view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Equal("file", view.ConfigStorage);
    Assert.Equal("tok1", view.DeviceToken);
    Assert.Equal(PlainKey, view.PrivateKey);
    Assert.Equal("cc1", view.CloneCode);
    Assert.Equal("user@company.com", view.User);
    Assert.Null(view.Security);
    Assert.Null(view.Users);
    Assert.Null(view.Devices);
  }

  [Fact]
  public void TestFlatEncryptedLoadAndRoundTrip()
  {
    var (storage, loader) = Open(FlatEncryptedJson);
    storage.ConfigurationProtection = Protection();
    var cfg = storage.Get();
    var dc = cfg.Devices.Get("tok1");
    Assert.Equal(PlainKey.Base64UrlDecode(), dc.DeviceKey);
    Assert.Equal("cc1", dc.ServerInfo.Get("company.com").CloneCode);

    storage.Put(cfg);
    var view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Equal("AlgA", view.Security);
    Assert.Equal("enc-AlgA:" + PlainKey, view.PrivateKey);
    Assert.Equal("enc-AlgA:cc1", view.CloneCode);
  }

  [Fact]
  public void TestFlatUnknownFieldsPreserved()
  {
    var (storage, loader) = Open(FlatPlainJson.Replace("\"config_storage\": \"file\",",
      "\"config_storage\": \"file\", \"custom_flag\": \"keep-me\","));
    storage.Put(storage.Get());
    Assert.Contains("custom_flag", Out(loader));
    Assert.Contains("keep-me", Out(loader));
  }

  [Fact]
  public void TestFlatMissingFields()
  {
    var (storage, loader) = Open("""{ "config_storage": "file" }""");
    var cfg = storage.Get();
    Assert.Null(cfg.LastLogin);
    Assert.Null(cfg.Devices.Get("tok1"));

    // device without clone_code / user
    (storage, loader) = Open("""{ "config_storage": "file", "device_token": "tok1", "private_key": "FrbPZYhfuch-qZR2wWgTIBa0FH0VimVm2hZwbX5BRPU" }""");
    cfg = storage.Get();
    var dc = cfg.Devices.Get("tok1");
    Assert.NotNull(dc);
    Assert.Empty(dc.ServerInfo.List);
    Assert.Empty(cfg.Users.List);
    storage.Put(cfg);
    var view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Equal("tok1", view.DeviceToken);
    Assert.Null(view.CloneCode);
    Assert.Null(view.User);
  }

  [Fact]
  public void TestStandardFormatPreserved()
  {
    var (storage, loader) = Open(ConfigJson);
    storage.Put(storage.Get());
    var view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Null(view.ConfigStorage);
    Assert.Null(view.DeviceToken);
    Assert.Null(view.PrivateKey);
    Assert.NotNull(view.Users);
    Assert.NotNull(view.Devices);
  }

  // ---- Format detection ----

  [Fact]
  public void TestLoneDeviceTokenIsNotFlat()
  {
    // A single top-level device_token is not a strong enough flat signal.
    var (storage, loader) = Open("""{ "device_token": "tok1" }""");
    var cfg = storage.Get();
    Assert.Null(cfg.Devices.Get("tok1"));
    storage.Put(cfg);
    // Written back as a standard file; the stray key survives only as an unknown field.
    Assert.Null(JsonUtils.ParseJson<FlatView>(loader.Data).ConfigStorage);
    Assert.Contains("tok1", Out(loader));
  }

  [Fact]
  public void TestStandardKeysWithDeviceTokenStayStandard()
  {
    var json = ConfigJson.Replace("\"security\": false,", "\"security\": false, \"device_token\": \"stray\",");
    var (storage, _) = Open(json);
    var cfg = storage.Get();
    Assert.NotNull(cfg.Users.Get(UserName));
    Assert.NotNull(cfg.Devices.Get(DeviceToken));
  }

  [Fact]
  public void TestAmbiguousFlatAndStandardIsRejected()
  {
    var json = ConfigJson.Replace("\"security\": false,", "\"security\": false, \"config_storage\": \"file\",");
    var (storage, loader) = Open(json);
    var cfg = storage.Get();
    // Rejected: load falls back to an empty configuration instead of guessing.
    Assert.Null(cfg.Users.Get(UserName));
    Assert.Null(cfg.Devices.Get(DeviceToken));
    // The file on disk is not touched by a load.
    Assert.Contains("config_storage", Out(loader));
    Assert.Contains("last_login", Out(loader));
  }

  [Fact]
  public void TestPutDoesNotOverwriteAmbiguousConfiguration()
  {
    var json = ConfigJson.Replace("\"security\": false,", "\"security\": false, \"config_storage\": \"file\",");
    var (storage, loader) = Open(json);
    var cfg = storage.Get();

    Assert.Throws<InvalidDataException>(() => storage.Put(cfg));
    Assert.Equal(json, Out(loader));
  }

  // ---- Security algorithm handling for flat files ----

  [Fact]
  public void TestFlatKeepsFileAlgorithmWhenNoneConfigured()
  {
    var (storage, loader) = Open(FlatEncryptedJson);
    storage.ConfigurationProtection = Protection();
    storage.Put(storage.Get());
    var view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Equal("AlgA", view.Security);
    Assert.StartsWith("enc-AlgA:", view.PrivateKey);
  }

  [Fact]
  public void TestFlatExplicitAlgorithmReplacesFileAlgorithmConsistently()
  {
    // File is AlgA, caller explicitly configures AlgB: the file is re-encrypted with AlgB
    // as a whole (label and ciphertext agree, never double-wrapped or mixed).
    var (storage, loader) = Open(FlatEncryptedJson);
    storage.ConfigurationProtection = Protection();
    storage.SecurityAlgorithm = "AlgB";
    var cfg = storage.Get();
    Assert.Equal("cc1", cfg.Devices.Get("tok1").ServerInfo.Get("company.com").CloneCode);
    storage.Put(cfg);

    var view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Equal("AlgB", view.Security);
    Assert.Equal("enc-AlgB:" + PlainKey, view.PrivateKey);
    Assert.Equal("enc-AlgB:cc1", view.CloneCode);

    // and it is readable again with the same configuration
    var again = storage.Get();
    Assert.Equal(PlainKey.Base64UrlDecode(), again.Devices.Get("tok1").DeviceKey);
  }

  [Fact]
  public void TestFlatSkipSecurityDoesNotSubstituteAlgorithm()
  {
    var (storage, loader) = Open(FlatEncryptedJson);
    storage.ConfigurationProtection = Protection();
    storage.SecurityAlgorithm = "AlgB";
    storage.SkipSecurity = true;
    storage.Put(storage.Get());
    var view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Null(view.Security);
    Assert.Equal(PlainKey, view.PrivateKey);
    Assert.Equal("cc1", view.CloneCode);
  }

  [Fact]
  public void TestFlatPlainFileIsEncryptedOnlyWhenAlgorithmConfigured()
  {
    var (storage, loader) = Open(FlatPlainJson);
    storage.ConfigurationProtection = Protection();
    storage.Put(storage.Get());
    var view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Null(view.Security);
    Assert.Equal(PlainKey, view.PrivateKey);

    (storage, loader) = Open(FlatPlainJson);
    storage.ConfigurationProtection = Protection();
    storage.SecurityAlgorithm = "AlgB";
    storage.Put(storage.Get());
    view = JsonUtils.ParseJson<FlatView>(loader.Data);
    Assert.Equal("AlgB", view.Security);
    Assert.Equal("enc-AlgB:" + PlainKey, view.PrivateKey);
  }

  [DataContract]
  public class B
  {
    [DataMember(Name="vault_only")]
    public bool VaultOnly { get; set; }
  }

  [DataContract]
  public class A
  {
    [DataMember(Name = "security")]
    public bool Security { get; set; }
    
    [DataMember(Name = "users")]
    public B[] Users { get; set; }
  }

  private const string ServerName = "company.com";
  private const string UserName = "user@company.com";
  private const string UserPassword = "password";
  private const string DeviceToken = "0_XjvsDFnN2PaZSfKThADQ924HGE4dfvedNu15uJldJeHA";

  private const string ConfigJson = 
    """
    {
      "security": false,
      "devices": [
        {
          "device_token": "0_XjvsDFnN2PaZSfKThADQ924HGE4dfvedNu15uJldJeHA",
          "private_key": "FrbPZYhfuch-qZR2wWgTIBa0FH0VimVm2hZwbX5BRPU",
          "server_info": [
            {
              "clone_code": "62hNPvSGupRy62fyllHx2Q",
              "server": "company.com"
            }
          ]
        }
      ],
      "last_login": "user@company.com",
      "last_server": "company.com",
      "servers": [
        {
          "server": "company.com",
          "server_key_id": 13
        }
      ],
      "users": [
        {
          "last_device": {
            "device_token": "0_XjvsDFnN2PaZSfKThADQ924HGE4dfvedNu15uJldJeHA"
          },
          "server": "company.com",
          "password": "password",
          "user": "user@company.com",
          "vault_only": true
        }
      ]
    }
    """;
}