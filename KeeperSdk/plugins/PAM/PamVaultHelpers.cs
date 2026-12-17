using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Utils;
using KeeperSecurity.Vault;

namespace KeeperSecurity.Plugins.PAM
{
  internal sealed class PamFieldEditException : Exception
  {
    internal PamFieldEditException(string message) : base(message) { }
  }

  internal sealed class PamRecordLookupException : InvalidOperationException
  {
    internal PamRecordLookupException(string message) : base(message) { }
  }

  /// <summary>
  /// Folder display info for PAM configuration list/detail output.
  /// </summary>
  public sealed class PamConfigurationFolderInfo
  {
    public string Uid { get; set; }
    public string Name { get; set; }
    public bool IsNsf { get; set; }
  }

  /// <summary>
  /// Shared lookups for PAM rotation/config. Checks classic vault first, then NSF.
  /// Resolves classic vault and Nested Shared Folder (NSF) records/folders.
  /// </summary>
  public static class PamVaultHelpers
  {
    // Used only when the vault has no schema for this record type.
    private static readonly HashSet<string> SeedFieldFallbackTypes = new(StringComparer.Ordinal)
    {
      "pamDatabase", "pamDirectory", "pamMachine", PamRecordTypes.RemoteBrowser,
    };

    internal static void AddFieldPerSchema(
      VaultOnline vault, TypedRecord record, ITypedField field, ISet<string> fallbackFieldsTypes)
    {
      var inFields = vault != null
                     && vault.TryGetRecordTypeByName(record.TypeName, out var schema)
                     && schema?.Fields != null
        ? schema.Fields.Any(x => string.Equals(x.FieldName, field.FieldName, StringComparison.OrdinalIgnoreCase))
        : PamRecordTypes.IsOfType(record.TypeName, fallbackFieldsTypes);

      if (inFields)
      {
        record.Fields.Add(field);
      }
      else
      {
        record.Custom.Add(field);
      }
    }

    internal static bool EnsureTrafficEncryptionSeed(VaultOnline vault, TypedRecord record)
    {
      if (record.FindTypedField("trafficEncryptionSeed", null, out var existing))
      {
        if (existing is not TypedField<string> seedField)
        {
          throw new PamFieldEditException($"Unable to update traffic encryption seed on record {record.Uid}: field has an unexpected type.");
        }

        if (existing.Count > 0 && !string.IsNullOrEmpty(existing.GetValueAt(0)?.ToString()))
        {
          return false;
        }

        var replacement = Convert.ToBase64String(CryptoUtils.GetRandomBytes(32));
        seedField.TypedValue = replacement;

        return true;
      }

      var seed = Convert.ToBase64String(CryptoUtils.GetRandomBytes(32));
      AddFieldPerSchema(vault, record,
        new TypedField<string>("trafficEncryptionSeed") { Values = { seed } },
        SeedFieldFallbackTypes);
      return true;
    }

    internal static bool EnsureRemoteBrowserSettings(
      VaultOnline vault, TypedRecord record,
      out TypedField<FieldPamRemoteBrowserSettings> settingsField,
      out FieldPamRemoteBrowserConnectionSettings connection,
      bool ensureProtocol = true)
    {
      var dirty = false;
      if (record.FindTypedField("pamRemoteBrowserSettings", null, out var field))
      {
        if (field is not TypedField<FieldPamRemoteBrowserSettings> typed)
        {
          throw new PamFieldEditException(
            $"Unable to edit remote browser settings on record {record.Uid}: field has an unexpected type.");
        }

        settingsField = typed;
        var settings = typed.Values.FirstOrDefault() ?? new FieldPamRemoteBrowserSettings();
        if (typed.Values.Count == 0)
        {
          typed.Values.Add(settings);
          dirty = true;
        }

        if (settings.Connection == null)
        {
          settings.Connection = new FieldPamRemoteBrowserConnectionSettings
          {
            Protocol = ensureProtocol ? "http" : null,
          };
          dirty = true;
        }
        else if (ensureProtocol && string.IsNullOrEmpty(settings.Connection.Protocol))
        {
          settings.Connection.Protocol = "http";
          dirty = true;
        }

        connection = settings.Connection;
        return dirty;
      }

      connection = new FieldPamRemoteBrowserConnectionSettings
      {
        Protocol = ensureProtocol ? "http" : null,
        HttpCredentialsUid = ensureProtocol ? "" : null,
      };
      settingsField = new TypedField<FieldPamRemoteBrowserSettings>("pamRemoteBrowserSettings")
      {
        Values = { new FieldPamRemoteBrowserSettings { Connection = connection } },
      };
      AddFieldPerSchema(vault, record, settingsField, PamRecordTypes.RemoteBrowserIsolation);
      return true;
    }

    public static Dictionary<string, TypedRecord> GetConfigurationRecords(VaultOnline vault)
    {
      if (vault == null)
      {
        return new Dictionary<string, TypedRecord>(StringComparer.Ordinal);
      }

      return EnumerateTypedRecords(vault)
        .Where(x => !string.IsNullOrEmpty(x.Uid))
        .Where(x => PamRecordTypes.Configuration.Contains(x.TypeName ?? ""))
        .GroupBy(x => x.Uid, StringComparer.Ordinal)
        .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
    }

    public static TypedRecord ResolveRecord(VaultOnline vault, string identifier, IEnumerable<string> allowedTypes)
    {
      if (vault == null || string.IsNullOrWhiteSpace(identifier))
      {
        return null;
      }

      var trimmed = identifier.Trim();
      var allowed = allowedTypes == null
        ? null
        : new HashSet<string>(allowedTypes, StringComparer.Ordinal);

      if (TryGetTypedRecord(vault, trimmed, out var typedByUid))
      {
        if (allowed == null || allowed.Contains(typedByUid.TypeName ?? string.Empty))
        {
          return typedByUid;
        }

        return null;
      }

      // A title shared by classic and NSF records is ambiguous. Require a UID rather than
      // silently targeting one store based on cache order.
      var matches = EnumerateTypedRecords(vault)
        .Where(x => allowed == null || allowed.Contains(x.TypeName ?? string.Empty))
        .Where(x => string.Equals(x.Title, trimmed, StringComparison.OrdinalIgnoreCase))
        .ToList();

      if (matches.Count == 1)
      {
        return matches[0];
      }

      if (matches.Count > 1)
      {
        throw new PamRecordLookupException($"Record name '{identifier}' is not unique. Use record UID.");
      }

      return null;
    }

    internal static async Task<TypedRecord> ResolveRecordForEditAsync(
      VaultOnline vault, string identifier, IEnumerable<string> allowedTypes)
    {
      if (TryGetTypedRecord(vault, identifier, out var byUid))
      {
        return byUid;
      }
      var record = ResolveRecord(vault, identifier, allowedTypes);
      if (record != null || vault == null || string.IsNullOrWhiteSpace(identifier))
      {
        return record;
      }

      await vault.SyncDown().ConfigureAwait(false);
      return TryGetTypedRecord(vault, identifier, out byUid)
        ? byUid
        : ResolveRecord(vault, identifier, allowedTypes);
    }

    public static SharedFolder FindSharedFolderForRecord(VaultOnline vault, string recordUid, string folderUidHint = null)
    {
      if (vault == null || string.IsNullOrEmpty(recordUid))
      {
        return null;
      }

      if (!string.IsNullOrEmpty(folderUidHint)
          && vault.TryGetSharedFolder(folderUidHint, out var hinted)
          && hinted.RecordPermissions.Any(x => x.RecordUid == recordUid))
      {
        return hinted;
      }

      return vault.SharedFolders.FirstOrDefault(sf =>
        sf.RecordPermissions.Any(x => x.RecordUid == recordUid));
    }

    public static string FindRecordFolderUid(VaultOnline vault, string recordUid, string folderUidHint = null)
    {
      if (vault == null || string.IsNullOrEmpty(recordUid))
      {
        return null;
      }

      var treeFound = FindInFolder(vault, vault.RootFolder, recordUid);
      if (!string.IsNullOrEmpty(treeFound))
      {
        return treeFound;
      }

      var classic = PickContainingFolder(FindAllContainingFolders(vault, recordUid), folderUidHint);
      if (!string.IsNullOrEmpty(classic))
      {
        return classic;
      }

      return vault.GetKeeperNSFFoldersForRecord(recordUid).FirstOrDefault();
    }

    /// <summary>
    /// Resolves the source folder for moving a record. Records in the vault cache with no folder
    /// links fall back to the vault root.
    /// </summary>
    public static string ResolveRecordSourceFolderUid(VaultOnline vault, string recordUid)
    {
      var folderUid = FindRecordFolderUid(vault, recordUid);
      if (!string.IsNullOrEmpty(folderUid))
      {
        return folderUid;
      }

      if (vault != null
          && !vault.TryGetKeeperRecord(recordUid, out _)
          && IsKeeperNSFRecord(vault, recordUid))
      {
        return null;
      }

      return vault != null && vault.TryGetKeeperRecord(recordUid, out _)
        ? vault.RootFolder.FolderUid
        : null;
    }

    /// <summary>
    /// Resolves the folder UID for deleting a record. Falls back to root_folder
    /// when a record exists in record_cache but has no folder link, and shared-folder permission
    /// lookup when pamResources.folderUid is available.
    /// </summary>
    public static string ResolveRecordDeleteFolderUid(VaultOnline vault, string recordUid, string folderUidHint = null)
    {
      if (vault == null || string.IsNullOrEmpty(recordUid))
      {
        return null;
      }

      var folderUid = FindRecordFolderUid(vault, recordUid, folderUidHint);
      if (!string.IsNullOrEmpty(folderUid))
      {
        return folderUid;
      }

      var sharedFolder = FindSharedFolderForRecord(vault, recordUid, folderUidHint);
      if (sharedFolder != null)
      {
        if (vault.TryGetFolder(sharedFolder.Uid, out var sfFolder))
        {
          return sfFolder.FolderUid;
        }

        return sharedFolder.Uid;
      }

      return ResolveRecordSourceFolderUid(vault, recordUid);
    }

    /// <summary>
    /// Finds shared folders that contain the record via folder links.
    /// </summary>
    public static IList<SharedFolder> FindParentTopSharedFolders(VaultOnline vault, string recordUid)
    {
      var sharedFolders = new List<SharedFolder>();
      if (vault == null || string.IsNullOrEmpty(recordUid))
      {
        return sharedFolders;
      }

      var seen = new HashSet<string>(StringComparer.Ordinal);
      foreach (var folder in FindAllContainingFolders(vault, recordUid))
      {
        SharedFolder sharedFolder = null;
        if (folder.FolderType == FolderType.SharedFolder)
        {
          vault.TryGetSharedFolder(folder.FolderUid, out sharedFolder);
        }
        else if (folder.FolderType == FolderType.SharedFolderFolder
                 && !string.IsNullOrEmpty(folder.SharedFolderUid))
        {
          vault.TryGetSharedFolder(folder.SharedFolderUid, out sharedFolder);
        }

        if (sharedFolder != null && seen.Add(sharedFolder.Uid))
        {
          sharedFolders.Add(sharedFolder);
        }
      }

      return sharedFolders;
    }

    /// <summary>
    /// Deletes a PAM configuration record from classic vault or NSF.
    /// </summary>
    public static async Task DeletePamConfigurationRecordAsync(VaultOnline vault, string configurationUid)
    {
      if (vault == null || string.IsNullOrEmpty(configurationUid))
      {
        throw new ArgumentException("Configuration UID is required.", nameof(configurationUid));
      }

      if (IsKeeperNSFRecord(vault, configurationUid))
      {
        var folderUid = vault.GetKeeperNSFFoldersForRecord(configurationUid).FirstOrDefault();
        var result = await vault.RemoveKeeperNSFRecords(
          new[]
          {
            new KeeperNSFRecordRemoval
            {
              RecordUid = configurationUid,
              FolderUid = folderUid,
              Operation = KeeperNSFRecordRemoveOperation.OwnerTrash,
            },
          }).ConfigureAwait(false);

        if (!result.Confirmed)
        {
          throw new InvalidOperationException(
            $"PAM Configuration NSF removal was not confirmed for \"{configurationUid}\".");
        }

        return;
      }

      if (!EnsureKeeperRecordLoaded(vault, configurationUid))
      {
        throw new InvalidOperationException($"Configuration \"{configurationUid}\" not found");
      }

      var paths = BuildRecordRemovePaths(vault, configurationUid);
      if (paths.Count == 0)
      {
        throw new InvalidOperationException($"Could not resolve folder for configuration \"{configurationUid}\"");
      }

      await vault.DeleteVaultObjects(paths, forceDelete: true);
    }

    /// <summary>
    /// Deletes a vault record. Falls back to root_folder.
    /// </summary>
    public static async Task DeleteRecordAsync(
      VaultOnline vault,
      string recordUid,
      bool forceDelete = false)
    {
      if (vault == null || string.IsNullOrEmpty(recordUid))
      {
        throw new ArgumentException("Record UID is required.", nameof(recordUid));
      }

      if (!EnsureKeeperRecordLoaded(vault, recordUid))
      {
        throw new InvalidOperationException($"Record \"{recordUid}\" not found");
      }

      var paths = BuildRecordRemovePaths(vault, recordUid);
      if (paths.Count == 0)
      {
        throw new InvalidOperationException($"Could not resolve folder for record \"{recordUid}\"");
      }

      await vault.DeleteVaultObjects(paths, forceDelete);
    }

    public static SharedFolder GetConfigurationSharedFolder(VaultOnline vault, TypedRecord config)
    {
      if (vault == null || config == null)
      {
        return null;
      }

      return FindParentTopSharedFolders(vault, config.Uid).FirstOrDefault();
    }

    /// <summary>
    /// Returns classic shared folder or NSF folder display info for a PAM configuration.
    /// </summary>
    public static bool TryGetConfigurationFolderInfo(
      VaultOnline vault,
      TypedRecord config,
      out PamConfigurationFolderInfo folderInfo)
    {
      folderInfo = null;
      if (vault == null || config == null || string.IsNullOrEmpty(config.Uid))
      {
        return false;
      }

      var sharedFolder = GetConfigurationSharedFolder(vault, config)
                        ?? FindSharedFolderForRecord(vault, config.Uid);
      if (sharedFolder != null)
      {
        folderInfo = new PamConfigurationFolderInfo
        {
          Uid = sharedFolder.Uid,
          Name = sharedFolder.Name ?? string.Empty,
          IsNsf = false,
        };
        return true;
      }

      var facadeFolderUid = new PamConfigurationFacade(config).FolderUid;
      if (!string.IsNullOrEmpty(facadeFolderUid)
          && vault.TryGetKeeperNSFFolder(facadeFolderUid, out var nsfByFacade)
          && nsfByFacade != null)
      {
        folderInfo = new PamConfigurationFolderInfo
        {
          Uid = nsfByFacade.FolderUid,
          Name = nsfByFacade.Name ?? string.Empty,
          IsNsf = true,
        };
        return true;
      }

      foreach (var nsfFolderUid in vault.GetKeeperNSFFoldersForRecord(config.Uid))
      {
        if (vault.TryGetKeeperNSFFolder(nsfFolderUid, out var nsfFolder) && nsfFolder != null)
        {
          folderInfo = new PamConfigurationFolderInfo
          {
            Uid = nsfFolder.FolderUid,
            Name = nsfFolder.Name ?? string.Empty,
            IsNsf = true,
          };
          return true;
        }
      }

      return false;
    }

    public static bool IsConfigurationInSharedFolder(VaultOnline vault, TypedRecord config)
    {
      return TryGetConfigurationFolderInfo(vault, config, out _);
    }

    public static void WarnConfigurationHasNoFolder(TypedRecord config)
    {
      if (config == null)
      {
        return;
      }

      Console.WriteLine(
        $"Warning: Following configuration has no folder: UID: {config.Uid}, Title: {config.Title}");
    }

    /// <summary>
    /// pamResources.folderUid is the top-level shared folder UID, or NSF folder UID.
    /// </summary>
    public static string ResolvePamResourcesFolderUid(VaultOnline vault, string destinationFolderUid)
    {
      if (vault == null || string.IsNullOrEmpty(destinationFolderUid))
      {
        return null;
      }

      if (vault.TryGetSharedFolder(destinationFolderUid, out _))
      {
        return destinationFolderUid;
      }

      if (vault.TryGetKeeperNSFFolder(destinationFolderUid, out _))
      {
        return destinationFolderUid;
      }

      if (vault.TryGetFolder(destinationFolderUid, out var folderNode))
      {
        return ResolveSharedFolderUid(vault, folderNode) ?? destinationFolderUid;
      }

      return destinationFolderUid;
    }

    /// <summary>
    /// Resolves classic shared folder or NSF folder UID for PAM configuration placement.
    /// </summary>
    public static string ResolvePamConfigurationFolderUid(
      VaultOnline vault,
      string identifier,
      Func<string, FolderNode> tryResolveFolderNode = null)
    {
      if (vault == null || string.IsNullOrWhiteSpace(identifier))
      {
        return null;
      }

      var trimmed = identifier.Trim();
      if (vault.TryGetSharedFolder(trimmed, out _))
      {
        return trimmed;
      }

      if (vault.TryGetKeeperNSFFolder(trimmed, out var nsfByUid) && nsfByUid != null)
      {
        return nsfByUid.FolderUid;
      }

      var nameMatches = vault.SharedFolders
        .Where(sf => string.Equals(sf.Name, trimmed, StringComparison.OrdinalIgnoreCase))
        .ToList();
      if (nameMatches.Count == 1)
      {
        return nameMatches[0].Uid;
      }

      if (vault.TryResolveKeeperNSFFolder(trimmed, out var nsfByName) && nsfByName != null)
      {
        return nsfByName.FolderUid;
      }

      if (vault.TryGetFolder(trimmed, out var folderByUid) && IsPamSharedFolderDestination(folderByUid))
      {
        return folderByUid.FolderUid;
      }

      var folderByPath = new BatchVaultOperations(vault);
      foreach (var path in GetFolderPathVariants(trimmed))
      {
        var node = tryResolveFolderNode?.Invoke(path) ?? folderByPath.GetFolderByPath(path);
        if (node != null && IsPamConfigurationFolderDestination(vault, node))
        {
          return node.FolderUid;
        }
      }

      return null;
    }

    public static bool IsPamSharedFolderDestination(FolderNode folderNode)
    {
      return folderNode != null
             && folderNode.FolderType is FolderType.SharedFolder or FolderType.SharedFolderFolder;
    }

    public static bool IsPamConfigurationFolderDestination(VaultOnline vault, FolderNode folderNode)
    {
      if (IsPamSharedFolderDestination(folderNode))
      {
        return true;
      }

      return vault != null
             && folderNode != null
             && !string.IsNullOrEmpty(folderNode.FolderUid)
             && vault.TryGetKeeperNSFFolder(folderNode.FolderUid, out _);
    }

    public static bool IsKeeperNSFFolder(VaultOnline vault, string folderUid)
    {
      return vault != null
             && !string.IsNullOrEmpty(folderUid)
             && vault.TryGetKeeperNSFFolder(folderUid, out _);
    }

    public static string ResolveSharedFolderUid(VaultOnline vault, FolderNode folderNode)
    {
      if (vault == null || folderNode == null)
      {
        return null;
      }

      if (folderNode.FolderType == FolderType.SharedFolder)
      {
        return folderNode.FolderUid;
      }

      if (!string.IsNullOrEmpty(folderNode.SharedFolderUid))
      {
        return folderNode.SharedFolderUid;
      }

      return null;
    }

    /// <summary>
    /// Places a PAM configuration into a classic shared folder or NSF folder.
    /// </summary>
    public static async Task PlacePamConfigurationInFolderAsync(
      VaultOnline vault,
      TypedRecord record,
      string destinationFolderUid)
    {
      if (vault == null || record == null || string.IsNullOrEmpty(destinationFolderUid))
      {
        return;
      }

      if (IsKeeperNSFFolder(vault, destinationFolderUid))
      {
        if (IsKeeperNSFRecord(vault, record.Uid))
        {
          var currentFolders = vault.GetKeeperNSFFoldersForRecord(record.Uid).ToList();
          if (currentFolders.Any(x => string.Equals(x, destinationFolderUid, StringComparison.Ordinal)))
          {
            return;
          }

          await vault.LinkKeeperNSFRecordToFolder(record.Uid, destinationFolderUid).ConfigureAwait(false);
          return;
        }

        throw new InvalidOperationException(
          "Cannot move a classic PAM configuration into an NSF folder. Create the configuration in the NSF folder.");
      }

      vault.CacheKeeperRecord(record);
      var sourceFolderUid = ResolveRecordSourceFolderUid(vault, record.Uid);
      if (sourceFolderUid == null)
      {
        throw new VaultException("Cannot move PAM configuration: record is not initialized.");
      }

      if (string.Equals(sourceFolderUid, destinationFolderUid, StringComparison.Ordinal))
      {
        return;
      }

      await vault.MoveRecordToFolder(
        new RecordPath { RecordUid = record.Uid, FolderUid = sourceFolderUid },
        destinationFolderUid).ConfigureAwait(false);
    }

    public static bool TryGetUserRecord(VaultOnline vault, string recordUid, out TypedRecord record)
    {
      record = null;
      try
      {
        record = ResolveRecord(vault, recordUid, new[] { "pamUser" });
        return record != null;
      }
      catch (InvalidOperationException)
      {
        record = null;
        return false;
      }
    }


    /// <summary>
    /// Resolves a classic or NSF folder by UID or unique name.
    /// </summary>
    public static bool TryResolveFolder(VaultOnline vault, string identifier, out FolderNode folder)
    {
      folder = null;
      if (vault == null || string.IsNullOrWhiteSpace(identifier))
      {
        return false;
      }

      var trimmed = identifier.Trim();
      if (vault.TryGetFolder(trimmed, out folder) && folder != null)
      {
        return true;
      }

      return vault.TryResolveKeeperNSFFolder(trimmed, out folder) && folder != null;
    }

    /// <summary>
    /// Looks up a folder node in classic or NSF trees by UID.
    /// </summary>
    public static bool TryGetFolderNode(VaultOnline vault, string folderUid, out FolderNode folder)
    {
      folder = null;
      if (vault == null || string.IsNullOrEmpty(folderUid))
      {
        return false;
      }

      if (vault.TryGetFolder(folderUid, out folder) && folder != null)
      {
        return true;
      }

      return vault.TryGetKeeperNSFFolder(folderUid, out folder) && folder != null;
    }


    public static void CollectFolderSubtree(VaultOnline vault, FolderNode folder, ISet<string> folderUids)
    {
      if (vault == null || folder == null || folderUids == null)
      {
        return;
      }

      if (!string.IsNullOrEmpty(folder.FolderUid))
      {
        folderUids.Add(folder.FolderUid);
      }

      foreach (var subfolderUid in folder.Subfolders ?? Array.Empty<string>())
      {
        if (TryGetFolderNode(vault, subfolderUid, out var child))
        {
          CollectFolderSubtree(vault, child, folderUids);
        }
      }
    }

    public static IEnumerable<string> EnumerateFolderRecordUids(VaultOnline vault, FolderNode folder)
    {
      if (vault == null || folder == null)
      {
        yield break;
      }

      foreach (var recordUid in folder.Records ?? Array.Empty<string>())
      {
        if (!string.IsNullOrEmpty(recordUid))
        {
          yield return recordUid;
        }
      }

      foreach (var subfolderUid in folder.Subfolders ?? Array.Empty<string>())
      {
        if (TryGetFolderNode(vault, subfolderUid, out var child))
        {
          foreach (var uid in EnumerateFolderRecordUids(vault, child))
          {
            yield return uid;
          }
        }
      }
    }

    /// <summary>
    /// Phrases from set_record_rotation when NSF revision is wrong.
    /// </summary>
    public static bool IsUnsupportedRotationRevisionError(string message)
    {
      if (string.IsNullOrEmpty(message))
      {
        return false;
      }

      foreach (var marker in UnsupportedRotationRevisionMarkers)
      {
        if (message.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
        {
          return true;
        }
      }

      return false;
    }

    private static readonly string[] UnsupportedRotationRevisionMarkers =
    {
      "mismatched_revision_blocking_update",
      "revision does not correspond to the rotation entry",
      "revision 0 less than",
    };

    /// <summary>
    /// True if this UID is an NSF record (in NSF cache, not classic KeeperRecords).
    /// Callers use this for Coming soon / sync gating.
    /// </summary>
    public static bool IsKeeperNSFRecord(VaultOnline vault, string recordUid)
    {
      return vault != null
             && !string.IsNullOrEmpty(recordUid)
             && vault.TryGetKeeperNSFRecord(recordUid, out _);
    }

    private static IEnumerable<string> GetFolderPathVariants(string path)
    {
      yield return path;

      var backslashPath = path.Replace('/', BatchVaultOperations.PathDelimiter);
      if (!string.Equals(backslashPath, path, StringComparison.Ordinal))
      {
        yield return backslashPath;
      }

      if (!path.StartsWith("/") && !path.StartsWith("\\"))
      {
        yield return "/" + path;
        yield return BatchVaultOperations.PathDelimiter + backslashPath.TrimStart(BatchVaultOperations.PathDelimiter);
      }
    }

    private static List<RecordPath> BuildRecordRemovePaths(VaultOnline vault, string recordUid)
    {
      var containingFolders = FindAllContainingFolders(vault, recordUid);
      if (containingFolders.Count > 0)
      {
        return containingFolders
          .Select(f => new RecordPath { RecordUid = recordUid, FolderUid = f.FolderUid })
          .ToList();
      }

      if (EnsureKeeperRecordLoaded(vault, recordUid))
      {
        return new List<RecordPath>
        {
          new RecordPath { RecordUid = recordUid, FolderUid = vault.RootFolder.FolderUid },
        };
      }

      return new List<RecordPath>();
    }

    private static bool EnsureKeeperRecordLoaded(VaultOnline vault, string recordUid)
    {
      return vault.TryGetKeeperRecord(recordUid, out _)
             || vault.TryLoadKeeperRecord(recordUid, out _)
             || IsKeeperNSFRecord(vault, recordUid);
    }

    private static List<FolderNode> FindAllContainingFolders(VaultOnline vault, string recordUid)
    {
      return Enumerable.Repeat(vault.RootFolder, 1)
        .Concat(vault.Folders)
        .Where(f => f.Records != null && f.Records.Contains(recordUid))
        .ToList();
    }

    private static string PickContainingFolder(IReadOnlyList<FolderNode> containingFolders, string folderUidHint)
    {
      if (containingFolders == null || containingFolders.Count == 0)
      {
        return null;
      }

      if (containingFolders.Count == 1)
      {
        return containingFolders[0].FolderUid;
      }

      if (!string.IsNullOrEmpty(folderUidHint))
      {
        var hinted = containingFolders.FirstOrDefault(f =>
          string.Equals(f.FolderUid, folderUidHint, StringComparison.Ordinal)
          || string.Equals(f.SharedFolderUid, folderUidHint, StringComparison.Ordinal));
        if (hinted != null)
        {
          return hinted.FolderUid;
        }
      }

      return (containingFolders.FirstOrDefault(f => f.FolderType == FolderType.UserFolder)
              ?? containingFolders[0]).FolderUid;
    }

    private static string FindInFolder(VaultOnline vault, FolderNode folder, string recordUid)
    {
      if (folder.Records.Contains(recordUid))
      {
        return folder.FolderUid;
      }

      foreach (var subUid in folder.Subfolders)
      {
        if (!vault.TryGetFolder(subUid, out var subFolder))
        {
          continue;
        }

        var found = FindInFolder(vault, subFolder, recordUid);
        if (!string.IsNullOrEmpty(found))
        {
          return found;
        }
      }

      return null;
    }

    private static IEnumerable<TypedRecord> EnumerateTypedRecords(VaultOnline vault)
    {
      var seen = new HashSet<string>(StringComparer.Ordinal);

      foreach (var record in EnumerateClassicTypedRecords(vault))
      {
        if (!string.IsNullOrEmpty(record.Uid) && seen.Add(record.Uid))
        {
          yield return record;
        }
      }

      foreach (var typed in EnumerateNsfTypedRecords(vault))
      {
        if (!string.IsNullOrEmpty(typed.Uid) && seen.Add(typed.Uid))
        {
          yield return typed;
        }
      }
    }

    private static IEnumerable<TypedRecord> EnumerateClassicTypedRecords(VaultOnline vault)
    {
      return vault?.KeeperRecords?.OfType<TypedRecord>() ?? Enumerable.Empty<TypedRecord>();
    }

    private static IEnumerable<TypedRecord> EnumerateNsfTypedRecords(VaultOnline vault)
    {
      foreach (var nsf in vault?.KeeperNSFRecordEntries ?? Enumerable.Empty<KeeperNSFRecord>())
      {
        if (VaultExtensions.TryConvertKeeperNSFRecordToTypedRecord(nsf, out var typed)
            && typed != null
            && !string.IsNullOrEmpty(typed.Uid))
        {
          yield return typed;
        }
      }
    }

    /// <summary>
    /// Resolve a typed vault record by UID, loading from storage when it is not yet decrypted in memory.
    /// </summary>
    public static bool TryGetTypedRecord(VaultOnline vault, string recordUid, out TypedRecord record)
    {
      record = null;
      if (vault == null || string.IsNullOrEmpty(recordUid))
      {
        return false;
      }

      if (vault.TryGetKeeperRecord(recordUid, out var keeper))
      {
        if (keeper is TypedRecord typed)
        {
          record = typed;
          return true;
        }

        if (vault.TryLoadKeeperRecord(recordUid, out keeper) && keeper is TypedRecord loaded)
        {
          record = loaded;
          return true;
        }
      }

      if (vault.TryGetKeeperNSFRecord(recordUid, out var nsf)
          && VaultExtensions.TryConvertKeeperNSFRecordToTypedRecord(nsf, out record)
          && record != null)
      {
        return true;
      }

      return false;
    }

    /// <summary>
    /// Gets a record key from either the classic vault record cache or the NSF record cache.
    /// </summary>
    public static bool TryGetRecordKey(VaultOnline vault, string recordUid, out byte[] recordKey)
    {
      recordKey = null;
      if (vault == null || string.IsNullOrWhiteSpace(recordUid))
      {
        return false;
      }

      var trimmedUid = recordUid.Trim();
      if (TryGetTypedRecord(vault, trimmedUid, out var typed)
          && typed?.RecordKey != null
          && typed.RecordKey.Length > 0)
      {
        recordKey = typed.RecordKey;
        return true;
      }

      if (vault.TryGetKeeperNSFRecord(trimmedUid, out var nsfRecord)
          && nsfRecord?.RecordKey != null
          && nsfRecord.RecordKey.Length > 0)
      {
        recordKey = nsfRecord.RecordKey;
        return true;
      }

      return false;
    }

    /// <summary>
    /// Read the <c>pamResources</c> field from a PAM configuration record by UID.
    /// </summary>
    public static bool TryGetPamResources(VaultOnline vault, string configUid, out FieldPamResources resources)
    {
      resources = null;
      if (vault == null || string.IsNullOrEmpty(configUid))
      {
        return false;
      }

      if (!TryGetTypedRecord(vault, configUid, out var config))
      {
        return false;
      }

      return TryGetPamResources(config, out resources);
    }

    /// <summary>
    /// Read the <c>pamResources</c> field from an already-resolved configuration record.
    /// </summary>
    public static bool TryGetPamResources(TypedRecord record, out FieldPamResources resources)
    {
      resources = null;
      if (record == null || !record.FindTypedField("pamResources", null, out var field))
      {
        return false;
      }

      if (field is TypedField<FieldPamResources> typed && typed.Values.Count > 0)
      {
        resources = typed.Values[0];
        return resources != null;
      }

      if (field.ObjectValue is FieldPamResources pam)
      {
        resources = pam;
        return true;
      }

      return false;
    }

    internal static bool IsNsfNoopRecord(KeeperNSFRecord record)
    {
      if (record?.Fields == null)
      {
        return false;
      }

      foreach (var field in record.Fields)
      {
        if (field == null
            || !string.Equals(field.Type, "text", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(field.Label, "NOOP", StringComparison.OrdinalIgnoreCase))
        {
          continue;
        }

        var value = field.Value != null && field.Value.Count > 0 ? field.Value[0] : null;
        return IsNoopFieldValue(value);
      }

      return false;
    }

    internal static bool IsNsfFolderRotateRecord(KeeperNSFRecord record)
    {
      if (record == null)
      {
        return false;
      }

      return record.Version == 3
             && string.Equals(record.Type, "pamUser", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsNoopFieldValue(string value)
    {
      if (bool.TryParse(value, out var result))
      {
        return result;
      }

      return value?.ToLowerInvariant() switch
      {
        "1" or "yes" or "on" => true,
        _ => false
      };
    }
  }
}
