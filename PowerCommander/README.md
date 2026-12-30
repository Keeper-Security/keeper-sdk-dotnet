### Reference Keeper Commander Powershell module
To install PowerCommander from PowerShell Gallery
```
Install-Module -Name PowerCommander
```

To run the PowerCommander module from the source copy PowerCommander\ directory to 
* `%USERPROFILE%\Documents\WindowsPowerShell\Modules` Per User
* `C:\Program Files\WindowsPowerShell\Modules` All users

### SDK runtime dependencies

Keep `zxcvbn-core.dll` alongside `KeeperSdk.dll` in the PowerCommander module folder. The SDK uses zxcvbn internally to estimate master-password strength; PowerCommander calls the SDK API and does not need to reference zxcvbn itself. `PowerCommander.psd1` loads the dependency before `KeeperSdk.dll`.

### QRC support

Power Commander supports **Windows PowerShell 5.1** only (`PowerShellVersion = '5.1'`, `CompatiblePSEditions = @('Desktop')`). It loads `KeeperSdk.dll` (the .NET Standard 2.0 build) and its dependencies from the module directory through `RequiredAssemblies`.

QRC (post-quantum hybrid encryption using ML-KEM) is implemented with BouncyCastle, so it works on 5.1 and the module must include `BouncyCastle.Cryptography.dll` and `System.Numerics.Vectors.dll`. The SDK tries QRC first and falls back to EC encryption if QRC is unavailable or fails. A key mismatch reported by the server (including an unknown or non-EC key ID) disables QRC for that session and retries with EC.

Run `Connect-Keeper -Verbose` to see which encryption mode the SDK used.

### Optional: SQLite vault storage (-UseOfflineStorage)

To persist the vault cache between sessions, use `Connect-Keeper -UseOfflineStorage` (optionally with `-VaultDatabasePath`). Keep `KeeperSdk.dll`, `KeeperBiometrics.dll`, and `zxcvbn-core.dll` in the **PowerCommander module folder**. Copy the **same SQLite assemblies Commander uses** into `PowerCommander\StorageUtils\` (validated and loaded only when you use `-UseOfflineStorage`):

- `Microsoft.Data.Sqlite.dll`
- `SQLitePCLRaw.batteries_v2.dll`, `SQLitePCLRaw.core.dll`, `SQLitePCLRaw.provider.e_sqlite3.dll`
- Native library: `e_sqlite3.dll`

Put **only** these files in `StorageUtils` — not `KeeperSdk.dll`, `*.pdb`, or a full `dotnet publish` output. 

Offline storage checks **only** these files (Windows). Copy them from a **Commander** `net8.0` build (same SQLite layout: managed DLLs plus `runtimes\win-x64\native\e_sqlite3.dll` copied next to the other SQLite assemblies as `e_sqlite3.dll` under `StorageUtils`).

Default vault database file: **`keeper_db.sqlite`** next to your config (or in the current directory if no `-Config`). Commander continues to use **`keeper_db.sqlite`** in its config folder, so the two do not share the same SQLite file unless you point `-VaultDatabasePath` to the same path.

Implementation: SQLite assemblies are loaded from `StorageUtils` with `AssemblyResolve`; SQLitePCL is initialized; a `Func<IDbConnection>` for `SqlKeeperStorage` is built with **Reflection.Emit** (PowerShell cannot supply that delegate type directly). **KeeperSdk** does not reference `Microsoft.Data.Sqlite`; SQLite stays optional beside the module.

### Nested Shared Folder (NSF) permissions

`nsf-get -Uid <uid>` and `nsf-get -Uid <uid> -Format json` show only direct permissions by default. Add `-ShowInherited` to show inherited rows and `-ShowDenied` to show denied-access rows; the switches can be combined. JSON permission entries retain their `inherited` and `denied_access` state fields. Granting, revoking, or denying access does not change the folder's inheritance setting.

### Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Connect-Keeper](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/login-commands#powercommander)                                         | kc               | Login to Keeper server
| [Sync-Keeper](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands#power-commander-2)                                             | ks               | Sync with Keeper server 
| [Disconnect-Keeper](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/login-commands#powercommander-1)                                       | kq               | Logout and clear the data
| [Get-KeeperInformation](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/login-commands#power-commander)                                   | kwhoami          | Print account license information
| [Get-KeeperLocation](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/folder-commands#power-commander-6)                                      | kpwd             | Print current Keeper folder
| [Set-KeeperLocation](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/folder-commands#power-commander-6)                                      | kcd              | Change Keeper folder
| [Get-KeeperChildItem](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands#power-commander-1)                                     | kdir             | Display subfolder and record names in the current Keeper folder
| [Get-KeeperObject](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands#power-commander-1)                                        | ko               | Get Keeper object by Uid
| [Get-KeeperRecord](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands#power-commander-1)                                        | kr               | Enumerate records; use `-Filter <pattern> -Format json` or `-Format json` for a JSON array of UID, Name, Type, Category, Description, Version, Revision, and Shared. For example: `kr -Filter database -Format json`.
| [Get-KeeperSharedFolder](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/shared-folder-commands#power-commander)                                 | ksf              | Enumerate all shared folders
| [Add-KeeperRecord](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands#powercommander)                                        | kadd             | Add/Modify Keeper record
| [Remove-KeeperRecord](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands#powercommander-2)                                     | kdel             | Delete Keeper record
| [Get-KeeperRecordPassword](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands#power-commander-12)                                |                  | Get password of a keeper record if present 
| [Get-KeeperRecordType](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-type-commands#powercommander)                                    | krti             | Get Record Type Information
| [New-KeeperRecordType](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-type-commands#powercommander-1)                                    |                  | Creates a new custom record type
| [Edit-KeeperRecordType](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-type-commands#powercommander-2)                                   |                  | Modifies the existing custom record type
| [Remove-KeeperRecordType](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-type-commands#powercommander-3)                                 |                  | Removes the custom record type
| [Import-KeeperRecordTypes](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/import-export-commands#powercommander-5)                                |                  | loads new custom record types from file
| [Export-KeeperRecordTypes](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/import-export-commands#powercommander-4)                                |                  | exports custom record types from keeper to a file
| [Add-KeeperFolder](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/folder-commands#power-commander-4)                                        | kmkdir           | Create Keeper folder
| [Edit-KeeperFolder](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/folder-commands#power-commander-5)                                       |                  | Edit Keeper folder
| [Remove-KeeperFolder](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/folder-commands#dotnet-sdk-2)                                     | krmdir           | Remove Keeper folder
| [Get-KeeperFolder](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/folder-commands#power-commander-7)                                        | kgetfolder       | Get detailed information about a Keeper folder
| [Get-KeeperFolders](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/folder-commands#power-commander)                                       | kfolders         | List all folders in the vault with filtering options
| [Move-RecordToFolder](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/folder-commands#power-commander-1)                                     | kmv              | Move records to Keeper folder
| [Copy-KeeperToClipboard](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands#power-commander-3)                                  | kcc              | Copy record password to clipboard
| [Show-TwoFactorCode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands#power-commander-11)                                      | 2fa              | Display Two Factor Code 
| [Copy-KeeperFileAttachment](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands/attachment-commands#powercommander)                               | kda              | Download file attachments 
| [Copy-KeeperFileAttachmentToStream](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands#clipboard-copy-command)                       |                  | Download file attachement to stream
| [Remove-KeeperFileAttachment](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands/attachment-commands#powercommander-1)                             | krfa             | Remove file attachment from record
| [Copy-FileToKeeperRecord](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands/attachment-commands#power-commander)                                 |                  | Upload file attachment to a record
| [Get-KeeperDeviceSettings](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands/this-device-commands#powercommander)                               |                  | Print the current device settings
| [Set-KeeperDeviceSettings](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands/this-device-commands#powercommander-1)                                | this-device      | Modifies the current device settings
| Get-KeeperDeviceList                                  | device-list      | Lists devices registered to the current Keeper account; supports `-Format table/json` and `-Output` for JSON files
| Invoke-KeeperDeviceAction                             | device-action     | Performs `logout`, `remove`, `lock`, `unlock`, `account-lock`, `account-unlock`, `link`, or `unlink`; accepts row IDs, device-token prefixes, or device names
| Rename-KeeperDevice                                    | device-rename     | Renames one user device selected by row ID, device-token prefix, or device name
| [Get-KeeperPasswordVisible](Get-KeeperPasswordVisible)                               |                  | Show/hide secret fields setting
| [Set-KeeperPasswordVisible](Get-KeeperPasswordVisible)                               |                  | Sets whether password fields should be visible or not

### Property file (propertyFile) records

`Add-KeeperRecord` supports `keyValuePairs` fields for the `propertyFile` record type:

```powershell
Add-KeeperRecord -RecordType propertyFile -Title "App config" -KeyValuePair '$JSON:{"PORT":"443","APP_ENV":"prod"}'
Add-KeeperRecord -RecordType propertyFile -Title "App config" 'f.keyValuePairs.Overrides=$JSON:{"PORT":"8443","APP_ENV":"staging"}'
Add-KeeperRecord -RecordType propertyFile -Title "App config" -KeyValueFile Overrides=./overrides.env
Add-KeeperRecord -Uid <record-uid> 'f.keyValuePairs.Overrides=$JSON:{"PORT":"8443"}'
```

Inline `KEY=VALUE; ...` text is not accepted (a value may contain `;`): give `$JSON:<json>`, a file, or use the `*-KeeperPropertyFile*` cmdlets to edit single variables.

`-KeyValuePair` fills the unnamed group; `f.keyValuePairs.NAME=...` adds or replaces group `NAME` and keeps other groups
(an empty value removes it); `keyValuePairs.LABEL=...` addresses a custom field labeled `LABEL`. Files may be `.env`,
`.properties`, `.json`, `.yaml`, `.yml` or `.toml` (YAML/TOML need `YamlDotNet.dll` / `Tomlyn.dll` in the module folder).
Every variable stays in its group; password-like keys (`API_KEY`, `password`, `token`...) are moved into masked password fields only with `-AutoMask`.

An empty value clears: `-KeyValuePair ""` clears the unnamed group, `f.keyValuePairs.NAME=` removes group `NAME`. An empty `-KeyValueFile` value is ignored.

### Property file variables

`PropertyFile.ps1` adds cmdlets that edit the variable groups and variables of `propertyFile` records (classic and Keeper Drive) the way the Keeper Vault does.
A group has a stable `id` (never changed), a name (not unique) and ordered variables (key, value, notes). A property file always keeps at least one group.
Groups are selected with `-Group` by id or by a name that is unique in the record; without `-Group` the first group is used.
Values are never masked or moved because of their name; `Get-KeeperPropertyFile` masks every value in the table unless `-Unmask` is given.

| Cmdlet | What it does |
|---|---|
| `Get-KeeperPropertyFile RECORD [-Group G] [-Format Table\|Json\|Env\|Properties] [-Unmask] [-OutputFile F]` (`kpf`) | Show or export variables (Json/Env/Properties hold real values) |
| `Get-KeeperPropertyFileGroup RECORD` | Groups with id, name and variable count |
| `New-KeeperPropertyFile TITLE [KEY=VALUE ...] [-Folder F] [-GroupName N] [-File PATH] [-Note KEY=NOTE]` | New record with one group |
| `Set-KeeperPropertyFileVariable RECORD KEY=VALUE ... [-Group G] [-Note KEY=NOTE]` | Add variables or change values and notes (`-Note` alone only changes a note) |
| `Remove-KeeperPropertyFileVariable RECORD KEY ... [-Group G]` | Delete variables |
| `Rename-KeeperPropertyFileVariable RECORD OLD NEW [-Group G]` | Rename a variable keeping value, note and position |
| `Add-KeeperPropertyFileGroup RECORD [KEY=VALUE ...] [-Name N] [-File PATH]` | Add a group |
| `Rename-KeeperPropertyFileGroup RECORD -Group G -Name N` | Rename a group (id unchanged) |
| `Remove-KeeperPropertyFileGroup RECORD (-Group G \| -All)` | Delete groups (one empty group remains) |
| `Import-KeeperPropertyFile RECORD -File PATH [-Group G \| -NewGroup N] [-Mode Replace\|Merge\|Append] [-RemoveKey K] [-OnConflict Fail\|KeepExisting\|KeepImported]` | Import local files |
| `Resolve-KeeperPropertyFileDuplicate RECORD -Keep First\|Last [-Group G]` | Keep one value per name that repeats with different values |

Edits take `-ExpectedRevision N` to fail without changes when the record revision differs, and `$BASE64:<base64>` values for awkward characters.
Variables are saved with the Vault's rules: names are trimmed (JavaScript `trim()` rules), identical repeats collapse and a name that repeats with different values is refused.
`Replace`/`Merge` imports are all or nothing (512 KiB, 10,000 variables, errors by line, never with values); `Append` follows the Vault's import dialog.
`PropertyFile.tests.ps1 -SdkDirectory <build output>` runs offline checks of these cmdlets against a stubbed vault.

`Add-KeeperNSFRecord` / `Edit-KeeperNSFRecord` accept the same `-KeyValuePair`, `-KeyValueFile`, `-AutoMask` options and `f.keyValuePairs.NAME=...` specs;
when editing, groups that are not mentioned are preserved. `Get-KeeperRecord` / `Get-KeeperNSFRecord` mask every pair value unless `-Unmask` is used.

### Trash Management Cmdlets

Trash status values are `Record`, `Share` (an orphaned shared record), `Folder` (a deleted shared folder or its records), `NSF Record`, and `NSF Folder`.

| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Get-KeeperTrashList](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/trash-commands#power-commander)                                    | ktrash           | List deleted records in trash
| [Get-KeeperTrashedRecordDetails](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/trash-commands#power-commander-2)                          | ktrash-get       | Get details of a deleted record
| [Restore-KeeperTrashRecords](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/trash-commands#power-commander-1)                              | ktrash-restore   | Restore deleted records from trash
| [Remove-TrashedKeeperRecordShares](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/trash-commands#power-commander-3)                        | ktrash-unshare   | Remove shares from deleted records
| [Clear-KeeperTrash](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/trash-commands#power-commander-4)                                       | ktrash-purge     | Permanently delete all records in trash

### Import/Export Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Export-KeeperVault](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/import-export-commands#powercommander-1)                                      | kexport        | Export vault records and shared folders to JSON file
| [Import-KeeperVault](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/import-export-commands)                                      | kimport        | Import vault data from JSON file
| [Export-KeeperMembership](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/import-export-commands#powercommander-2)                                 | kdwnmbs        | Download shared folder and team membership data to JSON file
| [Import-KeeperMembership](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/import-export-commands#powercommander-3)                                 | kapplymbs      | Load shared folder membership from JSON file into Keeper

### Keeper NSF Cmdlets

Official documentation (**Keeper Docs / GitBook**): **[Keeper NSF Commands](docs/gitbook/keeper-nsf-commands.md)** | **[Import sample templates](docs/gitbook/import-export-download-sample.md)**

| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| Add-KeeperNSFRecord                                     | nsf-record-add   | Create a single Keeper NSF record
| Add-KeeperNSFRecords                                    | nsf-records-add  | Batch create NSF records from JSON (`-DownloadSampleRecords` writes a starter template)
| Edit-KeeperNSFRecord                                    | nsf-record-update | Update an existing Keeper NSF record
| Edit-KeeperNSFRecords                                   | nsf-records-update | Batch update NSF records from JSON (`-DownloadSampleRecords`)
| ConvertTo-KeeperNSFRecord                               | nsf-convert-record | Permanently convert owned classic records by UID/title/path in batches of up to 100 per API request; optional `-FolderUid` or `-Folder` accepts an NSF folder UID/unique name/path (omitted = Vault root)
| ConvertTo-KeeperNSFFolder                               | nsf-convert-folder | Preview and convert a Classic folder tree with `-DryRun` and `-Retry`; `-Force` skips conversion confirmation, while source deletion always requires a separate confirmation
| Remove-KeeperNSFRecord                                  | nsf-rm           | Remove Keeper NSF record(s) by UID/title
| Remove-KeeperNSFRecords                                 | nsf-records-rm   | Batch remove NSF records from JSON (`-DownloadSampleRemovals`; preview then confirm)
| Set-KeeperNSFRecordAccess                               | nsf-share-record | Grant or revoke user access to an NSF record
| Share-KeeperNSFRecords                                  | nsf-share-records | Batch grant NSF record access from JSON (`-DownloadSampleShares`)
| Unshare-KeeperNSFRecords                                | nsf-unshare-records | Batch revoke NSF record access from JSON (`-DownloadSampleUnshares`)
| Set-KeeperNSFRecordPermission                           | nsf-record-permission | Bulk grant or revoke record permissions in an NSF folder
| Link-KeeperNSFRecord                                    | nsf-ln           | Link a record into an NSF folder
| Link-KeeperNSFRecords                                   | nsf-lns          | Batch link records into NSF folders from JSON (`-DownloadSampleLinks`; max 500 per folder)
| Unlink-KeeperNSFRecords                                 | nsf-unln         | Batch unlink records from NSF folders from JSON (`-DownloadSampleUnlinks`; max 500)
| Transfer-KeeperNSFRecordOwnership                       | nsf-transfer-record | Transfer NSF record ownership
| Get-KeeperNSFShortcut                                   | nsf-shortcut-list | List NSF shortcut records
| Set-KeeperNSFShortcutKeep                               | nsf-shortcut-keep | Keep a record in one NSF folder only
| New-KeeperNSFFolder                                     | nsf-mkdir        | Create a Keeper NSF folder
| New-KeeperNSFFolders                                    | nsf-mkdirs       | Batch create NSF folders from JSON (`-DownloadSampleFolders`; max 100 per request)
| Set-KeeperNSFFolder                                     | nsf-rndir        | Update a single NSF folder (name/color/inherit)
| Set-KeeperNSFFolders                                    | nsf-folders-update | Batch update NSF folders from JSON (`-DownloadSampleFolders`; max 100 per request)
| Remove-KeeperNSFFolder                                  | nsf-rmdir        | Remove NSF folder(s) by UID/name
| Remove-KeeperNSFFolders                                 | nsf-rmdirs       | Batch remove NSF folders from JSON (`-DownloadSampleFolders`; max 100 per request)
| Set-KeeperNSFFolderAccess                               | nsf-share-folder | Grant or revoke user or **team** access to an NSF folder
| Share-KeeperNSFFolderAccesses                           | nsf-share-folders | Batch grant NSF folder access from JSON (`-DownloadSampleAccesses`; max 500)
| Update-KeeperNSFFolderAccesses                          | nsf-update-folder-access | Batch update NSF folder access from JSON (`-DownloadSampleAccesses`; max 500)
| Unshare-KeeperNSFFolderAccesses                         | nsf-unshare-folders | Batch revoke NSF folder access from JSON (`-DownloadSampleAccesses`; max 500)

NSF release note: `Set-KeeperNSFRecordAccess` now requires `-Role` for grants instead of defaulting to `viewer`; add `-Role viewer` to existing scripts where appropriate. `Add-KeeperNSFRecord` keeps its positional title and default `login` type, so its syntax remains compatible. `-Folder` accepts UID, unique name or path (`-FolderUid` remains an alias); `-PasswordRules` and `-SpecialChars` customize generated passwords. Sharing supports `-ContactsOnly`, `-Recursive`, `-DryRun`, and future `-ExpireAt` or `-ExpireIn` with `-RotateOnExpiration` for eligible PAM user records.

For NSF field updates, the first dot or colon after `c.` or `f.` separates the field type from its label. Use `c.text.Environment.Name=value` for a custom text field labeled `Environment.Name`. The shorthand `c.Environment=value` creates a custom text field, but shorthand labels cannot contain dots or colons. There is no escape syntax for the separator; use an explicit field type when the label contains one. PowerCommander treats field keys without regard to case, so if the same key appears more than once (for example, `Password` and `password`), the last value wins.

### Biometric Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Assert-KeeperBiometricCredential](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/login-commands/biometric-login-commands)                        |                  | Checks if a biometric credential exists for the current user
| [Register-KeeperBiometricCredential](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/login-commands/biometric-login-commands)                      |                  | Registers a new biometric credential (Windows Hello/WebAuthn)
| [Show-KeeperBiometricCredentials](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/login-commands/biometric-login-commands)                         |                  | Lists all biometric credentials registered for the current user
| [Unregister-KeeperBiometricCredential](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/login-commands/biometric-login-commands)                    |                  | Removes a biometric credential from the current user 


### Sharing Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Show-KeeperRecordShare](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands#power-commander-12)                                  | kshrsh           | Show a record sharing information
| [Grant-KeeperRecordAccess](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/record-share-command#power-commander)                                | kshr             | Share a record with user
| [Revoke-KeeperRecordAccess](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/record-share-command#power-commander-2)                               | kushr            | Remove record share from user
| [Revoke-KeeperSharesWithUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/record-share-command#power-commander-1)                             | kcancelshare     | Cancel all record shares with a user
| Set-KeeperSharedFolderRecordPermission                    | ksfr              | Change permissions for a record in a shared folder
| [Move-KeeperRecordOwnership](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/record-share-command#power-commander-3)                              | ktr              | Transfer record ownership to user
| [Grant-KeeperSharedFolderAccess](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands#power-commander)                          | kshf             | Add a user or team to a shared folder
| [Revoke-KeeperSharedFolderAccess](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-commands#power-commander-2)                         | kushf            | Remove a user or team from a shared folder
| [Get-KeeperAvailableTeam](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-team-commands#powercommander)                                 | kat              | Get available teams
| [Get-KeeperComplianceReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/compliance-command#power-commander)                             | compliance-report | Run enterprise compliance report
| [Get-KeeperAgingReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/aging-report-command#powercommander)                                  | aging-report      | Run password aging report
| [Get-KeeperComplianceTeamReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/compliance-command#power-commander-1)                         | compliance-team-report | Run compliance team report
| [Get-KeeperComplianceRecordAccessReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/compliance-command#power-commander-2)                   | record-access-report | Run record-access report
| [Get-KeeperComplianceSummaryReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/compliance-command#power-commander-3)                      | compliance-summary-report | Run compliance summary report
| [Get-KeeperComplianceSharedFolderReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/compliance-command#power-commander-4)                   | compliance-shared-folder-report | Run compliance shared-folder report
| [Get-KeeperExternalSharesReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/external-shares-report-command#powercommander)                         | external-shares-report | Run external shares report
| [Get-KeeperOneTimeShare](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands#power-commander-2)                                  | kotsg            | Get One-Time Shares for a record
| [New-KeeperOneTimeShare](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands#power-commander-1)                                  | kotsn            | Create One-Time Share
| [Remove-KeeperOneTimeShare](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands#power-commander-3)                               | kotsr            | Remove One-Time Share

### Enterprise Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Sync-KeeperEnterprise](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands#powercommander)                                   | ked              | Sync Keeper enterprise information
| [Get-KeeperEnterpriseInfoTree](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-info-commands#powercommander)                            | keitree          | Shows hierarchy of nodes with counts or lists of users, roles, and teams per node.
| [Get-KeeperEnterpriseInfoNode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-info-commands#powercommander-1)                            | kein             | Outputs nodes with parent path, user/team/role counts, and optionally user/team/role lists and provisioning.
| [Get-KeeperEnterpriseInfoUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-info-commands#powercommander-2)                            | keiu             | Outputs users with status, node, roles, teams, and optional columns.
| [Get-KeeperEnterpriseInfoTeam](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-info-commands#powercommander-3)                            | keit             | Outputs teams with restricts (Read/Write/Share), node, user/role counts, and optional user/role lists.
| [Get-KeeperEnterpriseInfoRole](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-info-commands#powercommander-4)                            | keir             | Outputs roles with node, user/team counts, and admin flag; enforcement policies and managed-node permissions/cascade are available through optional columns.
| [Get-KeeperEnterpriseInfoManagedCompany](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-info-commands#powercommander-5)                  | keimc            | Outputs managed company information. Available when logged in as MSP.<br>Note:- The node, user, team, and role `-Pattern` filters use case-insensitive literal substring matching (not regular expressions). Role `enforcements` output lists policy names in table format and includes policy values in JSON.
| Export-KeeperAuditLog                                 | kal              | Exports enterprise audit events to JSON, syslog, Splunk, Sumo, Azure Log Analytics, or a syslog port. Supports Keeper record-backed config and incremental export state.
| [Get-KeeperEnterpriseNode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-info-commands#powercommander-5)                                | ken              | Enumerate all enterprise nodes
| [Get-KeeperEnterpriseUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander)                                | keu              | Enumerate all enterprise users
| [Get-KeeperEnterpriseTeam](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-team-commands#powercommander)                                | ket              | Enumerate all enterprise teams
| Invoke-KeeperEnterprisePush                                                                                                                                                | ep               | Push predetermined records to enterprise users or team members
| Invoke-KeeperTeamApprove                                                                                                                                                    | ta               | Approve queued teams and users provisioned by SCIM or Active Directory Bridge
| [Get-KeeperEnterpriseTeamUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-team-commands#powercommander)                            | ketu             | Get a list of enterprise users for team
| [Get-KeeperEnterpriseTeams](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-team-commands#powercommander)                               | list-team        | List all enterprise teams (with optional filters)
| [Get-KeeperAvailableTeam](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-team-commands#powercommander)                                 | kat              | Get available teams (for sharing and membership)
| [New-KeeperEnterpriseTeam](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-team-commands#powercommander-1)                                | keta             | Create Team
| [Add-KeeperEnterpriseTeamMember](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-team-commands#powercommander-4)                          |                  | Add a list of enterprise users to a team
| [Remove-KeeperEnterpriseTeamMember](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-team-commands#powercommander-4)                       |                  | Remove a list of enterprise users from a team
| [Update-KeeperEnterpriseTeamUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander-8)                         |                  | Update team member role (admin/user) for a user in a team
| [New-KeeperEnterpriseNode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-node-commands#powercommander-1)                                | kena             | Create Node
| [Edit-KeeperEnterpriseNode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-node-commands#powercommander-2)                               | kenu             | Update Node (rename, move, or enable node isolation)
| [Remove-KeeperEnterpriseNode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-node-commands#powercommander-2)                             | kend             | Delete Enterprise Node
| [Invoke-KeeperEnterpriseNodeWipeOut](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-node-commands#powercommander-6)                      | kenwipe          | Wipe out node and all its content (users, roles, teams, subnodes)
| [Set-KeeperEnterpriseNodeCustomInvitation](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-node-commands#powercommander-5)                |                  | Set custom invitation email template for an Enterprise Node
| [Get-KeeperEnterpriseNodeCustomInvitation](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-node-commands#powercommander-7)                |                  | Get custom invitation email template for an Enterprise Node
| [Set-KeeperEnterpriseNodeCustomLogo](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-node-commands#powercommander-4)                      |                  | Upload custom logo for an Enterprise Node
| [Add-KeeperEnterpriseUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander-1)                                | invite-user      | Invite User to Enterprise
| [Invoke-ResendKeeperEnterpriseInvite](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander-6)                    |                  | Resend enterprise invitation email to a user
| [Lock-KeeperEnterpriseUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander-4)                               | lock-user        | Lock Enterprise User
| [Unlock-KeeperEnterpriseUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander-4)                             | unlock-user      | Unlock Enterprise User
| [Move-KeeperEnterpriseUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/transfer-user-commands#powercommander)                               |transfer-user     | Transfer user vault to another user (-FromUser, -TargetUser; -Force to skip confirmation)
| [Remove-KeeperEnterpriseUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander-3)                             | delete-user      | Delete Enterprise User
| [Update-KeeperEnterpriseUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander-9)                             |                  | Update enterprise user (node, full name, job title, locale)
| [Set-KeeperEnterpriseUserMasterPasswordExpire](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-user-commands#powercommander-7)            |                  | Expire master password for enterprise user
| [Get-KeeperEnterpriseRole](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander)                                | ker              | Enumerate all enterprise roles
| [Get-KeeperEnterpriseRoleUsers](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander)                           | keru             | Get a list of enterprise users for role
| [Get-KeeperEnterpriseRoleTeams](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander)                           | kert             | Get a list of enterprise teams for role 
| [Get-KeeperEnterpriseAdminRole](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-4)                           | kerap            | Enumerate all enterprise role admin permissions
| [Set-KeeperEnterpriseRole](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-2)                                | kers             | Update Enterprise Role properties (NewUserInherit, VisibleBelow, DisplayName)
| [New-KeeperEnterpriseRole](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-1)                                | keradd           | Create a new enterprise role in the Keeper Enterprise
| [Remove-KeeperEnterpriseRole](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-3)                             | kerdel           | Delete an enterprise role from the Keeper Enterprise
| [Copy-KeeperEnterpriseRole](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-6)                               | kercopy          | Copy a role (enforcements, users, teams) to another node
| [Grant-KeeperEnterpriseRoleToUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-5)                        | kerua            | Add a user to an Enterprise Role
| [Revoke-KeeperEnterpriseRoleFromUser](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-5)                     | kerur            | Remove a user from an Enterprise Role
| [Grant-KeeperEnterpriseRoleToTeam](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-7)                        | kerta            | Add a team to an Enterprise Role
| [Revoke-KeeperEnterpriseRoleFromTeam](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-7)                     | kertr            | Remove a team from an Enterprise Role
| [Add-KeeperEnterpriseRoleManagedNode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-8)                     |                  | Add a managed node to an Enterprise Role
| [Update-KeeperEnterpriseRoleManagedNode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-9)                  |                  | Update managed node settings for an Enterprise Role
| [Remove-KeeperEnterpriseRoleManagedNode](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-10)                  |                  | Remove a managed node from an Enterprise Role
| [Add-KeeperEnterpriseRolePrivilege](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-11)                       |                  | Add privileges to a managed node for an Enterprise Role
| [Remove-KeeperEnterpriseRolePrivilege](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-12)                    |                  | Remove privileges from a managed node for an Enterprise Role
| [Add-KeeperEnterpriseRoleEnforcement](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-13)                     |                  | Add enforcement policies to an Enterprise Role
| [Update-KeeperEnterpriseRoleEnforcement](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-14)                  |                  | Update enforcement policies for an Enterprise Role
| [Remove-KeeperEnterpriseRoleEnforcement](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/enterprise-role-commands#powercommander-15)                  |                  | Remove enforcement policies from an Enterprise Role
| [Get-KeeperNodeName]()                                      |                  | Return Name of current Enterprise Node
| [Get-KeeperNodePath]()                                      |                  | Return path of current Enterprise Node
| [Get-KeeperRoleName]()                                      |                  | Get Display Name of Enterprise Role
| [Switch-KeeperMC](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/msp-management-commands#powercommander-5)                                         | switch-to-mc     | Switch to Managed Company (by name or ID)
| [Switch-KeeperMSP](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/msp-management-commands#powercommander-7)                                        | switch-to-msp    | Switch back to MSP
| [Get-KeeperManagedCompany](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/msp-management-commands#powercommander)                                | kmc              | MSP info: list managed companies (default), or -Restriction (permits), or -Pricing (BI). Use -Detailed for full MC list; -ManagedCompany to filter; -Format / -Output for table, json, csv
| [New-KeeperManagedCompany](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/msp-management-commands#powercommander-2)                                | kamc             | Create Managed Company (-Name, -PlanId, -MaximumSeats; optional -Storage, -Addons, -Node)
| [Remove-KeeperManagedCompany](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/msp-management-commands#powercommander-4)                             | krmc             | Remove Managed Company (by name or ID; -Force to skip confirmation)
| [Edit-KeeperManagedCompany](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/msp-management-commands#powercommander-3)                               | kemc             | Edit Managed Company (name, plan, seats, storage, add-ons; -AddAddon / -RemoveAddon)
| [Copy-KeeperMCRole](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/msp-management-commands#powercommander-6)                                       | msp-copy-role    | Copy role(s) with enforcements from MSP to one or more Managed Companies (-Role by name or ID, -ManagedCompany by name or ID)
| [Get-MspBillingReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/msp-management-commands#powercommander-8)                                    |                  | Generate MSP Consumption Billing Statement (-Month, -Year; -ShowDate, -ShowCompany; -Format table/json/csv, -Output path)
| Get-KeeperMspLegacyReport                               | msp-legacy-report | Generate MSP legacy billing report. Supports predefined date ranges (-Range) or custom dates (-From, -To); -Format table/json/csv, -Output path

### Device Approval Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Get-PendingKeeperDeviceApproval](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/device-approve-commands#powercommander)                         |                  | List pending device approval requests with details (email, device ID, device name, client version, IP address). Supports table, CSV, and JSON output formats
| [Approve-KeeperDevice](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/device-approve-commands#powercommander-1)                                    |                  | Approve pending device requests by device ID (partial match) or user email. Supports -TrustedIp to filter by trusted IP addresses
| [Deny-KeeperDevice](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/device-approve-commands#powercommander-2)                                       |                  | Deny pending device requests by device ID (partial match) or user email

### Device Admin Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| Get-KeeperAdminUserDevice                               |                  | List devices registered to one or more enterprise users (-User email, ID, or "all"). Supports -Format table/json
| Invoke-KeeperAdminUserDeviceAction                      |                  | Perform an action (logout, remove, lock, unlock, account-lock, account-unlock) on one or more devices of an enterprise user (-Action, -User, -Devices by ID, name, "id:", "name:", "#<row>", or "all"). Prompts for confirmation before remove/lock/account-lock; use -Confirm:$false to skip

### BreachWatch Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Get-KeeperBreachWatchList](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/breachwatch-commands#powercommander)                               | kbw              | List passwords which are breached based on breachwatch
| [Test-PasswordAgainstBreachWatch](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/breachwatch-commands#powercommander-2)                         | kbwp             | check a given password against breachwatch passwords
| [Set-KeeperBreachWatchRecordIgnore](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/breachwatch-commands#powercommander-3)                       | kbwi             | Ignore a given record from breachwatch alerts
| [Get-KeeperIgnoredBreachWatchRecords](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/breachwatch-commands#powercommander)                     | kbwig            | List ignored breachwatch records

### Secret Manager Cmdlets
| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Get-KeeperSecretManagerApp](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-app-commands#powercommander)                              | ksm              | Enumerate all Keeper Secret Manager Applications
| [Add-KeeperSecretManagerApp](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-app-commands#powercommander-1)                              | ksm-create       | Add a Keeper Secret Manager Application
| [Remove-KeeperSecretManagerApp](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-app-commands#powercommander-3)                           | ksm-delete       | Delete a Keeper Secret Manager Application
| [Grant-KeeperSecretManagerFolderAccess](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-share-commands#powercommander)                   | ksm-share        | Add a shared folder to KSM Application
| [Revoke-KeeperSecretManagerFolderAccess](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-share-commands#powercommander-1)                  | ksm-unshare      | Remove a Shared Folder from KSM Application
| [Add-KeeperSecretManagerClient](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-client-commands#powercommander)                           |ksm-addclient     | Add a client/device to KSM Application
| [Remove-KeeperSecretManagerClient](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-client-commands#powercommander-1)                        | ksm-rmclient     | Remove a client/device from KSM Application
| [Grant-KeeperAppAccess](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-app-commands#powercommander-4)                                   |                  | Grant Keeper Secret Manager Application Access to a user
| [Revoke-KeeperAppAccess](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/secrets-manager-commands/secrets-manager-app-commands#powercommander-5)                                  |                  | Revoke Keeper Secret Manager Application Access from a user


### Reporting Cmdlets
`nsf-record-history` is an alias of `Get-KeeperRecordHistory`; either name accepts classic or NSF records. Restore saves the selected revision as a new update and queues a revision-restored audit event. NSF restore writes typed record data and does not restore file contents outside that data. PowerShell retains its existing `-WhatIf` and `-Confirm` support.

| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Get-KeeperPasswordReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/miscellaneous-commands#power-commander-12)                                |                  | Retrieves password report based on policy and strengths
| [Get-KeeperFileReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands#power-commander-5)                                    | file-report      | List records with file attachments and optionally verify download accessibility
| [Find-KeeperDuplicateRecords](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands#power-commander-4)                             | find-duplicates  | Find records with duplicate passwords or other criteria
| [Get-KeeperRecordHistory](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/record-commands#power-commander-2)                                 | krh, nsf-record-history | Get and restore version history for a classic or NSF record
| [Get-KeeperAuditReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/audit-report-command#powercommander)                               | kar              | Run an enterprise audit trail report
| [Get-KeeperUserReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/user-report-command#powercommander)                                | user-report      | Run an enterprise user report
| [Get-KeeperShareReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/share-report-command#powercommander)                               |                  | Show a report of shared records and shared folders with multiple modes: summary, per-record detail, per-user, owner report, and shared folders listing
| [Get-KeeperSharedRecordsReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/shared-records-report-command#powercommander)                       | ksrr             | Report shared records showing share type (Direct/Folder/Team), who each record is shared with, and permissions. Use -AllRecords for non-owned records, -ShowTeamUsers to expand teams
| [Get-KeeperActionReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/action-report-command#powercommander)                              | action-report    | Generate a report of users based on activity status (no-logon, no-update, locked, invited, no-recovery) and optionally apply admin actions (lock, delete, transfer). Supports -DaysSince, -Node, -DryRun, -Force, -Columns, -Format, -Output
| [Get-KeeperAuditAlert](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/enterprise-management-commands/audit-alert-commands#powercommander)                                | audit-alert      | Configure and inspect enterprise audit alert rules (enterprise admin)
| [Get-KeeperSecurityAuditReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/security-audit-report-command)                       |                  | Generate enterprise security audit reports in table, JSON, or CSV with optional node filtering, BreachWatch view, save, and repair options
| [Get-KeeperBreachWatchReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands-1/breachwatch-report-command#powercommander)                         | bw-report        | Generate the enterprise BreachWatch report and push updated summary data to Keeper
| [Get-KeeperRiskManagementReport](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/reporting-commands/risk-management-report-command)                      | risk-report      | Risk management dashboard: enterprise-stat, enterprise-stat-details, security-alerts-summary, security-alerts-detail, security-benchmarks-get, security-benchmarks-set. Supports -Format, -Output

### PAM (Privileged Access Management) Cmdlets
| Cmdlet name                                             | Alias                    | Description
|---------------------------------------------------------|--------------------------|----------------------------
| [Sync-KeeperPam]()                                      | pam-sync                 | Sync PAM controller / gateway data
| [Get-KeeperPamGatewayList]()                            | pam-gateway-list, pam-gw-list | List PAM gateways
| [New-KeeperPamGateway]()                                | pam-gateway-new, pam-gw-new | Create a PAM gateway
| [Set-KeeperPamGateway]()                                | pam-gateway-edit, pam-gw-edit | Edit a PAM gateway
| [Remove-KeeperPamGateway]()                             | pam-gateway-remove, pam-gw-remove, pam-gateway-rm | Remove a PAM gateway
| [Set-KeeperPamGatewayMaxInstances]()                    | pam-gateway-set-max-instances, pam-gw-set-max-instances | Set max gateway instances
| [Get-KeeperPamRotationList]()                           | pam-rotation-list, pam-rot-list | List PAM rotation configurations
| [Get-KeeperPamRotationInfo]()                           | pam-rotation-info, pam-rot-info | Show rotation info for a record
| [Set-KeeperPamRotation]()                               | pam-rotation-edit, pam-rot-edit, pam-rotation-new, pam-rot-new | Create or edit PAM rotation settings
| [Get-KeeperPamRotationScript]()                         | pam-rotation-script-list, pam-rot-script-list | List post-rotation scripts
| [Add-KeeperPamRotationScript]()                         | pam-rotation-script-add, pam-rot-script-add | Add a post-rotation script
| [Set-KeeperPamRotationScript]()                         | pam-rotation-script-edit, pam-rot-script-edit | Edit a post-rotation script
| [Remove-KeeperPamRotationScript]()                      | pam-rotation-script-delete, pam-rot-script-delete | Remove a post-rotation script
| [Get-KeeperPamConfig]()                                 | pam-config-list, pam-cfg-list | List PAM configurations
| [New-KeeperPamConfig]()                                 | pam-config-new, pam-cfg-new | Create a PAM configuration
| [Set-KeeperPamConfig]()                                 | pam-config-edit, pam-cfg-edit | Edit a PAM configuration
| [Remove-KeeperPamConfig]()                              | pam-config-remove, pam-cfg-remove, pam-config-rm | Remove a PAM configuration
| [New-KeeperPamWorkflow]()                               | pam-workflow-new, pam-wf-new | Create PAM workflow settings for a resource record
| [Get-KeeperPamWorkflow]()                               | pam-workflow-read, pam-wf-read | Read PAM workflow configuration
| [Update-KeeperPamWorkflow]()                            | pam-workflow-edit, pam-wf-edit | Update PAM workflow settings
| [Remove-KeeperPamWorkflow]()                            | pam-workflow-delete, pam-wf-delete | Delete PAM workflow settings
| [Add-KeeperPamWorkflowApprover]()                       | pam-workflow-add-approver, pam-wf-add-approver | Add users or teams as workflow approvers
| [Remove-KeeperPamWorkflowApprover]()                    | pam-workflow-remove-approver, pam-wf-remove-approver | Remove users or teams from workflow approvers
| [Get-KeeperPamWorkflowState]()                          | pam-workflow-state, pam-wf-state | Show workflow state for a resource record
| [Get-KeeperPamWorkflowMyAccess]()                       | pam-workflow-my-access, pam-wf-my-access | Show the current user's workflow access
| [Get-KeeperPamWorkflowPending]()                        | pam-workflow-pending | List PAM workflow access requests awaiting approval
| [Approve-KeeperPamWorkflowAccess]()                     | pam-workflow-approve | Approve a pending PAM workflow access request
| [Deny-KeeperPamWorkflowAccess]()                        | pam-workflow-deny | Deny a pending PAM workflow access request
| [Request-KeeperPamWorkflowAccess]()                     | pam-workflow-request | Request, escalate, or cancel PAM workflow access to a record
| [Start-KeeperPamWorkflow]()                             | pam-workflow-start | Start a PAM workflow (check out a record)
| [Stop-KeeperPamWorkflow]()                              | pam-workflow-end | End an active PAM workflow (check in a record)
| [Invoke-KeeperPamActionRotate]()                        | pam-action-rotate        | Schedule on-demand PAM credential rotation (record or folder)
| [Get-KeeperPamActionJobInfo]()                          | pam-action-job-info      | Get status of a scheduled PAM gateway action job
| [Set-KeeperPamConnection]()                             | pam-connection-edit      | Configure PAM connection settings on a resource or config
| [Set-KeeperPamRbi]()                                    | pam-rbi-edit             | Configure PAM Remote Browser Isolation (RBI) settings
| [Invoke-KeeperPamLaunch]()                              | pam-launch               | Run PAM launch preflight for a resource record

### EPM (Endpoint Privilege Management) Cmdlets
| Cmdlet name                                             | Alias                    | Description
|---------------------------------------------------------|--------------------------|----------------------------
| [Sync-KeeperEpm]()                                      | kepm-sync                | Sync EPM data from the server (-Reload for full sync)
| [Get-KeeperEpmDeploymentList]()                         | kepm-deployment-list     | List all EPM deployments
| [Get-KeeperEpmDeployment]()                             | kepm-deployment-view     | View a single EPM deployment by UID or name
| [Add-KeeperEpmDeployment]()                             | kepm-deployment-add      | Add a new EPM deployment
| [Update-KeeperEpmDeployment]()                          | kepm-deployment-edit     | Update an existing EPM deployment (rename, enable/disable)
| [Remove-KeeperEpmDeployment]()                          | kepm-deployment-delete   | Remove an EPM deployment
| [Get-KeeperEpmDeploymentDownload]()                     | kepm-deployment-download | Get deployment token and agent download URLs
| [Get-KeeperEpmAgentList]()                              | kepm-agent-list          | List all EPM agents
| [Get-KeeperEpmAgent]()                                  | kepm-agent-view          | View a single EPM agent by UID or machine name
| [Update-KeeperEpmAgent]()                               | kepm-agent-edit          | Update EPM agent(s) - deployment and/or enable/disable
| [Remove-KeeperEpmAgent]()                               | kepm-agent-delete        | Remove an EPM agent by UID or machine name
| [Get-KeeperEpmAgentCollection]()                        | kepm-agent-collection    | List collections linked to an EPM agent
| [Get-KeeperEpmCollectionList]()                         | kepm-collection-list     | List all EPM collections
| [Get-KeeperEpmCollection]()                             | kepm-collection-view     | View a single EPM collection by UID or name
| [Add-KeeperEpmCollection]()                             | kepm-collection-add      | Add a new EPM collection
| [Update-KeeperEpmCollection]()                          | kepm-collection-edit     | Update an existing EPM collection
| [Remove-KeeperEpmCollection]()                          | kepm-collection-delete   | Remove an EPM collection by UID or name
| [Connect-KeeperEpmCollection]()                         | kepm-collection-connect  | Link a collection to agent(s), policy(ies), or other collection(s)
| [Disconnect-KeeperEpmCollection]()                      | kepm-collection-disconnect | Unlink agent(s), policy(ies), or collection(s) from a collection
| [Remove-KeeperEpmCollectionsByType]()                   | kepm-collection-wipeout  | Remove all EPM collections of a given type
| [Get-KeeperEpmApprovalList]()                           | kepm-approval-list       | List EPM approval requests (filter by status)
| [Get-KeeperEpmApproval]()                               | kepm-approval-view       | View a single EPM approval by UID
| [Approve-KeeperEpmApproval]()                           | kepm-approval-approve    | Approve a pending EPM approval
| [Deny-KeeperEpmApproval]()                              | kepm-approval-deny       | Deny a pending EPM approval
| [Remove-KeeperEpmApproval]()                            | kepm-approval-remove     | Remove an EPM approval record

### Skip sync cmdlets

Shared-folder and record operations that use **`IAuthentication` only** (REST skip-sync APIs). They work when **`Connect-Keeper -SkipSync`** skipped vault `SyncDown` or the local vault tree is empty; run **`Sync-Keeper`** when you need full vault navigation and cache-backed cmdlets.

Official documentation (**Keeper Docs / GitBook**): **[Shared folder — without sync-down](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down)**

| Cmdlet name                                             | Alias            | Description
|---------------------------------------------------------|------------------|----------------------------
| [Get-KeeperSharedFolderDetailsSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander)                       |                  | Fetch shared folder metadata (`get_shared_folders`) without full vault sync
| [Get-KeeperSharedFolderRecordUidsSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander-1)                 |                  | Record UIDs linked to a folder (no record bodies)
| [Get-KeeperSharedFolderRecordsSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#example-teams-record-uids-and-decrypt-records-no-full-vault-sync)                      |                  | List decrypted records in a shared folder (`-Mode Auto`, `SharedKey`, or `OwnedKey`)
| [Get-KeeperRecordDetailsByUidSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander-8)                        |                  | Load record bodies by UID via `vault/get_records_details` without full sync
| [Get-KeeperAvailableTeamsSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander-4)                               |                  | Teams available for shared-folder sharing (`get_available_teams`)
| [Get-KeeperTeamUidSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander-5)                                               |                  | Resolve team display name to team UID
| [Grant-KeeperSharedFolderUserSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander-2)                         |                  | Add or update a user on a shared folder (`PutUserToSharedFolderAsync`)
| [Revoke-KeeperSharedFolderUserSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander-3)                     |                  | Remove a user from a shared folder
| [Grant-KeeperSharedFolderTeamSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander-6)                         |                  | Add or update a team on a shared folder (`PutTeamToSharedFolderAsync`)
| [Revoke-KeeperSharedFolderTeamSkipSync](https://docs.keeper.io/en/keeperpam/commander-sdk/keeper-commander-sdks/sdk-command-reference/sharing-commands/shared-folder-without-sync-down#powercommander-7)                       |                  | Remove a team from a shared folder
| [New-KeeperOneTimeShareSkipSync]()                      |                  | Create a one-time share for classic owned/directly shared/shared-folder records without a folder UID or full vault sync (NSF not supported)
| [Get-KeeperOneTimeShareSkipSync]()                      |                  | View one-time share links for a record without a full vault sync
| [Remove-KeeperOneTimeShareSkipSync]()                   |                  | Revoke one-time share link(s) for a record without a full vault sync

#### Examples

1. Connect To Keeper Account
    ```powershell
    PS > Connect-Keeper
         Keeper Username: email_address@company.com
            ... Password:
    ```
    When Keeper offers a WebAuthn/FIDO2 security-key 2FA option, choose `key` at the prompt.
    Windows displays the touch/PIN dialog; the PIN is not collected by PowerCommander. This
    supports login with an enrolled key and does not enroll keys or set up PINs.
2. List the content of Keeper folder
    ```
    PS > kdir
    
        Vault Folder: \
    
    
    Mode    UID                      Name
    ----    ---                      ----
    f-----  b3TMAYfOWJqNxeLjlA6v_g   dasdasd
    f----S  BvHeHGkdRJfhGaRcI-J5Ww   shared
    -r-AO-  5qx_urh2EsrL0wBdi34nFw   Web
    -r---S  ktY3jEBqwFDi9UYZSxmIpw   Control
    ```
    - **f** - folder
    - **r** - record
    - **S** - shared
    - **A** - file attachments
    - **O** - owner

3. Show Two Factor Code for all records in the current Keeper folder
    ```
    PS > kdir -ObjectType Record | Show-TwoFactorCode
    ```

4. Show Two Factor Code for all records in the Vault.
    ```
    PS > kr|2fa
    ```
     where 
    * `kr` is alias for `Get-KeeperRecord` 
    * `2fa` is alias for `Show-TwoFactorCode`

5. Copy record password to clipboard
    ```
    PS > 'contro' | kcc
    ``` 
    where 
    * `contro` is a substring of the record title. See last entry of `kdir` output in example #2 
    * `kcc` is alias for `Copy-KeeperToClipboard`
    
    or
    ```
    PS > 'ktY3jEBqwFDi9UYZSxmIpw' | kcc
    ```
   `'ktY3jEBqwFDi9UYZSxmIpw'` is the Record UID of the same record

6. Add/Modify Keeper record
    ```
    PS > kadd -Title 'Record for John Doe' -GeneratePassword login=email@company.com url=https://company.com 'User Name=John Doe' 
    ```
    creates a legacy record in Keeper 
    ```
    PS > kadd -RecordType login -Title 'Record for John Doe' -GeneratePassword login=email@company.com url=https://company.com 'User Name=John Doe' 
    ```
    creates a record of `login` type in Keeper 
    ```
    PS > $address = @{"street1" = "123 Main St."; "city" = "Neitherville"; "state" = "CA"; "zip" = "12345"}
    PS > kadd -RecordType address -Title 'Home Address' -address $address phone.Home='(555)123-4567' name="Doe, John"
    ```
    ```
    PS > kadd -Uid <RECORD UID> -GeneratePassword 
    ```
    generates a new password for existing record

    Pre-defined fields supported by both legacy and typed records
    * `login`       Login
    * `password`    Password
    * `url`         Website Address

7. Copy owned record to folder
    ```
    PS > Get-KeeperChildItem -ObjectType Record | Move-RecordToFolder 'Shared Folder'
    ```
    copies all records in the current Keeper folder to the folder with name 'Shared Folder'

8. Get detailed information about a folder
    ```
    PS > Get-KeeperFolder 'Shared Folder'
    ```
    or using the alias
    ```
    PS > kgetfolder 'b3TMAYfOWJqNxeLjlA6v_g'
    ```
    where `b3TMAYfOWJqNxeLjlA6v_g` is the Folder UID
    
    You can also use a path:
    ```
    PS > Get-KeeperFolder '/Shared Folder/SubFolder'
    ```

    For JSON, use `Get-KeeperFolder '<folder-uid>' -Format json` or `kr -Uid <record-uid> -Format json`. Classic items use the same JSON field names as .NET Commander; NSF items use the existing `nsf-get -Format json` schema. Hidden record values are masked unless `-Unmask` is supplied.
    Classic JSON folder paths use `/` on every platform, matching .NET Commander. Classic shared folders include the same sharing fields in both commands.
    The interactive `kr -Uid <classic-record-uid>` view also shows the record UID, notes, last modification time, user shares, and shared folders alongside the fields, matching the information displayed by .NET Commander's `get` view.
    `kr -Format json` and `kr -Filter <pattern> -Format json` retain complete descriptions.

9. List all enterprise users
    ```
    PS > Get-KeeperEnterpriseUser
    ```

10. Create a new Managed Company
    ```
    PS> New-KeeperManagedCompany -Name "Company Name" -PlanId enterprisePlus -Allocated 5
    ```

11. Switch to a new Managed Company
    ```
    PS> switch-to-mc "Company Name"
    ```

12. List deleted records in trash
    ```
    PS > Get-KeeperTrashList
    ```
    or using the alias
    ```
    PS > ktrash
    ```
    Filter by pattern:
    ```
    PS > ktrash -Pattern "test*"
    ```

13. Get details of a deleted record
    ```
    PS > Get-KeeperTrashedRecordDetails -RecordUid "QGMaKCr9ksOOkhIMSvIWtg"
    ```
    or using the alias
    ```
    PS > ktrash-get "QGMaKCr9ksOOkhIMSvIWtg"
    ```

14. Restore deleted records from trash
    ```
    PS > Restore-KeeperTrashRecords -Records "QGMaKCr9ksOOkhIMSvIWtg"
    ```
    or using patterns and alias
    ```
    PS > ktrash-restore -Records "test*", "MyRecord" -Force
    ```

15. Remove shares from deleted records
    ```
    PS > Remove-TrashedKeeperRecordShares -Records "QGMaKCr9ksOOkhIMSvIWtg"
    ```
    or remove shares from all orphaned records
    ```
    PS > ktrash-unshare -Records "*" -Force
    ```

16. List pending device approval requests
    ```
    PS > Get-PendingKeeperDeviceApproval
    ```
    Export to CSV format
    ```
    PS > Get-PendingKeeperDeviceApproval -Format csv -Output devices.csv
    ```
    Reload and display in JSON format
    ```
    PS > Get-PendingKeeperDeviceApproval -Reload -Format json
    ```

17. Approve device by user email
    ```
    PS > Approve-KeeperDevice -Match "user@example.com"
    ```
    Approve device by device ID (partial match)
    ```
    PS > Approve-KeeperDevice -Match "a1b2c3"
    ```
    Approve all pending devices
    ```
    PS > Approve-KeeperDevice
    ```
    Reload and approve
    ```
    PS > Approve-KeeperDevice -Match "user@example.com" -Reload
    ```

18. Deny device by user email
    ```
    PS > Deny-KeeperDevice -Match "user@example.com"
    ```
    Deny device by device ID (partial match)
    ```
    PS > Deny-KeeperDevice -Match "a1b2c3"
    ```
    Deny all pending devices
    ```
    PS > Deny-KeeperDevice
    ```

19. Approve devices from trusted IP addresses only
    ```
    PS > Approve-KeeperDevice -TrustedIp
    ```
    Approve devices for specific user from trusted IPs only
    ```
    PS > Approve-KeeperDevice -Match "user@example.com" -TrustedIp
    ```

20. Resend enterprise invitation
    ```
    PS > Invoke-ResendKeeperEnterpriseInvite -User "user@example.com"
    ```

21. Expire master password for enterprise user
    ```
    PS > Set-KeeperEnterpriseUserMasterPasswordExpire -User "user@example.com"
    ```

22. Add managed node to enterprise role
    ```
    PS > Add-KeeperEnterpriseRoleManagedNode -Role "AdminRole" -Node "Sales"
    ```

23. Add privileges to managed node
    ```
    PS > Add-KeeperEnterpriseRolePrivilege -Role "AdminRole" -Node "Sales" -Privilege "MANAGE_USERS", "MANAGE_TEAMS"
    ```

24. Add enforcement to enterprise role
    ```
    PS > Add-KeeperEnterpriseRoleEnforcement -Role "AdminRole" -Enforcement "TWO_FACTOR_DURATION_WEB=3600"
    ```

25. Wipe out enterprise node (remove all users, roles, teams, subnodes under the node)
    ```
    PS > Invoke-KeeperEnterpriseNodeWipeOut -Node "Sales"
    ```
    or using alias (prompts for confirmation)
    ```
    PS > kenwipe -Node "Sales"
    ```
    Skip confirmation
    ```
    PS > Invoke-KeeperEnterpriseNodeWipeOut -Node "Sales" -Force
    ```

26. Set custom invitation template for enterprise node
    ```
    PS > Set-KeeperEnterpriseNodeCustomInvitation -Node "Sales" -JsonFilePath "C:\invitation.json"
    ```

27. Get custom invitation template for enterprise node
    ```
    PS > Get-KeeperEnterpriseNodeCustomInvitation -Node "Sales"
    ```

28. Set custom logo for enterprise node
    ```
    PS > Set-KeeperEnterpriseNodeCustomLogo -Node "Sales" -LogoFilePath "C:\logo.png"
    ```

29. Permanently delete all records in trash
    ```
    PS > Clear-KeeperTrash
    ```
    or using alias
    ```
    PS > ktrash-purge
    ```
    Skip confirmation prompt
    ```
    PS > Clear-KeeperTrash -Force
    ```

30. Copy enterprise role to another node
    ```
    PS > Copy-KeeperEnterpriseRole -SourceRole "Test-App" -TargetNode "dev" -NewRoleName "second dev"
    ```
    or using alias (copies enforcements, users, and teams from the source role)
    ```
    PS > kercopy -SourceRole "Test-App" -TargetNode "dev" -NewRoleName "second dev"
    ```
    Copy only enforcements and teams (no users)
    ```
    PS > Copy-KeeperEnterpriseRole -SourceRole "AdminRole" -TargetNode 123456789 -NewRoleName "AdminRole-Copy" -CopyUsers $false
    ```

31. Run an audit trail report
    ```
    PS > Get-KeeperAuditReport
    ```
    or using the alias
    ```
    PS > kar
    ```
    Returns the last 100 raw audit events (Created, Username, Event, Message).

32. Export audit log events with a Keeper config record
    ```
    PS > Export-KeeperAuditLog -Target splunk
    ```
    or using the alias
    ```
    PS > kal -Target splunk
    ```
    On first run, prompts to create a Keeper record and stores the target settings plus `last_event_time` so later runs export incrementally.
33. Generate MSP legacy billing report
    ```
    PS > Get-KeeperMspLegacyReport
    ```
    or using aliases
    ```
    PS > msp-legacy-report
    ```
    Returns the legacy license adjustment log for the last 30 days.
    Use a predefined date range
    ```
    PS > Get-KeeperMspLegacyReport -Range last_7_days
    ```
    Use a custom date range
    ```
    PS > Get-KeeperMspLegacyReport -From "2025-01-01" -To "2025-06-30"
    ```
    Export as CSV to a file
    ```
    PS > Get-KeeperMspLegacyReport -Range last_month -Format csv -Output "legacy_report.csv"
    ```
34. Run a security audit report for the enterprise
    ```
    PS > Get-KeeperSecurityAuditReport
    ```
    Export to JSON
    ```
    PS > Get-KeeperSecurityAuditReport -Format json -Output security-audit.json
    ```
    Filter to a node subtree
    ```
    PS > Get-KeeperSecurityAuditReport -Node "Sales"
    ```

35. Run the BreachWatch enterprise report
    ```
    PS > Get-KeeperBreachWatchReport
    ```
    or using the alias
    ```
    PS > bw-report
    ```

36. Run an action report on enterprise users
    ```
    PS > Get-KeeperActionReport
    ```
    or using the alias
    ```
    PS > action-report
    ```
    Shows users who haven't logged in for 30 days. Use `-Target` to change status filter, `-DaysSince` for time period, `-ApplyAction` to lock/delete/transfer users.
    ```
    PS > action-report -Target locked -ApplyAction delete -DryRun
    ```
    Preview deleting locked users without executing.

37. Share report - summary of all shares grouped by target
    ```
    PS > Get-KeeperShareReport
    ```
    Show owner report with share dates and team member expansion
    ```
    PS > Get-KeeperShareReport -Owner -ShareDate -ShowTeamUsers
    ```
    Show shared folders listing
    ```
    PS > Get-KeeperShareReport -Folders
    ```
38. Shared records report - flat listing of all shared records with share details
    ```
    PS > Get-KeeperSharedRecordsReport
    ```
    or using aliases
    ```
    PS > ksrr
    ```
    Include all shared records (not just owned)
    ```
    PS > Get-KeeperSharedRecordsReport -AllRecords
    ```
    Expand team shares to individual members
    ```
    PS > Get-KeeperSharedRecordsReport -ShowTeamUsers
    ```

39. Enterprise audit alerts — configure and inspect notification rules for audit events (enterprise admin)
    ```
    PS > Get-KeeperAuditAlert -Action list
    ```
    View one alert by name or numeric ID
    ```
    PS > Get-KeeperAuditAlert -Action view -Target 'My Alert'
    ```
    Alert history (sent / throttled events) for a given alert
    ```
    PS > Get-KeeperAuditAlert -Action history -Target 1
    ```
40. Risk management report - enterprise stats
    ```
    PS > Get-KeeperRiskManagementReport
    ```
    or using the alias
    ```
    PS > risk-report
    ```
    Per-user login and record details
    ```
    PS > Get-KeeperRiskManagementReport -Action enterprise-stat-details
    ```
    Security alerts summary with 30-day trends
    ```
    PS > Get-KeeperRiskManagementReport -Action security-alerts-summary
    ```
    Security alerts detail for a specific event type
    ```
    PS > Get-KeeperRiskManagementReport -Action security-alerts-detail -AuditEventType 1001
    ```
    Get security benchmark statuses
    ```
    PS > Get-KeeperRiskManagementReport -Action security-benchmarks-get
    ```
    Set security benchmark status
    ```
    PS > Get-KeeperRiskManagementReport -Action security-benchmarks-set -BenchmarkFields "SB_ENFORCE_STRONG_MASTER_PASSWORD:RESOLVED"
    ```

41. Compliance report
    ```
    PS > compliance-report
    ```
    Export to CSV
    ```
    PS > compliance-report -Format csv -Output report.csv
    ```
    Filter by user or node
    ```
    PS > compliance-report -Username user@company.com
    PS > compliance-report -Node "Sales"
    ```

42. Password aging report
    ```
    PS > aging-report
    ```
    Show passwords older than 6 months
    ```
    PS > aging-report -Period 6m
    ```
    Set a fixed cutoff date and export to JSON
    ```
    PS > aging-report -CutoffDate "2025-01-01" -Format json -Output aging.json
    ```
    Only records in shared folders, exclude deleted
    ```
    PS > aging-report -InSharedFolder -ExcludeDeleted
    ```

43. Record-access report
    ```
    PS > record-access-report -Email user@company.com
    ```
    Vault view for all users, export to CSV
    ```
    PS > record-access-report -Email @all -ReportType vault -Format csv -Output access.csv
    ```
    Filter by node
    ```
    PS > record-access-report -Email user@company.com -Node "Engineering"
    ```

44. Compliance team report
    ```
    PS > compliance-team-report
    ```
    Show team members and filter by node
    ```
    PS > compliance-team-report -ShowTeamUsers -Node "Sales"
    ```
    Export to CSV
    ```
    PS > compliance-team-report -Format csv -Output teams.csv
    ```

45. Compliance summary report
    ```
    PS > compliance-summary-report
    ```
    Filter by node and export to JSON
    ```
    PS > compliance-summary-report -Node "Engineering" -Format json -Output summary.json
    ```

46. Compliance shared-folder report
    ```
    PS > compliance-shared-folder-report
    ```
    Include team members in the email column
    ```
    PS > compliance-shared-folder-report -ShowTeamUsers
    ```
    Filter by node and export to CSV
    ```
    PS > compliance-shared-folder-report -Node "Sales" -Format csv -Output sf-report.csv
    ```

47. External shares report
    ```
    PS > external-shares-report
    ```
    Remove external shares
    ```
    PS > external-shares-report -Action remove
    ```
    Remove only direct shares without confirmation
    ```
    PS > external-shares-report -Action remove -ShareType direct -Force
    ```


48. Sync EPM data
    ```
    PS > Sync-KeeperEpm
    ```
    or using the alias
    ```
    PS > kepm-sync
    ```
    Perform a full sync (instead of incremental)
    ```
    PS > Sync-KeeperEpm -Reload
    ```

49. List all EPM deployments
    ```
    PS > Get-KeeperEpmDeploymentList
    ```
    or using the alias
    ```
    PS > kepm-deployment-list
    ```

50. View a single EPM deployment
    ```
    PS > Get-KeeperEpmDeployment "MyDeployment"
    ```
    or by UID
    ```
    PS > kepm-deployment-view "abc123-uid"
    ```

51. Add a new EPM deployment
    ```
    PS > Add-KeeperEpmDeployment -Name "Production Agents"
    ```
    or using the alias
    ```
    PS > kepm-deployment-add -Name "Production Agents"
    ```
    Allow duplicate name
    ```
    PS > Add-KeeperEpmDeployment -Name "Production Agents" -Force
    ```

52. Update an EPM deployment
    ```
    PS > Update-KeeperEpmDeployment "MyDeployment" -Name "New Name"
    ```
    Disable a deployment
    ```
    PS > kepm-deployment-edit "MyDeployment" -Enable off
    ```
    Re-enable a deployment
    ```
    PS > kepm-deployment-edit "MyDeployment" -Enable on
    ```

53. Remove an EPM deployment
    ```
    PS > Remove-KeeperEpmDeployment "MyDeployment"
    ```
    Skip confirmation
    ```
    PS > kepm-deployment-delete "MyDeployment" -Force
    ```

54. Get deployment token and download URLs
    ```
    PS > Get-KeeperEpmDeploymentDownload "MyDeployment"
    ```
    Save token and URLs to a file
    ```
    PS > kepm-deployment-download "MyDeployment" -File "deployment-info.txt"
    ```

55. EPM — list agents and their collections
    ```
    PS > kepm-agent-list
    ```
    View a specific agent
    ```
    PS > kepm-agent-view "AGENT_UID_OR_MACHINE_NAME"
    ```
    List collections linked to an agent
    ```
    PS > kepm-agent-collection "AGENT_UID" -CollectionVerbose
    ```

56. EPM — manage collections
    ```
    PS > kepm-collection-list
    ```
    Filter by type (1=OS Build, 2=Application, 3=User Account, 4=Group Account, 202=OS Version)
    ```
    PS > kepm-collection-list -CollectionType 2
    ```
    Add a collection
    ```
    PS > Add-KeeperEpmCollection -CollectionType 2 -Data '{"Name":"MyApp","Path":"C:\\app.exe"}'
    ```
    Link a collection to an agent
    ```
    PS > kepm-collection-connect "COLLECTION_UID" -LinkType agent -LinkUid "AGENT_UID"
    ```
    Remove all collections of a type
    ```
    PS > kepm-collection-wipeout 2 -Force
    ```

57. List EPM approval requests
    ```
    PS > Get-KeeperEpmApprovalList
    ```
    or using the alias
    ```
    PS > kepm-approval-list
    ```
    Filter by status
    ```
    PS > Get-KeeperEpmApprovalList -Type pending
    PS > Get-KeeperEpmApprovalList -Type approved
    PS > Get-KeeperEpmApprovalList -Type denied
    ```

58. View a single EPM approval
    ```
    PS > Get-KeeperEpmApproval "approval-uid-here"
    ```
    or using the alias
    ```
    PS > kepm-approval-view "approval-uid-here"
    ```

59. Approve a pending EPM approval
    ```
    PS > Approve-KeeperEpmApproval "approval-uid-here"
    ```
    or using the alias
    ```
    PS > kepm-approval-approve "approval-uid-here"
    ```

60. Deny a pending EPM approval
    ```
    PS > Deny-KeeperEpmApproval "approval-uid-here"
    ```
    or using the alias
    ```
    PS > kepm-approval-deny "approval-uid-here"
    ```

61. Remove an EPM approval record
    ```
    PS > Remove-KeeperEpmApproval "approval-uid-here"
    ```
    Skip confirmation
    ```
    PS > kepm-approval-remove "approval-uid-here" -Force
    ```

62. Rotate a PAM user credential (on-demand)
    ```
    PS > Invoke-KeeperPamActionRotate -RecordUid "<pamUser-uid-or-title>"
    ```
    or using the alias
    ```
    PS > pam-action-rotate -r "<pamUser-uid-or-title>"
    ```
    Folder dry-run
    ```
    PS > pam-action-rotate -Folder "<shared-folder-uid>" -DryRun
    ```

63. Check a scheduled PAM action job
    ```
    PS > Get-KeeperPamActionJobInfo -JobId "<job-id>" -Gateway "<gateway-uid>"
    ```
    or using the alias
    ```
    PS > pam-action-job-info -j "<job-id>" -g "<gateway-uid>"
    ```

64. Edit PAM connection settings
    ```
    PS > Set-KeeperPamConnection -Record "<resource-uid>" -Configuration "<pam-config-uid>" -Protocol ssh -Connections on
    ```
    or using the alias
    ```
    PS > pam-connection-edit -r "<resource-uid>" -c "<pam-config-uid>" -Protocol rdp -ConnectionsRecording on
    ```

65. Edit PAM Remote Browser Isolation (RBI) settings
    ```
    PS > Set-KeeperPamRbi -Record "<pamRemoteBrowser-uid>" -Configuration "<pam-config-uid>" -RemoteBrowserIsolation on
    ```
    or using the alias
    ```
    PS > pam-rbi-edit -r "<pamRemoteBrowser-uid>" -c "<pam-config-uid>" -AllowCopy off -fu on -fd on
    ```

66. Run PAM launch preflight
    ```
    PS > Invoke-KeeperPamLaunch -Record "<pamMachine-uid-or-title>"
    ```
    or using the alias
    ```
    PS > pam-launch -r "<pamMachine-uid-or-title>" -Credential "<pamUser>" -Gateway "<gateway-uid>"
    ```
