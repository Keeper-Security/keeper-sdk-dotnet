# Commander CLI

[![.NET](https://img.shields.io/badge/.NET-8.0-512BD4)](https://dotnet.microsoft.com/)
[![License](https://img.shields.io/github/license/Keeper-Security/keeper-sdk-dotnet)](../LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)](https://github.com/Keeper-Security/keeper-sdk-dotnet)

> Command-line interface for Keeper Password Manager vault management and automation

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Building](#building)
  - [Running](#running)
- [Quick Start Guide](#quick-start-guide)
- [Command Reference](#command-reference)
- [Configuration](#configuration)
- [Examples](#examples)
- [SDK Integration](#sdk-integration)
- [Support](#support)

## Overview

Commander CLI is a full-featured command-line application built on the Keeper .NET SDK. It provides interactive and scriptable access to your Keeper vault, enabling record management, folder operations, sharing, enterprise administration, and more.

## Features

- **Vault Management** - Full access to records, folders, and shared folders
- **Record Operations** - Create, read, update, delete records with attachments
- **Folder Management** - Organize your vault with folders and subfolders
- **Sharing** - Manage shared folders and record permissions
- **Enterprise Administration** - User, team, role, and device management
- **BreachWatch Integration** - Monitor compromised credentials
- **Secrets Manager** - KSM commands for application secrets
- **Security Reports** - Generate password security reports
- **Audit Logs** - Access enterprise audit trail
- **Import/Export** - Bulk operations with JSON files
- **Interactive Shell** - Tab completion and command history
- **Cross-Platform** - Works on Windows, macOS, and Linux

## Getting Started

### Prerequisites

- [.NET 8.0 SDK](https://dotnet.microsoft.com/download) or later
- .NET Framework 4.7.2+ (Windows only)
- A Keeper Security account ([sign up here](https://keepersecurity.com))

### Building

#### Clone the Repository

```bash
git clone https://github.com/Keeper-Security/keeper-sdk-dotnet.git
cd keeper-sdk-dotnet
```

#### Build the Commander CLI

```bash
# Build Commander project only
dotnet build Commander/Commander.csproj

# Or build entire solution
dotnet build KeeperSdk.sln
```

#### Build Output Locations

- **.NET 8.0**: `Commander/bin/Debug/net8.0/`
- **.NET Framework 4.7.2** (Windows): `Commander/bin/Debug/net472/`

### Running

#### Option 1: Run from Build Directory

```bash
# .NET 8.0
cd Commander/bin/Debug/net8.0
dotnet Commander.dll

# Windows with .NET Framework
cd Commander\bin\Debug\net472
Commander.exe
```

#### Option 2: Run Directly from Project

```bash
dotnet run --project Commander/Commander.csproj
```

## Quick Start Guide

### First Time Setup

1. **Launch Commander** - You'll see the interactive prompt:
   ```
   My Vault>
   ```

2. **Login to Keeper**:
   ```bash
   My Vault> login
   ```
   
   Enter your credentials when prompted:
   - Email address
   - Master password
   - Two-factor authentication code (if enabled)
   - Approve device if required

3. **Sync Your Vault**:
   ```bash
   My Vault> sync-down
   # or use the alias
   My Vault> d
   ```

4. **List Your Records**:
   ```bash
   My Vault> list
   # or
   My Vault> ls -l
   ```

5. **Get Record Details**:
   ```bash
   My Vault> get <record-uid-or-title>
   ```

### Basic Workflow Example

```bash
# Login and sync
My Vault> login
My Vault> sync-down

# Navigate folders
My Vault> ls
My Vault> cd Work/Production
Work/Production> tree

# Search for records
Work/Production> search database
Work/Production> list password:.*123.*

# Get record information
Work/Production> get "MySQL Database"

# Create a new record
Work/Production> add-record
Title: API Server
Login: admin
Password: <generated>
URL: https://api.example.com

# Update existing record
Work/Production> update-record "API Server" --password <new-password>

# Upload attachment
Work/Production> upload-attachment "API Server" ~/config.json

# Share a record
Work/Production> share-record "API Server" --email user@company.com --write
```

## Command Reference

### Authentication Commands

| Command | Alias | Description |
|---------|-------|-------------|
| `login` | | Login to your Keeper account |
| `sync-down` | `d` | Download & decrypt vault data |
| `logout` | | Logout and clear session |
| `whoami` | | Display current user information |

### Device Management Commands

| Command | Description |
|---------|-------------|
| `device-list [--format table\|json] [--output FILE]` | List devices registered to the current account. `--output` applies only to JSON output. |
| `device-action <action> <device...>` | Perform `logout`, `remove`, `lock`, `unlock`, `account-lock`, `account-unlock`, `link`, or `unlink`. A device can be a row ID from `device-list`, a full/token-prefix ID, or a device name. |
| `device-rename <device> <new-name>` | Rename one device selected by row ID, token ID/prefix, or name. |

`link` and `unlink` require at least two device identifiers. Ambiguous device names or token prefixes are rejected; use a row ID or a more specific token.

### Vault Navigation & Search

| Command | Alias | Description |
|---------|-------|-------------|
| `search [--format table\|json] [--limit N] [pattern]` | `list` | Search vault (supports regex patterns). JSON returns an array of `record_uid`, `title`, `type`, and `info`; `list` accepts the same options. |
| `ls` | | List current folder contents |
| `cd` | | Change current folder |
| `tree` | | Display folder structure as tree |

For JSON search results, use `search --format json database` or `list --format json`. Both return a JSON array; `--limit N` still limits the records returned.

### Record Management

`nsf-record-history` is an alias of `record-history`; either name accepts classic or NSF records. Restore saves the selected revision as a new update without a confirmation prompt and queues a revision-restored audit event. NSF restore writes typed record data and does not restore file contents outside that data.

| Command | Alias | Description |
|---------|-------|-------------|
| `get` | | Get detailed information about records, folders, teams, etc. |
| `add-record` | `add` | Create a new record |
| `update-record` | `edit` | Update existing record |
| `rm` | | Remove record(s) |
| `mv` | | Move record or folder to different location |
| `record-history` | `nsf-record-history` | Display classic or NSF record version history |
| `record-type-info` | `rti` | Get record type information |
| `share-record` | | Manage record sharing permissions |
| `nsf-record-add` | | Add an NSF record (`--folder`, `-t/--type`, `--title`, optional fields) |
| `nsf-share-record` | | Grant or revoke NSF record access (`-e`, `-a`, `-r`, `-R`, `--dry-run`, expiration options) |

Property-file (`keyValuePairs`) fields can be supplied manually or loaded from a file:

```text
add-record -t propertyFile --title "App config" -k '$JSON:{"PORT":"443","APP_ENV":"prod"}'
add-record -t propertyFile --title "App config" 'f.keyValuePairs.Overrides=$JSON:{"KEY_EVENTS":"off","PORT":"443"}'
add-record -t propertyFile --title "App config" --key-value-file Overrides=./overrides.env
update-record <record-uid> 'f.keyValuePairs.Overrides=$JSON:{"PORT":"8443","APP_ENV":"staging"}'
```

Inline `KEY=VALUE; ...` text is not accepted (a value may contain `;`): give `$JSON:<json>` (an object, or an array of `{key, value, notes}`), or use `property-file set` for single variables. Repeat
`--key-value-file` to load additional files. `-k` supplies pairs to the unnamed group;
`f.keyValuePairs.NAME=...` adds or replaces the named standard group `NAME` while
preserving other groups. `keyValuePairs.LABEL=...` addresses a custom key/value-pairs field
labeled `LABEL`. Files support `.env`, `.properties`, `.json`, `.yaml`, `.yml`, and `.toml`;
the file name is used as the group name unless `[NAME=]FILE` is specified. Every variable
stays in its group; use `--auto-mask` to move password-like keys (for example `API_KEY`,
`password`, and `token`) into masked password fields. `add-record --syntax-help`

### Property file variables (`property-file`, alias `pf`)

`property-file` edits the variable groups and variables of `propertyFile` records (classic and Keeper Drive) in the format the Keeper Vault uses.
A group has a stable `id` (never changed), a name (not unique) and ordered variables (`key`, `value`, `notes`). A property file always keeps at least one group.
Groups are selected with `-g/--group` by id or by a name that is unique in the record; without `--group` the first group is used.
Values are never masked or moved because of their name; `get` masks every value in the table unless `--unmask` is given.

| Command | What it does |
|---|---|
| `property-file list RECORD [--format json]` | Groups with id, name and variable count |
| `property-file get RECORD [-g GROUP] [--format table\|json\|env\|properties] [--unmask] [--output FILE]` | Show or export variables (json/env/properties hold real values) |
| `property-file create TITLE [KEY=VALUE ...] [--folder F] [--group-name N] [--file PATH [--format F]] [--note KEY=NOTE]` | New record with one group; `KEY=VALUE` arguments are set over the file's values, and a note may name a file variable |
| `property-file set RECORD [KEY=VALUE ...] [-g GROUP] [--note KEY=NOTE]` | Add variables or change values and notes; new ones go last |
| `property-file unset RECORD KEY ... [-g GROUP]` | Delete variables |
| `property-file rename-key RECORD OLD NEW [-g GROUP]` | Rename a variable keeping value, note and position |
| `property-file group-add RECORD [KEY=VALUE ...] [--name N] [--file PATH [--format F]] [--note KEY=NOTE]` | Add a group at the end |
| `property-file group-rename RECORD -g GROUP --name N` | Rename a group (id unchanged) |
| `property-file group-remove RECORD (-g GROUP \| --all)` | Delete groups (one empty group remains) |
| `property-file import RECORD --file PATH [-g GROUP \| --new-group N \| --unnamed-group] [--mode replace\|merge\|append] [--remove-key K] [--on-conflict P]` | Import local files |
| `property-file resolve-duplicates RECORD [-g GROUP] --keep first\|last` | Keep one value per name that repeats with different values (an error when none repeats) |

Put `KEY=VALUE` arguments before options such as `--file`, `--note` and `--remove-key`, which take every following value (give several files as `--file a.env b.env`). Use `$BASE64:<base64>` for values with awkward characters.
`--expected-revision N` makes an edit fail without changes when the record revision differs.
Variables are saved with the Vault's rules: names are trimmed (JavaScript `trim()` rules), identical repeats collapse, and a name that repeats with different values is refused
(use `resolve-duplicates`, `set NAME=VALUE` or `unset NAME`). Import rules: `replace`/`merge` are all-or-nothing (512 KiB, 10,000 variables, errors by line, never with values);
`append` follows the Vault's import dialog, skips and reports unusable lines, and settles conflicts with `--on-conflict keep-existing|keep-imported` (default: fail and list the names).

NSF CLI compatibility: `nsf-record-add` now requires `--title` and `-t/--type` instead of a positional title and an implicit `login` type. `nsf-share-record` requires `-r/--role` for grants instead of defaulting to `viewer`; existing scripts should add `-r viewer` where appropriate. Sharing also accepts `--contacts-only` and `--rotate-on-expiration`.

For NSF field updates, the first dot or colon after `c.` or `f.` separates the field type from its label. Use `c.text.Environment.Name=value` for a custom text field labeled `Environment.Name`. The shorthand `c.Environment=value` creates a custom text field, but shorthand labels cannot contain dots or colons. There is no escape syntax for the separator; use an explicit field type when the label contains one.

Use `get --format json <record-uid>` for a classic record object, or `get --format json --folder <folder-uid>` for a classic folder object. These use consistent field names and slash-delimited folder paths. Hidden record values are masked unless `--unmask` is supplied.
Classic shared-folder JSON uses the same parent folder location shape (`uid: null`, `path: "/"` at the vault root). Unsupported record types return a clear error when JSON is requested.

### Attachment Management

| Command | Alias | Description |
|---------|-------|-------------|
| `download-attachment` | | Download file attachment(s) from record |
| `upload-attachment` | | Upload file attachment to record |
| `delete-attachment` | | Delete attachment from record |

### Folder Management

| Command | Alias | Description |
|---------|-------|-------------|
| `mkdir` | | Create new folder |
| `rmdir` | | Remove folder |
| `update-dir` | | Update folder properties |

### Shared Folder Commands

| Command | Alias | Description |
|---------|-------|-------------|
| `sf-list` | | List all shared folders |
| `sf-user` | | Manage shared folder user permissions |
| `sf-record` | | Manage shared folder record permissions |

### Trash Management

| Command | Alias | Description |
|---------|-------|-------------|
| `trash` | | Manage deleted records in trash |

Trash status values are `Record`, `Share` (an orphaned shared record), `Folder` (a deleted shared folder or its records), `NSF Record`, and `NSF Folder`.

### Device Management

| Command | Alias | Description |
|---------|-------|-------------|
| `devices` | | Manage other devices |
| `this-device` | | Manage current device settings |

### Enterprise Commands

| Command | Alias | Description |
|---------|-------|-------------|
| `enterprise-get-data` | `eget` | Retrieve enterprise data |
| `enterprise-info` | `ei` | Get enterprise information (tree, node, user, team, role, managed company) |
| `enterprise-node` | `en` | Manage enterprise organizational nodes (tree, add, update, delete, wipe-out, etc.) |
| `enterprise-user` | `eu` | Manage enterprise users |
| `enterprise-team` | `et` | Manage enterprise teams |
| `team-approve` | `ta` | Approve queued teams and users provisioned by SCIM/Bridge |
| `enterprise-push` | | Populate user and team vaults with predetermined records |
| `list-team` | | List enterprise teams with optional filters |
| `enterprise-role` | `er` | Manage enterprise roles (list, view, add, delete, update, copy, membership, etc.) |
| `enterprise-device` | `ed` | Manage user devices |
| `transfer-user` | | Transfer user account ownership |
| `extend-account-share-expiration` | | Extend account share expiration |
| `audit-report` | | Run audit trail reports |

### MSP Commands (MSP accounts only)

| Command | Alias | Description |
|---------|-------|-------------|
| `msp-info` | `mi` | Display MSP details |
| `msp-down` | `md` | Refresh local MSP data from server |
| `msp-add` | `ma` | Create managed company |
| `msp-update` | `mu` | Modify managed company licenses |
| `msp-remove` | `mrm` | Remove managed company |
| `switch-to-mc` | | Switch context to managed company |
| `switch-to-msp` | `msp` | Switch context back to MSP (when in MC context) |
| `exit` | | When in MC context, also returns to MSP |

### Record Type Management

| Command | Alias | Description |
|---------|-------|-------------|
| `record-type-add` | | Add a new custom record type |
| `record-type-update` | | Update existing record type |
| `record-type-delete` | | Delete custom record type |
| `load-record-types` | | Bulk load record types from JSON file |
| `download-record-types` | | Export record types to JSON file |

### Security & Reporting

| Command | Alias | Description |
|---------|-------|-------------|
| `password-report` | | Generate comprehensive password security report |
| `file-report` | | List records with file attachments, verify download accessibility |
| `find-duplicates` | | Find records with duplicate passwords or criteria |
| `breachwatch` | | BreachWatch security monitoring commands |

### Import/Export & Membership

| Command | Alias | Description |
|---------|-------|-------------|
| `import` | | Import records from JSON file |
| `download-membership` | | Export shared folder/team membership to JSON |
| `apply-membership` | | Load shared folder membership from JSON file |


### Other Commands

| Command | Alias | Description |
|---------|-------|-------------|
| `ksm` | | Keeper Secrets Manager commands |
| `one-time-share` | | Manage one-time secure shares |
| `clear` | `c` | Clear the screen |
| `help` | `?` | Display help information |
| `quit` | `q` | Exit Commander |

## Configuration

### Configuration Storage

Commander stores configuration data securely on your local system:

- **Device token** - Avoids repeated two-factor authentication
- **Last login email** - Pre-fills login prompt
- **Session data** - Maintains authentication state

**Storage Locations:**
- **Windows**: `%APPDATA%\Keeper\`
- **macOS/Linux**: `~/.keeper/`

This configuration is shared across all Keeper .NET SDK applications, allowing seamless switching between Commander CLI, PowerCommander, and custom applications.

### Environment Variables

Configure Commander behavior with environment variables:

```bash
# Set custom configuration directory
export KEEPER_CONFIG_DIR=/path/to/config

# Enable debug logging
export KEEPER_DEBUG=true
```

## Examples

### Password Change Script

```bash
# Login and sync
login
sync-down

# Find database record
search "Production Database"

# Update password
update-record "Production Database" --password <new-secure-password>

# Verify update
get "Production Database"
```

### Bulk Record Import

```bash
# Prepare records.json file with your data
# Then import
import --file records.json --folder "Imported Records"
```

### Enterprise User Management

```bash
# Get enterprise data
enterprise-get-data

# List users
enterprise-user list

# Add user to team
enterprise-user add-to-team user@company.com "Engineering Team"

# Assign role
enterprise-role assign user@company.com "Administrator"
```

### Security Audit

```bash
# Generate password report
password-report --output report.csv

# Check BreachWatch status
breachwatch scan

# Generate audit report
audit-report --report-type=raw --report-format=csv --target=user@company.com
```

## SDK Integration

Commander CLI is a reference implementation built on the Keeper .NET SDK. For integrating Keeper into your own applications, see the [Sample Applications](../Sample/) which demonstrate:

### Example Applications

| Sample | Description | Features |
|--------|-------------|----------|
| [BasicAuthExample.cs](../Sample/BasicAuthExample.cs) | Simple authentication example | Master password auth, 2FA, device approval, basic vault sync |
| [Program.cs](../Sample/Program.cs) | Comprehensive SDK example | Advanced auth flows, typed records, attachments, shared folders, enterprise features |
| [WPFSample](../WPFSample/) | Desktop GUI application | Windows Presentation Foundation (WPF) integration |

### Key SDK Features Demonstrated

- **Authentication Flows**:
  - Master password authentication
  - Two-factor authentication (2FA)
  - Device approval workflow
  - Session management
  
- **Vault Operations**:
  - Creating and updating typed records
  - File attachment operations (upload/download/delete)
  - Folder and shared folder management
  - Non-shared data storage

- **Enterprise Features**:
  - User and team management
  - Role-based access control (RBAC)
  - Device management
  - Audit log retrieval
  - EPM: deployment download token contains the deployment private key—protect it like a password; do not log or expose it.

For complete SDK documentation, see:
- [.NET SDK README](../KeeperSdk/README.md)
- [Sample Applications README](../Sample/README.md)
- [API Documentation](https://keeper-security.github.io/gitbook-keeper-sdk/CSharp/html/R_Project_Documentation.htm)

## Troubleshooting

### Common Issues

**Issue: Login fails with "Invalid credentials"**
- Verify email and password are correct
- Check if 2FA code is required
- Ensure account is not locked

**Issue: Device approval required**
- Check your email for approval link
- Use `this-device` command to manage device settings
- Contact administrator if device approval is blocked

**Issue: "Vault out of sync" error**
- Run `sync-down` to refresh vault data
- Logout and login again if issue persists

**Issue: Permission denied on record operations**
- Verify you have appropriate permissions for the record/folder
- Check shared folder permissions with `sf-list`

## Support

### Nested Shared Folder permissions

`nsf-get --uid <uid>` shows direct permissions by default. Use `--show-inherited` to show inherited permission rows and `--show-denied` to show denied-access rows; the options can be combined. JSON permission entries include `inherited` and `denied_access` state fields.

### Get Help

- **Email**: commander@keepersecurity.com
- **Documentation**: [docs.keeper.io](https://docs.keeper.io/)
- **GitHub Issues**: [Report bugs or request features](https://github.com/Keeper-Security/keeper-sdk-dotnet/issues)
- **Website**: [keepersecurity.com](https://keepersecurity.com)
