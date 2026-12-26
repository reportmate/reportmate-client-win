# ReportMate Windows Client

ReportMate Client side Windows installer for gathering endpoint telemetry for monitoring dashboard using `osquery`.

Written in C# on .NET 10. Designed to run on its own or as a postflight script after Cimian's managed software update process. It collects detailed device information using `osquery`, WMI, the registry and PowerShell, and transmits it to the ReportMate API.

Full documentation lives in the [wiki](https://github.com/reportmate/reportmate-client-win/wiki). This README covers the essentials.

## Quick Start

### Building ReportMate

The project includes a unified PowerShell 7 build script that handles all package types:

Build everything with an auto-generated date version:

```powershell
.\build.ps1
```

Build a specific version:

```powershell
.\build.ps1 -Version "2026.09.03.1430"
```

Clean build with signing forced on:

```powershell
.\build.ps1 -Clean -Version "2026.09.03.1430" -Sign
```

**Prerequisites:**
- PowerShell 7+ ([Download](https://github.com/PowerShell/PowerShell/releases)) — the script refuses to run on Windows PowerShell 5.1
- .NET 10 SDK ([Download](https://dotnet.microsoft.com/download))
- `cimipkg` for MSI and NUPKG creation — downloaded automatically by `build.ps1` if it is not on `PATH`, in the repo root or in `release/`
- NuGet CLI (`nuget`) on `PATH` — `cimipkg` calls it to pack the NUPKG

**Output:** Three deployment packages in `release/`
- `ReportMate-{version}.msi` - Enterprise MSI installer (primary artifact)
- `ReportMate-{version}.nupkg` - Chocolatey/Cimian package
- `ReportMate-{version}.zip` - Manual installation archive

See [BUILD.md](BUILD.md) and the [Building and Releasing](https://github.com/reportmate/reportmate-client-win/wiki/Building-and-Releasing) wiki page for detailed build instructions and troubleshooting.

Development guide: [wiki](wiki/README.md)

The [wiki](https://github.com/reportmate/reportmate-client-win/wiki) is published from the [`wiki/`](wiki) folder. Change a page there by pull request; edits made directly on the wiki are overwritten.

## Directory Structure

The project uses a unified package structure that supports all deployment formats:

```
reportmate-client-win/
├── src/                    # C# source for managedreportsrunner.exe
│   ├── App/                  # WinUI app, Managed Reports Runner.exe
│   └── Shared/               # Code shared by the runner and the app
├── resources/              # ADMX policy template
├── usagetracker/           # C# source code for usagetracker.exe
├── tests/                  # xUnit test project
├── build/                  # Packaging inputs
│   ├── nupkg/             # cimipkg project for the NUPKG
│   │   ├── build-info.yaml   # Package metadata ({{VERSION}} substituted at build time)
│   │   ├── reportmate.nuspec
│   │   └── scripts/          # preinstall.ps1, postinstall.ps1
│   ├── pkg/               # cimipkg project for the MSI
│   │   ├── build-info.yaml
│   │   └── scripts/          # preinstall.ps1, postinstall.ps1
│   └── resources/         # Payload assets shared by both packages
│       ├── osquery/          # Modular osquery configuration
│       ├── module-schedules.json
│       ├── cimian-postflight.ps1
│       ├── install-tasks.ps1
│       └── uninstall-tasks.ps1
├── build.ps1              # Unified build script (PowerShell 7)
├── BUILD.md               # Detailed build documentation
├── .publish/              # .NET publish output (generated)
├── release/               # Generated packages (generated)
└── .github/workflows/     # CI/CD automation (ci.yml, release.yml)
```

## Installation Locations

After deployment, files are organized following Windows conventions:

### Binaries (`C:\Program Files\ReportMate\`)

- `managedreportsrunner.exe` - Main ReportMate executable (added to the machine `PATH` by the installer)
- `Managed Reports Runner.exe` - Settings, run and log window, with its Windows App SDK runtime files (the installer adds a Start Menu shortcut)
- `usagetracker.exe` - Per-user session companion that records application foreground and active time
- `speedtest.exe` - Ookla Speedtest CLI, used by the network module
- `appsettings.yaml` / `appsettings.template.yaml` - Configuration seeds, copied to `ProgramData` at install time
- `uninstall-tasks.ps1` - Removes the scheduled tasks
- `module-schedules.json` - Module-to-schedule mapping used to register the scheduled tasks
- `osquery/` - Query packs, copied to `ProgramData` at install time
- `version.txt` - Build and version information

### Working Data (`C:\ProgramData\ManagedReports\`)

- `appsettings.yaml` - Legacy settings file, the lowest layer above the built-in defaults
- `appsettings.template.yaml` - Reference copy; the client does not read it
- `osquery/` - Modular osquery configuration directory
  - `enabled-modules.json` - Module configuration
  - `modules/` - Individual module query files: `applications.json`, `hardware.json`, `identity.json`, `installs.json`, `inventory.json`, `management.json`, `network.json`, `peripherals.json`, `security.json`, `system.json`
- `config/`, `logs/`, `cache/`, `data/` - Created by the installer and populated at runtime
- `usagetracker/` - The one folder signed-in users can write to, for the usage tracker

The installer limits `C:\ProgramData\ManagedReports` to SYSTEM and Administrators (full control) and Users (read), apart from `usagetracker/`.

### Cimian Integration (`C:\Program Files\Cimian\`)

- `postflight.ps1` - Executed by Cimian after software updates; runs the `inventory` and `installs` modules

### Scheduled Tasks

The installer registers four collection tasks that run as SYSTEM, plus `ReportMate User Session Tracker`, which starts `usagetracker.exe` in the signed-in user's session at logon and daily at 09:00.

| Task | Runs | Modules |
|---|---|---|
| `ReportMate Hourly Collection` | Every hour | `security`, `network`, `management`, `identity`, `hardware` (quick storage) |
| `ReportMate 4-Hourly Collection` | Every 4 hours | `applications`, `inventory`, `system`, `peripherals` |
| `ReportMate Daily Collection` | Daily from 09:00 | `hardware` (deep storage) |
| `ReportMate All Modules Collection` | Daily from 04:00 | Full collection (quick storage); a NUPKG install registers it without `installs` |

Each collection task has a random delay. Schedules come from `build/resources/module-schedules.json`. Right after install, the MSI also sends a `--hello` and then a forced full collection.

## Architecture

```
scheduled task or Cimian postflight
                |
                v
    managedreportsrunner.exe
    SettingsLoader -> module processors (osquery, WMI, registry, PowerShell)
                |
                v
    C:\ProgramData\ManagedReports\cache\<timestamp>\
                |
                v
          ReportMate API
```

The modules are `applications`, `hardware`, `identity`, `installs`, `inventory`, `management`, `network`, `peripherals`, `security` and `system`.

See the [Architecture](https://github.com/reportmate/reportmate-client-win/wiki/Architecture) and [Modules](https://github.com/reportmate/reportmate-client-win/wiki/Modules) wiki pages for the run flow and the payload each module emits.

## Configuration Management

The application uses a configuration hierarchy to support enterprise deployment and management:

1. **Command-line flags** (`--api-url`, `--device-id`) - one run only (highest precedence)
2. **Policy** (`HKLM\SOFTWARE\Policies\ReportMate`) - Intune CSP / Group Policy
3. **Machine settings** (`HKLM\SOFTWARE\ReportMate\Settings`) - written by the installer, local administrators and the Managed Reports Runner app
4. **Legacy registry values** (`HKLM\SOFTWARE\Config\ReportMate`, then the values directly under `HKLM\SOFTWARE\ReportMate`) - deprecated; read only as a fallback
5. **Environment Variables** (prefix: `REPORTMATE_`, plus `API_URL` and `SERVER_URL` for the API URL) - never override policy, and never supply `Passphrase` or `ApiKey`
6. **Legacy settings file** (`C:\ProgramData\ManagedReports\appsettings.yaml`) - read only when no non-administrator can change it
7. **Application Defaults** (Embedded in binary) - Fallback values

Higher priority sources override lower priority ones; the protected credential store described below sits above the registry keys. Registry keys are read in the 64-bit view. Any setting the runner reads under `ReportMate:` can be set by a policy value of the same name.

MDM sets `HKLM\SOFTWARE\Policies\ReportMate`; the installer and local administrators use `HKLM\SOFTWARE\ReportMate\Settings`. On install or upgrade, any value in a legacy key that Settings lacks is copied into Settings and a deprecation warning is logged. Apart from credentials (below), nothing in the legacy keys is changed or deleted.

Credentials (`Passphrase`, `ApiKey`) are kept in `HKLM\SOFTWARE\ReportMate\Secrets`, which only SYSTEM and Administrators can read. Set them by policy as usual. On each run the runner moves a credential it finds in the policy or Settings key into `Secrets` and blanks the readable copy. A blanked policy value still marks the setting as managed. On each run and on install, a `Passphrase` or `ApiKey` found in a legacy key is moved too. It is stored when nothing else supplies one, and the legacy value is deleted only after `Secrets` reads it back. Logs name the setting and key, never the value. The app can show whether a credential is saved only when it runs as administrator; otherwise the field invites a new value. It never shows the value.

The runner runs as SYSTEM, so the installer limits `C:\ProgramData\ManagedReports` to SYSTEM and Administrators (full control) and Users (read). If `appsettings.yaml` is owned by a non-administrator, or a non-administrator can change it, the runner ignores the file and logs why.

### Policy template (ADMX)

`resources/ReportMate.admx` and `resources/en-US/ReportMate.adml` offer the settings on the app's Prefs tab as a machine policy under `HKLM\SOFTWARE\Policies\ReportMate`. The app disables each one it finds there, so it shows in gray, and the Prefs tab says that settings shown in gray have been configured by a policy.

On the Prefs tab every setting that policy does not manage is editable. Edits stay pending until **Save**, which writes them to `HKLM\SOFTWARE\ReportMate\Settings`. When the app is not running as administrator, Save asks for administrator approval and writes the values in a separate elevated run of the app that opens no window. The values reach that run over a one-time named pipe that only the signed-in user, Administrators and SYSTEM can open, so nothing, credentials included, is written to disk. The elevated run re-reads policy and skips every managed setting. If approval is declined, the edits stay pending. **Discard** drops them.

The Prefs tab also lists the scheduled tasks the installer registers. Each row shows the task's schedule, last result and state; clicking it expands the start type, status, account, path and arguments, triggers, last run, last result and next run, with times in the user's regional format. Tasks that run as SYSTEM can be read only by an administrator, so they show as Unknown otherwise.

- **Group Policy**: copy `ReportMate.admx` into `C:\Windows\PolicyDefinitions` (or the Central Store) and `ReportMate.adml` into its `en-US` folder. The settings appear under Computer Configuration > Administrative Templates > ReportMate.
- **Intune**: Devices > Configuration > Import ADMX, upload both files, then create an Imported Administrative Templates profile.

| Category | Policy | Value | Type |
|---|---|---|---|
| Connection | API URL | `ApiUrl` | REG_SZ |
| Connection | API key | `ApiKey` | REG_SZ |
| Connection | Client passphrase | `Passphrase` | REG_SZ |
| Collection | Collection interval (seconds) | `CollectionIntervalSeconds` | REG_DWORD |
| Collection | Maximum data age (minutes) | `MaxDataAgeMinutes` | REG_DWORD |
| Collection | API timeout (seconds) | `ApiTimeoutSeconds` | REG_DWORD |
| Collection | osquery path | `OsQueryPath` | REG_SZ |
| Collection | Storage analysis mode | `StorageMode` | REG_SZ (`auto`, `quick`, `deep`) |
| Behavior | Debug logging | `DebugLogging` | REG_DWORD 1/0 |
| Behavior | Cimian integration | `CimianIntegrationEnabled` | REG_DWORD 1/0 |
| Behavior | Skip certificate validation | `SkipCertificateValidation` | REG_DWORD 1/0 |
| Behavior | Maximum retry attempts | `MaxRetryAttempts` | REG_DWORD |
| Advanced | Device ID | `DeviceId` | REG_SZ |
| Advanced | User agent | `UserAgent` | REG_SZ |
| Advanced | Proxy URL | `ProxyUrl` | REG_SZ |

`ApiKey` and `Passphrase` set this way are written in plain text to the policy key, which every user on the device can read, until the next elevated run moves them into `Secrets` (see above), and again whenever the policy is re-applied. They are in the template for organisations that accept that exposure.

### Signed reports

The `DeviceIdentity` setting (registry value `DeviceIdentity`, REG_SZ, under `SOFTWARE\Policies\ReportMate` or `SOFTWARE\ReportMate\Settings`) signs each report so the server can tell which computer sent it. Unset or `off`, the default, adds nothing. `key` uses a machine key the client makes for itself (`ReportMate Device Identity`, in the TPM where there is one, not exportable, usable by SYSTEM and administrators). Any other value is the common name of a certificate issuer: the client signs with the newest valid certificate from that CA in `LocalMachine\My` and sends its own key alongside, so it can fall back to it if the certificate goes away. With Intune that name is `Microsoft Intune MDM Device CA`. A run that cannot use either key sends the report unsigned. A machine key somebody else made is left where it is and another name is used, which is reported until the server answers that it recorded it (a server with signing off does not). The client records its own key in `HKLM\SOFTWARE\ReportMate` (`DeviceKeyName`, `DeviceKeyProvider`, `DeviceKeyHash`): an error on the recorded key keeps it and sends the report unsigned, a different key under that name is left alone and replaced, and an error on a name with no record moves the client to another. If the recorded key is broken for good, delete those values and the next run makes a new one. Which value to use, and the server settings, are in the API's `wiki/Device-Credentials.md`.

A report that cannot be signed is still sent, with `X-Device-Problem` so the server can show it.

### Enterprise Deployment with CSP/OMA-URI

MDM sets registry values under `HKLM\SOFTWARE\Policies\ReportMate`; installers and local administrators use `HKLM\SOFTWARE\ReportMate\Settings`.

In Intune, create a custom Windows configuration profile with one OMA-URI setting per value:

| OMA-URI | Data type | Example value |
|---|---|---|
| `./Device/Vendor/MSFT/Registry/HKLM/SOFTWARE/Policies/ReportMate/ApiUrl` | String | `https://api.example.com` |
| `./Device/Vendor/MSFT/Registry/HKLM/SOFTWARE/Policies/ReportMate/Passphrase` | String | `your-passphrase` |
| `./Device/Vendor/MSFT/Registry/HKLM/SOFTWARE/Policies/ReportMate/DeviceId` | String | `WS-0001` |

Group Policy Preferences can deliver the same values to `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\ReportMate`, as can the ADMX template above.

`CollectionIntervalSeconds` is stored and shown but does not change when the scheduled tasks run. A `LogLevel` value does not change the log verbosity; use `DebugLogging` or `-vvv`.

#### Checking the configuration

```powershell
Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\ReportMate", "HKLM:\SOFTWARE\ReportMate\Settings" -ErrorAction SilentlyContinue
```

```powershell
& "C:\Program Files\ReportMate\managedreportsrunner.exe" info -v
```

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'ReportMate' } -MaxEvents 10
```

## Building and Deployment

### Development Workflow

1. **Source Code**: C# source files in `src/` (agent), `src/App/` (app) and `usagetracker/` (per-user companion)
2. **Build**: Run `.\build.ps1` to publish the executables and assemble the package payloads
3. **Package**: The same script produces the MSI and NUPKG via `cimipkg`, plus a ZIP archive
4. **Deploy**: Install the MSI or the NUPKG

### Automated CI/CD

The project includes two GitHub Actions workflows:

- `ci.yml` — runs on pull requests to `main` and on pushes to `main`. Checks that the ADMX files parse as XML, builds with `.\build.ps1 -NoSign -SkipMSI -SkipNUPKG -SkipZIP -Configuration Release`, then runs the xUnit test project. There is no scheduled build.
- `release.yml` — runs on pushed tags matching `v*` or a bare `YYYY.MM.DD.HHMM` date stamp. Builds with `.\build.ps1 -NoSign -Version <tag>`, checks that the binaries and MSI carry that version and that the app is in every package, then creates a GitHub release and uploads every `.msi`, `.nupkg` and `.zip` under `release/`.

**Release artifacts are unsigned.** Sign the binaries and the installer with your own code signing certificate before fleet distribution; the generated release notes include the `signtool` commands.

### Manual Deployment Options

#### MSI Installation (Recommended)

The MSI can carry an API URL and passphrase from a `.env` file in the repo root at build time (`PROD_API_URL` or `REPORTMATE_API_URL`, `PROD_PASSPHRASE` or `REPORTMATE_PASSPHRASE`); it does not accept an `API_URL` msiexec property. Without them, configure the device by policy, the app or the registry.

```powershell
msiexec /i ReportMate-{version}.msi /quiet /l*v "%TEMP%\reportmate-install.log"
```

#### Direct Executable

```powershell
.\managedreportsrunner.exe install --api-url "https://api.example.com"
.\managedreportsrunner.exe run
```

## Key Features

### Core Functionality

- **osquery Integration**: Leverages osquery for comprehensive system data collection
- **Cimian Integration**: Simple postflight script execution (no GUI integration)
- **Secure Communication**: HTTPS with certificate validation, unless `SkipCertificateValidation` is set
- **Configuration Management**: Multi-source configuration with Windows Registry and ADMX policy support
- **Error Handling**: Robust retry logic and comprehensive logging
- **Performance Optimization**: Efficient data collection with caching
- **Application Usage Analytics**: Tracks launch counts and session durations from process start and stop events, and foreground and active time from an in-session companion process

### Security Features

- **Privilege Management**: The runner requires administrator privileges (`requireAdministrator`); the app runs as the signed-in user and asks for elevation to save
- **Credential Storage**: `Passphrase` and `ApiKey` are kept in a registry key only SYSTEM and Administrators can read

### Enterprise Ready

- **MSI Installer**: Windows Installer package built by `cimipkg`
- **MDM Support**: Silent installation, and configuration by policy
- **Logging & Monitoring**: Windows Event Log integration under the `ReportMate` source

## Command Line Interface

Run data collection (the default action when no command is given):

```powershell
managedreportsrunner.exe run [--force] [--collect-only] [--transmit-only] [--run-module ID] [--run-modules A,B] [--hello] [--device-id ID] [--api-url URL] [--storage-mode quick|deep|auto]
```

Transmit the most recent cached payload without collecting:

```powershell
managedreportsrunner.exe transmit
```

Display device identity and current configuration:

```powershell
managedreportsrunner.exe info
```

Write the machine settings to `HKLM\SOFTWARE\ReportMate\Settings`:

```powershell
managedreportsrunner.exe install --api-url URL [--device-id ID]
```

`install` also accepts `--api-key` but does not read it; set `ApiKey` by policy, in the app or in the registry.

Print the client version:

```powershell
managedreportsrunner.exe version
```

Verbosity is controlled by `--verbose[=N]` (0–3) or the `-v` / `-vv` / `-vvv` shorthands. The full option and exit-code table is in the [Command Line Reference](https://github.com/reportmate/reportmate-client-win/wiki/Command-Line-Reference) wiki page.

## Requirements

### Runtime Requirements

- Windows 10/11 or Windows Server; the app needs build 17763 (Windows 10 1809, Server 2019) or later
- No .NET runtime on the endpoint — the agent, the app and the usage tracker are published self-contained for `win-x64`
- Administrator privileges for the runner
- Network connectivity to the ReportMate API

### Build Requirements

- .NET 10 SDK
- PowerShell 7+ (`build.ps1` enforces this)
- `cimipkg` for MSI and NUPKG creation, auto-downloaded from the [cimian-pkg releases](https://github.com/windowsadmins/cimian-pkg/releases) when missing
- `nuget` on `PATH` for the NUPKG step
- Windows 10/11 SDK (`makepri.exe`) to build the app's resources
- `gh` for `-CreateRelease`

### Optional Dependencies

- osquery - Expected at `C:\Program Files\osquery\osqueryi.exe`; the MSI tries to install it with `winget` when it is missing

## Integration Examples

### Cimian Postflight Script

The included `postflight.ps1` script runs the `inventory` and `installs` modules after Cimian runs `managedsoftwareupdate.exe`. It is installed to `C:\Program Files\Cimian\postflight.ps1` from `build/resources/cimian-postflight.ps1`.

### Manual Integration

```powershell
& "C:\Program Files\ReportMate\managedreportsrunner.exe" run
```

## Package Formats

The build produces three formats from the same sources:

### 1. MSI Installer (Primary)

- **Use Case**: Traditional Windows enterprise deployment (MDM configuration, SCCM, Intune)
- **Built by**: `cimipkg` from `build/pkg/`; there is no WiX authoring in this repository
- **Benefits**: Windows Installer features, Add/Remove Programs integration, silent installation

### 2. NUPKG Package

- **Use Case**: Chocolatey and Cimian package management
- **Built by**: `cimipkg --nupkg` from `build/nupkg/`

### 3. ZIP Archive

- **Use Case**: Manual deployment and testing
- **Contents**: The NUPKG payload, the MSI's installer scripts and a generated `install.bat`
- **Install**: run `install.bat <api-url>` from an elevated prompt. It runs the MSI's installer scripts, so it registers the scheduled tasks and restricts the data folder as the MSI does, then saves the API URL

## Registry Value Names

A value in the policy or Settings key is read as `ReportMate:<ValueName>`, except `LogLevel`. `ServerUrl` is accepted for `ApiUrl` and `CollectionInterval` for `CollectionIntervalSeconds`. Every key the client reads is listed on the [Configuration](https://github.com/reportmate/reportmate-client-win/wiki/Configuration) wiki page.

## Troubleshooting

The [Troubleshooting](https://github.com/reportmate/reportmate-client-win/wiki/Troubleshooting) wiki page covers the failure modes visible in the code. The most common starting points:

**API URL not configured** — set it in the machine settings:

```powershell
& "C:\Program Files\ReportMate\managedreportsrunner.exe" install --api-url "https://api.example.com"
```

**"osquery not found"** — install osquery, or point the client at a custom path:

```powershell
Set-ItemProperty -Path "HKLM:\SOFTWARE\ReportMate\Settings" -Name "OsQueryPath" -Value "C:\Tools\osquery\osqueryi.exe"
```

**API connectivity** — collect without transmitting and inspect the payload:

```powershell
& "C:\Program Files\ReportMate\managedreportsrunner.exe" run --collect-only -vvv
```

**"Access denied" errors** — the agent requires administrator rights:

```powershell
Start-Process -FilePath "C:\Program Files\ReportMate\managedreportsrunner.exe" -Verb RunAs -ArgumentList "run", "--force"
```

### Logs

The rolling Serilog file is `C:\ProgramData\ManagedReports\logs\reportmate-<yyyyMMdd>.log`. Per-run module output and the merged payload are written under `C:\ProgramData\ManagedReports\cache\<timestamp>\`. Verbosity is raised with `-v`, `-vv` or `-vvv` on the run itself, or for every run with the `DebugLogging` setting; see the [Logging](https://github.com/reportmate/reportmate-client-win/wiki/Logging) wiki page.

## Project Structure

```
reportmate-client-win/
├── src/                           # Agent source code
│   ├── Program.cs                 # Entry point and command line
│   ├── ReportMate.WindowsClient.csproj
│   ├── appsettings.json           # Copied into the MSI; not read by the client
│   ├── appsettings.yaml           # Seed for the legacy settings file
│   ├── app.manifest               # Windows application manifest
│   ├── App/                       # WinUI configuration app
│   ├── Configuration/             # Configuration management
│   ├── DataProcessing/            # Payload assembly
│   ├── Models/                    # Payload models
│   ├── Shared/                    # Code shared with the app
│   └── Services/                  # Core services
│       ├── ApiService.cs          # API communication
│       ├── ConfigurationService.cs
│       ├── DataCollectionService.cs
│       ├── ModularDataCollectionService.cs
│       ├── ModularOsQueryService.cs
│       ├── DeviceInfoService.cs
│       ├── Logger.cs
│       └── Modules/               # Per-module processors
├── usagetracker/                  # Per-user usage tracker
├── tests/                         # xUnit test project
├── build/                         # Packaging inputs (see Directory Structure)
├── build.ps1                      # Unified build script
├── resources/                     # ADMX policy template
├── wiki/                          # Wiki pages and development guide
├── .github/workflows/             # ci.yml and release.yml
└── README.md                      # This documentation
```

## Permissions

- **Program Files**: Read-only for users, write for administrators
- **ProgramData**: Full control for SYSTEM and Administrators, read for users; `usagetracker\` also accepts user writes

This structure ensures ReportMate integrates cleanly with enterprise management tools while maintaining security and following platform best practices.

## Support

If you encounter issues:

1. **Check logs** first - they contain detailed error information
2. **Verify configuration** with `managedreportsrunner.exe info`
3. **Reproduce with verbose output** using `managedreportsrunner.exe run --collect-only -vvv`
4. **Review the [wiki](https://github.com/reportmate/reportmate-client-win/wiki)** for advanced scenarios
