# ReportMate Post-Installation Script (cimipkg)
#
# Runs after cimipkg's payload copy. Configures registry, scheduled tasks,
# data directories, and Cimian integration.
#
# Hard-fails (exit 1) on errors so broken installs are visible in install
# logs and ARP rather than discoverable weeks later via stale dashboard
# data. Nice-to-have operations (PATH addition, Start Menu, winget-based
# osquery install) keep their own try/catch + Write-Warning so they can
# soft-fail without breaking the install. Must-have operations (scheduled
# task registration, payload presence) throw and bubble to the master
# catch.

$ErrorActionPreference = "Stop"

Write-Host "ReportMate Post-Installation Script (cimipkg)"
Write-Host "============================================="

$InstallDir = "C:\Program Files\ReportMate"

# ----------------------------------------------------------------------------
# ReportMate scheduled tasks are addressed by exact name through the Task
# Scheduler COM API, never found by enumerating the task store. One broken
# entry anywhere in the store -- typically another product's task whose
# definition file is gone ("Task cannot be loaded") -- makes every
# enumeration throw 0x80070002. Get-ScheduledTask -TaskName and
# Unregister-ScheduledTask enumerate underneath, so they fail too, while
# GetTask/DeleteTask by name are unaffected. Before this, that one entry
# failed every install with 1603 and left the device without a runner.
# Keep this block in step with build/resources/install-tasks.ps1,
# build/resources/uninstall-tasks.ps1 and preinstall.ps1.
# ----------------------------------------------------------------------------
$ReportMateTaskNames = @(
    'ReportMate Hourly Collection'
    'ReportMate 4-Hourly Collection'
    'ReportMate Daily Collection'
    'ReportMate All Modules Collection'
    'ReportMate User Session Tracker'
    # Retired names an older build may have left behind
    'ReportMate Data Collection'
    'ReportMate Data Transmission'
    'ReportMate Usage Tracker'
)

function Get-ReportMateTaskFolder {
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    return $service.GetFolder('\')
}

function Get-ReportMateTask {
    param($Folder, [string]$Name)
    try { return $Folder.GetTask($Name) } catch { return $null }
}

function Remove-ReportMateTask {
    param($Folder, [string]$Name)
    try {
        $Folder.DeleteTask($Name, 0)
        Write-Host "  Removed existing task: $Name"
    } catch {
        # 0x80070002 is "no task by that name", the normal case. DeleteTask
        # also clears a ReportMate entry that is itself broken, which
        # Register-ScheduledTask -Force cannot replace.
        if ($_.Exception.HResult -ne -2147024894) {
            Write-Warning "Could not remove task '$Name': $($_.Exception.Message)"
        }
    }
}

try {

# ----------------------------------------------------------------------------
# Verify expected files from the payload.
# A missing file means cimipkg's CAB extraction or our build produced an
# incomplete package -- fail loud here rather than register scheduled tasks
# against missing binaries (which would fail silently at run time and only
# surface when the dashboard goes dark).
# ----------------------------------------------------------------------------
$expectedPayload = @(
    'managedreportsrunner.exe'
    'usagetracker.exe'
    'appsettings.yaml'
    'module-schedules.json'
    'Managed Reports Runner.exe'
    'resources.pri'
)
# appsettings.json is not required: build.ps1 copies it with
# -ErrorAction SilentlyContinue, so the source may legitimately not ship one.
# appsettings.yaml is the canonical config and is always copied.
$missing = @()
foreach ($name in $expectedPayload) {
    if (-not (Test-Path (Join-Path $InstallDir $name))) { $missing += $name }
}
if ($missing.Count -gt 0) {
    throw "Missing expected files from payload: $($missing -join ', ')"
}

# ----------------------------------------------------------------------------
# ADD TO SYSTEM PATH: make managedreportsrunner.exe accessible from anywhere
# ----------------------------------------------------------------------------
Write-Host "Adding ReportMate to system PATH..."

try {
    $currentPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
    if ($currentPath -notlike "*$InstallDir*") {
        $newPath = $currentPath.TrimEnd(';') + ";$InstallDir"
        [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
        Write-Host "Added '$InstallDir' to system PATH"
        Write-Host "  NOTE: New terminal sessions will have access to managedreportsrunner.exe"
    } else {
        Write-Host "ReportMate already in system PATH"
    }
} catch {
    Write-Warning "Could not add to PATH: $_"
    Write-Host "  You can manually add '$InstallDir' to your system PATH"
}

# ----------------------------------------------------------------------------
# START MENU: shortcut to the Managed Reports Runner app for every user
# ----------------------------------------------------------------------------
try {
    $appExe = Join-Path $InstallDir "Managed Reports Runner.exe"
    $shortcutPath = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Managed Reports Runner.lnk"
    if (Test-Path $appExe) {
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = $appExe
        $shortcut.WorkingDirectory = $InstallDir
        $shortcut.Description = "Managed Reports Runner"
        $shortcut.Save()
        [Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) | Out-Null
        Write-Host "Start Menu shortcut: $shortcutPath"
    } else {
        Write-Warning "App not found at $appExe; Start Menu shortcut not created"
    }
} catch {
    Write-Warning "Could not create the Start Menu shortcut: $_"
}

function Enable-ReportMateKernelProcessLog {
    param(
        [string[]]$LogNames = @(
            "Microsoft-Windows-Kernel-Process/Analytic",
            "Microsoft-Windows-Kernel-Process/Operational"
        )
    )

    # Security Log (Event 4688/4689) is the preferred source for process telemetry on
    # Windows 10/11. Check for it first before attempting kernel log setup.
    try {
        $auditResult = & auditpol.exe /get /subcategory:"Process Creation" 2>&1
        if ($LASTEXITCODE -eq 0 -and ($auditResult -join "" -match "Success|Failure")) {
            Write-Host "Process telemetry: Security Log (Event 4688) audit is active"
            return $true
        }
        # Attempt to enable Security Log process creation auditing
        & auditpol.exe /set /subcategory:"Process Creation" /success:enable > $null 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Process telemetry: Enabled Security Log (Event 4688) process creation audit"
            return $true
        }
    } catch {
        Write-Verbose "Security Log audit check failed: $_"
    }

    # Fall back to kernel process event logs (older Windows versions)
    foreach ($logName in $LogNames) {
        Write-Verbose "Attempting kernel process telemetry log: $logName"

        try {
            & wevtutil gl $logName > $null 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Verbose "Telemetry log not available: $logName"
                continue
            }

            # Analytic/Debug logs must be disabled before changing settings
            if ($logName -like '*Analytic*' -or $logName -like '*Debug*') {
                & wevtutil sl $logName /e:false > $null 2>&1
            }
            & wevtutil sl $logName /e:true > $null 2>&1
            if ($LASTEXITCODE -eq 0) {
                Write-Host "Process telemetry: Kernel log enabled ($logName)"
                return $true
            }
        } catch {
            Write-Verbose ("Failed to configure kernel log {0}: {1}" -f $logName, $_.Exception.Message)
        }
    }

    Write-Warning "Process telemetry unavailable: Security Log audit and kernel logs could not be configured. Application usage tracking will be limited."
    return $false
}

# =================================================================
# CONFIGURATION VARIABLES
# =================================================================
# Configuration is sourced from:
# 1. Environment variables (highest precedence)
# 2. Bundled .env file in install directory
# 3. CSP/OMA-URI registry settings
# 4. Production defaults (Container Apps API endpoint)

# Load bundled .env file if environment variables aren't already set
$envFile = Join-Path "C:\Program Files\ReportMate" ".env"
if (-not (Test-Path $envFile)) {
    # During PKG install, .env may be alongside the scripts directory
    $envFile = Join-Path (Split-Path $PSScriptRoot -Parent) ".env"
}
if (Test-Path $envFile) {
    Get-Content $envFile | Where-Object { $_ -match '^[^#].*=' } | ForEach-Object {
        $parts = $_ -split '=', 2
        $key = $parts[0].Trim()
        $val = $parts[1].Trim()
        if (-not [Environment]::GetEnvironmentVariable($key, 'Process')) {
            [Environment]::SetEnvironmentVariable($key, $val, 'Process')
        }
    }
    Write-Host "Loaded configuration from bundled .env file"
}

$PROD_API_URL = if ($env:REPORTMATE_API_URL) { $env:REPORTMATE_API_URL } else { $env:PROD_API_URL }
$PROD_PASSPHRASE = if ($env:REPORTMATE_PASSPHRASE) { $env:REPORTMATE_PASSPHRASE } else { $env:PROD_PASSPHRASE }
# [bool]::Parse throws on anything but true/false, and under Stop that turned a
# value such as "1" in the environment into a failed install.
$AUTO_CONFIGURE = $env:REPORTMATE_AUTO_CONFIGURE -notmatch '^\s*(false|0|no|off)\s*$'

if ([string]::IsNullOrEmpty($env:PROD_API_URL) -and [string]::IsNullOrEmpty($PROD_API_URL)) {
    Write-Warning "PROD_API_URL environment variable not provided. ReportMate will rely on existing registry or manual configuration."
}

if ([string]::IsNullOrEmpty($env:PROD_PASSPHRASE) -and [string]::IsNullOrEmpty($PROD_PASSPHRASE)) {
    Write-Warning "PROD_PASSPHRASE environment variable not provided. Authentication must be configured separately."
}

# Initialize configuration variables
$ApiUrl = ""
$Passphrase = ""

$ProcessLogEnabled = Enable-ReportMateKernelProcessLog

# REGISTRY CONFIGURATION
# Standard keys: MDM sets HKLM\SOFTWARE\Policies\ReportMate; the installer and local
# administrators use HKLM\SOFTWARE\ReportMate\Settings. Credentials (Passphrase, ApiKey)
# live in HKLM\SOFTWARE\ReportMate\Secrets, readable by SYSTEM and Administrators only.
# HKLM\SOFTWARE\Config\ReportMate and the values directly under HKLM\SOFTWARE\ReportMate
# are deprecated: still read as fallbacks and copied into Settings here where Settings
# lacks them. The only change made to them is removing Passphrase and ApiKey once they
# are safely in the secrets key.
$PolicyPath = "HKLM:\SOFTWARE\Policies\ReportMate"
$SettingsPath = "HKLM:\SOFTWARE\ReportMate\Settings"
$SecretsPath = "HKLM:\SOFTWARE\ReportMate\Secrets"
$LegacyPaths = @("HKLM:\SOFTWARE\Config\ReportMate", "HKLM:\SOFTWARE\ReportMate")
$SecretNames = @("Passphrase", "ApiKey")
$StateNames = @("LastRunTime", "InstallTime", "Version")
$Aliases = @{ "ServerUrl" = "ApiUrl"; "CollectionInterval" = "CollectionIntervalSeconds" }

function Get-CanonicalName([string]$Name) {
    if ($Aliases.ContainsKey($Name)) { return $Aliases[$Name] }
    return $Name
}

# Names a key holds, under their current spelling.
function Get-CanonicalNames([string]$Path) {
    $key = Get-Item -Path $Path -ErrorAction SilentlyContinue
    if (-not $key) { return @() }
    return @($key.GetValueNames() | ForEach-Object { Get-CanonicalName $_ })
}

try {
    if (-not (Test-Path $SettingsPath)) {
        New-Item -Path $SettingsPath -Force | Out-Null
        Write-Host "Created registry key: $SettingsPath"
    }
} catch {
    Write-Warning "Failed to create registry key: $_"
}

# The secrets key gets its own ACL every time: SYSTEM and Administrators, nothing inherited.
# Nothing is written to it unless this succeeds.
$SecretsSecured = $false
try {
    $hklm64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $secretsKey = $hklm64.CreateSubKey('SOFTWARE\ReportMate\Secrets', $true)
    $SecretsAcl = New-Object System.Security.AccessControl.RegistrySecurity
    $SecretsAcl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $SecretsAcl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit', 'None', 'Allow')))
    }
    $secretsKey.SetAccessControl($SecretsAcl)
    $secretsKey.Dispose()
    $SecretsSecured = $true
    Write-Host "Secured $SecretsPath (SYSTEM and Administrators only)"
} catch {
    Write-Warning "Failed to secure registry key ${SecretsPath}; no credential will be written: $_"
}

# Credentials in the deprecated keys move to the secrets key, and only those two values are
# deleted from the legacy keys, never before the secrets key reads back what was stored.
# A legacy value is stored only when policy and Settings do not hold the name and the
# secrets key is empty (Config\ReportMate first); otherwise the stored value already
# wins, and the legacy copy is just removed. Values are never printed.
if ($SecretsSecured) {
    foreach ($name in $SecretNames) {
        try {
            $legacyWith = @()
            foreach ($legacyPath in $LegacyPaths) {
                $v = (Get-ItemProperty -Path $legacyPath -Name $name -ErrorAction SilentlyContinue).$name
                if (-not [string]::IsNullOrEmpty($v)) { $legacyWith += , @($legacyPath, $v) }
            }
            if ($legacyWith.Count -eq 0) { continue }

            $claimed = ((Get-CanonicalNames $PolicyPath) -contains $name) -or ((Get-CanonicalNames $SettingsPath) -contains $name)
            $stored = (Get-ItemProperty -Path $SecretsPath -Name $name -ErrorAction SilentlyContinue).$name
            $written = $null
            if (-not $claimed -and [string]::IsNullOrEmpty($stored)) {
                $written = $legacyWith[0][1]
                New-ItemProperty -Path $SecretsPath -Name $name -Value $written -PropertyType String -Force | Out-Null
            }

            $readBack = (Get-ItemProperty -Path $SecretsPath -Name $name -ErrorAction SilentlyContinue).$name
            $verified = if ($null -ne $written) { $readBack -ceq $written } else { -not [string]::IsNullOrEmpty($readBack) }
            if (-not $verified) {
                Write-Warning "Could not verify $name in $SecretsPath; readable copies in the deprecated keys were left in place"
                continue
            }
            if ($null -ne $written) { Write-Host "Stored $name from $($legacyWith[0][0]) in $SecretsPath" }
            foreach ($entry in $legacyWith) {
                Remove-ItemProperty -Path $entry[0] -Name $name -ErrorAction Stop
                Write-Host "Deleted the readable $name from the deprecated key $($entry[0])"
            }
        } catch {
            Write-Warning "Failed to move $name to ${SecretsPath}: $_"
        }
    }
}

# Copy legacy settings into Settings where Settings lacks them. Config\ReportMate first:
# it outranks the top-level key, as when the runner reads them. Credentials were handled
# above and are never copied into Settings.
$LegacyInUse = $false
foreach ($legacyPath in $LegacyPaths) {
    $legacy = Get-Item -Path $legacyPath -ErrorAction SilentlyContinue
    if (-not $legacy) { continue }
    $present = Get-CanonicalNames $SettingsPath
    # Current spellings before older ones, so ApiUrl wins over ServerUrl.
    $names = @($legacy.GetValueNames() | Where-Object { $_ } | Sort-Object { if ($Aliases.ContainsKey($_)) { 1 } else { 0 } })
    foreach ($name in $names) {
        $canonical = Get-CanonicalName $name
        if ($StateNames -contains $canonical) { continue }
        $LegacyInUse = $true
        if ($SecretNames -contains $canonical -or $present -contains $canonical) { continue }
        try {
            $value = $legacy.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
            if ($null -eq $value -or "$value" -eq "") { continue }
            $kind = $legacy.GetValueKind($name)
            New-ItemProperty -Path $SettingsPath -Name $canonical -Value $value -PropertyType $kind -Force | Out-Null
            $present += $canonical
            Write-Host "Copied $canonical from $legacyPath to $SettingsPath"
        } catch {
            Write-Warning "Failed to copy $name from ${legacyPath}: $_"
        }
    }
}
if ($LegacyInUse) {
    Write-Warning "Legacy ReportMate registry keys are deprecated ($($LegacyPaths -join ', ')). Use $PolicyPath for MDM and $SettingsPath locally. They are still read as fallbacks; only credentials were moved out of them."
}

# API URL and passphrase supplied with this package, where nothing already sets them.
# A legacy passphrase left in place (the secrets key could not be secured) still counts.
$settingsNames = Get-CanonicalNames $SettingsPath
$policyNames = Get-CanonicalNames $PolicyPath
$legacyNames = @($LegacyPaths | ForEach-Object { Get-CanonicalNames $_ })
if (-not [string]::IsNullOrEmpty($PROD_API_URL) -and $settingsNames -notcontains "ApiUrl") {
    try {
        New-ItemProperty -Path $SettingsPath -Name "ApiUrl" -Value $PROD_API_URL -PropertyType String -Force | Out-Null
        Write-Host "Set API URL: $PROD_API_URL"
    } catch {
        Write-Warning "Failed to set API URL: $_"
    }
}
if ($SecretsSecured -and -not [string]::IsNullOrEmpty($PROD_PASSPHRASE) -and $policyNames -notcontains "Passphrase" -and $settingsNames -notcontains "Passphrase" -and $legacyNames -notcontains "Passphrase") {
    try {
        $stored = (Get-ItemProperty -Path $SecretsPath -Name "Passphrase" -ErrorAction SilentlyContinue).Passphrase
        if ([string]::IsNullOrEmpty($stored)) {
            New-ItemProperty -Path $SecretsPath -Name "Passphrase" -Value $PROD_PASSPHRASE -PropertyType String -Force | Out-Null
            Write-Host "Set Client Passphrase: [CONFIGURED]"
        }
    } catch {
        Write-Warning "Failed to set Client Passphrase: $_"
    }
}

# Defaults, only where Settings has no value after the copy above, so an upgrade never
# resets what an administrator or the app set.
$Defaults = @(
    @{ Name = "CollectionIntervalSeconds"; Value = 3600; Type = "DWord" },
    @{ Name = "LogLevel"; Value = "Information"; Type = "String" },
    @{ Name = "OsQueryPath"; Value = "C:\Program Files\osquery\osqueryi.exe"; Type = "String" },
    @{ Name = "OsQueryConfigPath"; Value = "C:\ProgramData\ManagedReports\osquery"; Type = "String" }
)
$settingsNames = Get-CanonicalNames $SettingsPath
foreach ($default in $Defaults) {
    if ($settingsNames -contains $default.Name) { continue }
    try {
        New-ItemProperty -Path $SettingsPath -Name $default.Name -Value $default.Value -PropertyType $default.Type -Force | Out-Null
        Write-Host "Set default $($default.Name)"
    } catch {
        Write-Warning "Failed to set default $($default.Name): $_"
    }
}

# For the summary below: the API URL the runner will use, highest source first, and
# whether a passphrase is set anywhere. The passphrase value is never printed.
$EffectivePaths = @($PolicyPath, $SettingsPath) + $LegacyPaths
$ApiUrl = @($EffectivePaths | ForEach-Object { (Get-ItemProperty -Path $_ -Name ApiUrl -ErrorAction SilentlyContinue).ApiUrl } | Where-Object { $_ })[0]
$Passphrase = @((@($SecretsPath) + $EffectivePaths) | ForEach-Object { (Get-ItemProperty -Path $_ -Name Passphrase -ErrorAction SilentlyContinue).Passphrase } | Where-Object { $_ })[0]

# DIRECTORY STRUCTURE & FILE MANAGEMENT
$DataDirectories = @(
    "C:\ProgramData\ManagedReports",
    "C:\ProgramData\ManagedReports\config",
    "C:\ProgramData\ManagedReports\logs",
    "C:\ProgramData\ManagedReports\cache",
    "C:\ProgramData\ManagedReports\data"
)

foreach ($Directory in $DataDirectories) {
    if (-not (Test-Path $Directory)) {
        try {
            New-Item -ItemType Directory -Path $Directory -Force | Out-Null
            Write-Host "Created directory: $Directory"
        } catch {
            Write-Warning "Failed to create directory $Directory`: $_"
        }
    }
}

# Lock down the data directory. The runner runs as SYSTEM and trusts what it reads here,
# so only SYSTEM and Administrators may write: full control for both, read for Users,
# no inheritance from ProgramData (which lets any user create files). Explicit entries are
# cleared and children reset to inherit this ACL. Owners below the folder are left alone:
# the runner rejects a settings file a non-administrator owns. Well-known SIDs keep this
# working on non-English Windows.
$DataRoot = "C:\ProgramData\ManagedReports"
try {
    & icacls.exe $DataRoot /reset /Q | Out-Null
    & icacls.exe $DataRoot /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls exited with $LASTEXITCODE" }
    & icacls.exe $DataRoot /setowner "*S-1-5-32-544" /C /Q | Out-Null
    & icacls.exe "$DataRoot\*" /reset /T /C /Q | Out-Null
    Write-Host "Locked down $DataRoot (SYSTEM and Administrators full control, Users read)"
} catch {
    Write-Warning "Failed to set permissions on data directory: $_"
}

# usagetracker.exe runs as each signed-in user and writes its own JSON file here, so
# Users may create files in this one folder, and each user may change only the file
# they created (CREATOR OWNER).
$TrackerDir = Join-Path $DataRoot "usagetracker"
try {
    if (-not (Test-Path $TrackerDir)) { New-Item -ItemType Directory -Path $TrackerDir -Force | Out-Null }
    & icacls.exe $TrackerDir /grant "*S-1-5-32-545:(WD)" "*S-1-3-0:(OI)(IO)M" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls exited with $LASTEXITCODE" }
    Write-Host "Allowed users to write their own usage tracker files"
} catch {
    Write-Warning "Failed to set permissions on usage tracker directory: $_"
}

# ═══════════════════════════════════════════════════════════════════════════════
# ADD REPORTMATE TO SYSTEM PATH (handled at top of script - this is legacy/duplicate)
# ═══════════════════════════════════════════════════════════════════════════════
# PATH addition already handled above - skip duplicate section
if ($false) {  # Disabled - duplicate of earlier PATH addition
    try {
        $NewPath = "$CurrentPath;$ReportMatePath"
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "Machine")
        Write-Host "Added ReportMate to system PATH"
        
        # Broadcast WM_SETTINGCHANGE so new terminals pick up the PATH change
        Add-Type -TypeDefinition @"
            using System;
            using System.Runtime.InteropServices;
            public class Win32 {
                [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
                public static extern IntPtr SendMessageTimeout(
                    IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
                    uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
            }
"@
        $HWND_BROADCAST = [IntPtr]0xffff
        $WM_SETTINGCHANGE = 0x1a
        $result = [UIntPtr]::Zero
        [Win32]::SendMessageTimeout($HWND_BROADCAST, $WM_SETTINGCHANGE, [UIntPtr]::Zero, "Environment", 2, 5000, [ref]$result) | Out-Null
        Write-Host "Environment change broadcast sent"
        
        # Also update current session PATH
        $env:Path = "$env:Path;$ReportMatePath"
    } catch {
        Write-Warning "Failed to add ReportMate to PATH: $_"
    }
} else {
    Write-Host "ReportMate already in system PATH"
}

# Copy configuration files to ProgramData (they should be in payload root since PKG uses install_location)
$configFiles = @(
    @{ Source = "C:\Program Files\ReportMate\appsettings.yaml"; Destination = "C:\ProgramData\ManagedReports\appsettings.yaml" },
    @{ Source = "C:\Program Files\ReportMate\appsettings.template.yaml"; Destination = "C:\ProgramData\ManagedReports\appsettings.template.yaml" }
)

foreach ($configFile in $configFiles) {
    if (Test-Path $configFile.Source) {
        try {
            Copy-Item $configFile.Source $configFile.Destination -Force
            Write-Host "Copied config file: $(Split-Path $configFile.Destination -Leaf)"
        } catch {
            Write-Warning "Failed to copy config file: $_"
        }
    }
}

# Copy osquery modules to ProgramData (file-by-file with verification)
$osquerySource = "C:\Program Files\ReportMate\osquery"
$osqueryDestination = "C:\ProgramData\ManagedReports\osquery"

if (Test-Path $osquerySource) {
    Write-Host "Deploying osquery module configs to ProgramData..."
    try {
        # Ensure destination directories exist
        $modulesDestDir = Join-Path $osqueryDestination "modules"
        New-Item -Path $modulesDestDir -ItemType Directory -Force | Out-Null

        # Copy enabled-modules.json
        $enabledSrc = Join-Path $osquerySource "enabled-modules.json"
        if (Test-Path $enabledSrc) {
            Copy-Item $enabledSrc (Join-Path $osqueryDestination "enabled-modules.json") -Force
            Write-Host "  Copied enabled-modules.json"
        }

        # Copy each module config individually
        $modulesSrcDir = Join-Path $osquerySource "modules"
        if (Test-Path $modulesSrcDir) {
            $copied = 0
            foreach ($file in Get-ChildItem $modulesSrcDir -Filter "*.json") {
                Copy-Item $file.FullName (Join-Path $modulesDestDir $file.Name) -Force
                $copied++
            }
            Write-Host "  Copied $copied module config files"
        }

        # Verify deployment
        $deployed = (Get-ChildItem $modulesDestDir -Filter "*.json" -ErrorAction SilentlyContinue).Count
        Write-Host "  Verification: $deployed module configs deployed to $modulesDestDir"
        if ($deployed -eq 0) {
            Write-Warning "No module configs deployed - data collection will be degraded"
        }
    } catch {
        Write-Warning "Failed to copy osquery modules: $_"
    }
}

# SCHEDULED TASKS INSTALLATION
Write-Host "Installing ReportMate scheduled tasks..."
try {
    $InstallPath = "C:\Program Files\ReportMate"
    
    # Remove existing ReportMate tasks by name. A removal that fails only
    # warns: -Force on Register replaces a healthy task anyway, and a real
    # problem surfaces as a registration error below.
    try {
        $taskFolder = Get-ReportMateTaskFolder
        foreach ($taskName in $ReportMateTaskNames) {
            Remove-ReportMateTask -Folder $taskFolder -Name $taskName
        }
    } catch {
        Write-Warning "Could not remove existing ReportMate tasks: $_"
    }

    # Load module schedules configuration. Guaranteed present by the
    # payload presence check at the top of this script.
    $scheduleConfigPath = Join-Path $InstallPath "module-schedules.json"
    $scheduleConfig = Get-Content $scheduleConfigPath | ConvertFrom-Json
    Write-Host "Loaded module schedules configuration"

    # Every interval task was pinned to the same absolute clock -- -Once -At
    # "09:00" with an hourly repetition means every machine in the fleet fires
    # on the hour, together. Measured over 24h, 82% of the estate's check-ins
    # landed in the first 15 minutes of every hour and the peak five-minute
    # bucket ran ~25x baseline, which is what pushes uploads past the ingress
    # and gets them recorded as aborted. The API cannot absorb that shape: a
    # 60-second burst is over before a second replica is warm.
    #
    # RandomDelay is the same fix the all-modules task has always carried, and
    # its comment already states the principle -- it simply was never applied
    # to the other three. Each device draws its own offset, so the fleet
    # spreads across the window instead of arriving in one minute, and the two
    # tiers that share a 4-hour mark stop starting a collection on the same
    # machine at the same instant.
    function Get-ReportMateRandomDelay {
        param($Schedule, [int]$DefaultMinutes)
        $minutes = if ($null -ne $Schedule -and $null -ne $Schedule.random_delay_minutes) {
            [int]$Schedule.random_delay_minutes
        } else {
            $DefaultMinutes
        }
        return (New-TimeSpan -Minutes $minutes)
    }

    $runnerExe = Join-Path $InstallPath "managedreportsrunner.exe"
    
    # Each schedule's "args" carries its storage mode: quick hourly, deep once a
    # day. Registering the tasks with --run-modules alone left every run on auto,
    # so the hourly task walked the whole system volume and hit its 30-minute
    # limit before it could send anything.
    function Get-ReportMateTaskArgument {
        param($Schedule, [switch]$NoModules)
        $parts = @()
        if (-not $NoModules) { $parts += "--run-modules $($Schedule.modules -join ',')" }
        if ($Schedule.args) { $parts += [string]$Schedule.args }
        return ($parts -join ' ')
    }

    # Create hourly collection task
    Write-Host "Creating hourly collection task..."
    $action = New-ScheduledTaskAction -Execute $runnerExe -Argument (Get-ReportMateTaskArgument $scheduleConfig.schedules.hourly) -WorkingDirectory $InstallPath
    $hourlyDelay = Get-ReportMateRandomDelay $scheduleConfig.schedules.hourly 55
    $trigger = New-ScheduledTaskTrigger -Once -At "09:00" -RepetitionInterval (New-TimeSpan -Hours 1) -RandomDelay $hourlyDelay
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5) -RunOnlyIfNetworkAvailable -Hidden -AllowStartIfOnBatteries
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    
    Register-ScheduledTask -TaskName "ReportMate Hourly Collection" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description "Collects and transmits security-critical device data hourly, at a per-device random offset within the hour" -Force
    
    # Create 4-hourly collection task  
    Write-Host "Creating 4-hourly collection task..."
    $action = New-ScheduledTaskAction -Execute $runnerExe -Argument (Get-ReportMateTaskArgument $scheduleConfig.schedules.every4hours) -WorkingDirectory $InstallPath
    $fourHourlyDelay = Get-ReportMateRandomDelay $scheduleConfig.schedules.every4hours 55
    $trigger = New-ScheduledTaskTrigger -Once -At "09:00" -RepetitionInterval (New-TimeSpan -Hours 4) -RandomDelay $fourHourlyDelay
    
    Register-ScheduledTask -TaskName "ReportMate 4-Hourly Collection" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description "Collects and transmits moderately changing device data every 4 hours, at a per-device random offset" -Force
    
    # Create daily collection task
    Write-Host "Creating daily collection task..."
    $action = New-ScheduledTaskAction -Execute $runnerExe -Argument (Get-ReportMateTaskArgument $scheduleConfig.schedules.daily) -WorkingDirectory $InstallPath
    $dailyDelay = Get-ReportMateRandomDelay $scheduleConfig.schedules.daily 120
    $trigger = New-ScheduledTaskTrigger -Daily -At "09:00" -RandomDelay $dailyDelay
    
    Register-ScheduledTask -TaskName "ReportMate Daily Collection" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description "Collects and transmits static device data once daily, at a per-device random offset within 2 hours of 09:00" -Force
    
    # Create all modules collection task (if configured)
    if ($scheduleConfig.schedules.all) {
        Write-Host "Creating all modules collection task..."
        $allArg = Get-ReportMateTaskArgument $scheduleConfig.schedules.all -NoModules
        $action = if ($allArg) {
            New-ScheduledTaskAction -Execute $runnerExe -Argument $allArg -WorkingDirectory $InstallPath
        } else {
            New-ScheduledTaskAction -Execute $runnerExe -WorkingDirectory $InstallPath
        }
        # Full collection is expensive, so it runs once daily inside an overnight
        # maintenance window rather than on a rolling interval that drifts into
        # working hours. RandomDelay spreads the fleet across the window so the
        # API does not see every device arrive at the same minute.
        $calendarHour = if ($null -ne $scheduleConfig.schedules.all.calendar_hour) { [int]$scheduleConfig.schedules.all.calendar_hour } else { 4 }
        $calendarMinute = if ($null -ne $scheduleConfig.schedules.all.calendar_minute) { [int]$scheduleConfig.schedules.all.calendar_minute } else { 0 }
        $randomDelayMinutes = if ($null -ne $scheduleConfig.schedules.all.random_delay_minutes) { [int]$scheduleConfig.schedules.all.random_delay_minutes } else { 120 }

        $startAt = (Get-Date -Hour $calendarHour -Minute $calendarMinute -Second 0 -Millisecond 0)
        $trigger = New-ScheduledTaskTrigger -Daily -At $startAt -RandomDelay (New-TimeSpan -Minutes $randomDelayMinutes)

        # A once-daily overnight trigger has no second chance: the shared $settings
        # object stops the task on battery and never catches up a missed occurrence,
        # which was harmless under a repeating trigger but means a portable device
        # asleep or unplugged through the window would never run a full collection.
        # StartWhenAvailable runs it after the fact; DontStopIfGoingOnBatteries keeps
        # an in-flight run alive. Deliberately scoped to this task -- the hourly and
        # 4-hourly tasks repeat often enough that a skipped occurrence is fine.
        $allModulesSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5) -RunOnlyIfNetworkAvailable -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

        $windowEnd = $startAt.AddMinutes($randomDelayMinutes)
        Register-ScheduledTask -TaskName "ReportMate All Modules Collection" -Action $action -Trigger $trigger -Settings $allModulesSettings -Principal $principal -Description "Collects and transmits data from all available modules, once daily between $($startAt.ToString('HH:mm')) and $($windowEnd.ToString('HH:mm'))" -Force
    }

    # ═══════════════════════════════════════════════════════════════════════════════
    # USER SESSION TRACKER (per-user, runs at logon)
    # ═══════════════════════════════════════════════════════════════════════════════
    # Mirrors build/resources/install-tasks.ps1 so MSI and NUPKG produce the same
    # task definition. usagetracker.exe runs in the logged-in user's session and
    # populates foreground/active time that managedreportsrunner.exe (SYSTEM,
    # session 0) cannot observe directly. One scheduled task definition covers
    # all users: the BUILTIN\Users group principal (via well-known SID
    # S-1-5-32-545 so this works on non-English Windows installs) causes it to
    # run as whichever user logged in. A daily re-trigger acts as a watchdog if
    # the tracker process is terminated; the in-process named Mutex prevents
    # duplicate instances for the same user. No -ExecutionTimeLimit because the
    # tracker is a long-running poll loop -- a 72h or 24h cap would silently
    # stop it on long-lived sessions.
    $trackerExe = Join-Path $InstallPath "usagetracker.exe"
    if (Test-Path $trackerExe) {
        Write-Host "Creating user session tracker task..."
        try {
            $trackerAction = New-ScheduledTaskAction -Execute $trackerExe -WorkingDirectory $InstallPath
            $trackerTriggers = @(
                New-ScheduledTaskTrigger -AtLogOn
                # Watchdog: at 09:00 daily, re-run. The Mutex inside usagetracker
                # makes this a no-op if the tracker is already running for the
                # user -- but recovers if it died for any reason.
                New-ScheduledTaskTrigger -Daily -At "09:00"
            )
            $trackerSettings = New-ScheduledTaskSettingsSet `
                -AllowStartIfOnBatteries `
                -DontStopIfGoingOnBatteries `
                -Hidden `
                -MultipleInstances IgnoreNew `
                -RestartCount 3 `
                -RestartInterval (New-TimeSpan -Minutes 5) `
                -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
            # BUILTIN\Users (well-known SID S-1-5-32-545): the task runs as
            # whichever user logged in, with their own privileges (no admin
            # needed). Using the SID rather than the name avoids registration
            # failures on non-English Windows installs.
            $trackerPrincipal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited
            Register-ScheduledTask `
                -TaskName "ReportMate User Session Tracker" `
                -Action $trackerAction `
                -Trigger $trackerTriggers `
                -Settings $trackerSettings `
                -Principal $trackerPrincipal `
                -Description "Tracks per-user foreground + active application time so utilization reports reflect actual use rather than process lifetime." `
                -Force | Out-Null
            Write-Host "User session tracker task registered"
            Write-Host "  NOTE: Existing user sessions will start tracking on their next logon."
        } catch {
            Write-Warning "Failed to register user session tracker task: $_"
            Write-Warning "Idle/active time tracking will be unavailable until this is fixed."
        }
    } else {
        Write-Warning "usagetracker.exe not found at $trackerExe; skipping tracker task registration"
    }

    Write-Host "Scheduled tasks installed successfully"

} catch {
    # Task registration is must-have -- without it, the client never runs.
    # Bare `throw` re-raises the original ErrorRecord so the master catch
    # gets the full stack trace and exception type, not a wrapped string.
    Write-Host "Failed to create scheduled tasks: $_" -ForegroundColor Red
    throw
}

# CIMIAN INTEGRATION
$cimianReportMateDir = "C:\Program Files\ReportMate\cimian"
$cimianDestination = "C:\Program Files\Cimian"

if (Test-Path $cimianReportMateDir) {
    Write-Host "Setting up Cimian integration..."

    # Nice-to-have: a file held open in the Cimian directory must not fail
    # the ReportMate install. Each file is copied on its own so one lock
    # costs only that file.
    try {
        New-Item -ItemType Directory -Path $cimianDestination -Force | Out-Null
        Get-ChildItem $cimianReportMateDir -File | ForEach-Object {
            $destPath = Join-Path $cimianDestination $_.Name
            try {
                Copy-Item $_.FullName $destPath -Force
                Write-Host "Copied $($_.Name) from ReportMate\cimian to C:\Program Files\Cimian"
            } catch {
                Write-Warning "Could not copy $($_.Name) to C:\Program Files\Cimian: $_"
            }
        }
        Write-Host "Cimian integration files installed"
    } catch {
        Write-Warning "Cimian integration setup failed: $_"
    }
} else {
    Write-Verbose "No Cimian integration directory found at: $cimianReportMateDir"
}

# OSQUERY DEPENDENCY CHECK & INSTALLATION
$osqueryPath = "C:\Program Files\osquery\osqueryi.exe"
if (-not (Test-Path $osqueryPath)) {
    Write-Host "WARNING: osquery not found at expected location: $osqueryPath"
    Write-Host "Attempting automatic installation via Windows Package Manager (winget)..."
    
    # Check if winget is available (built-in to Windows 11 and modern Windows 10)
    $wingetCommand = Get-Command winget -ErrorAction SilentlyContinue
    
    # If winget not found, try to register it (required after fresh Windows install/OOBE)
    if (-not $wingetCommand) {
        Write-Host "winget not immediately available - attempting to register App Installer..."
        try {
            Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
            $wingetCommand = Get-Command winget -ErrorAction SilentlyContinue
        } catch {
            Write-Verbose "Could not register App Installer: $_"
        }
    }
    
    if ($wingetCommand) {
        Write-Host "Installing osquery via winget..."
        try {
            # Install osquery silently with automatic acceptance
            $installProcess = Start-Process winget -ArgumentList "install --id osquery.osquery --silent --accept-package-agreements --accept-source-agreements" -Wait -PassThru -NoNewWindow
            
            if ($installProcess.ExitCode -eq 0) {
                Write-Host "osquery installed successfully via winget"
                
                # Verify installation
                if (Test-Path $osqueryPath) {
                    Write-Host "osquery verified at: $osqueryPath"
                    
                    # Get and display osquery version
                    try {
                        $osqueryVersion = & $osqueryPath --version 2>&1 | Select-Object -First 1
                        Write-Host "osquery version: $osqueryVersion"
                    } catch {
                        Write-Verbose "Could not retrieve osquery version: $_"
                    }
                } else {
                    Write-Warning "osquery installation completed but not found at expected location"
                    Write-Host "INFO: You may need to restart your session for PATH changes to take effect"
                }
            } else {
                Write-Warning "Failed to install osquery via winget (exit code: $($installProcess.ExitCode))"
                Write-Host "INFO: You can manually install osquery from: https://osquery.io/downloads/"
            }
        } catch {
            Write-Warning "Error installing osquery via winget: $_"
            Write-Host "INFO: You can manually install osquery from: https://osquery.io/downloads/"
        }
    } else {
        Write-Warning "Windows Package Manager (winget) not available for automatic osquery installation"
        Write-Host "INFO: Please install osquery manually from: https://osquery.io/downloads/"
        Write-Host "INFO: Or use winget if available: winget install osquery.osquery"
    }
} else {
    Write-Host "osquery found at: $osqueryPath"
    
    # Get osquery version
    try {
        $osqueryVersion = & $osqueryPath --version 2>&1 | Select-Object -First 1
        Write-Host "osquery version: $osqueryVersion"
    } catch {
        Write-Verbose "Could not retrieve osquery version: $_"
    }
}

# VALIDATION & TESTING
# Both steps only report. Under Stop, Windows PowerShell turns any stderr
# line from a native command redirected with 2>&1 into a terminating error,
# so an unguarded smoke test could fail an install whose tasks are already
# registered.
try {
    $TestResult = & "C:\Program Files\ReportMate\managedreportsrunner.exe" info 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Installation test successful"
    } else {
        Write-Warning "Installation test failed: $TestResult"
    }
} catch {
    Write-Warning "Installation test could not run: $_"
}

# First check-in, in the background so the install is not held up: --hello
# sends the device envelope alone so the device is listed within seconds,
# then a forced run of every enabled module follows. The previous
# inventory,system run left identity unreported, so a device enrolled and
# then shelved before its first scheduled run never showed who uses it.
# Quick storage keeps that run short; the daily task does the deep walk.
# One hidden PowerShell runs the two steps in order, encoded so the
# spaces in the install path survive Start-Process.
Write-Host "Starting first check-in (hello, then full collection)..."
try {
    $logDir = "C:\ProgramData\ManagedReports\logs"
    if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
    $runnerExe = "C:\Program Files\ReportMate\managedreportsrunner.exe"
    $firstRun = "& '$runnerExe' --hello; & '$runnerExe' --force --storage-mode quick"
    $encodedFirstRun = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($firstRun))
    Start-Process -FilePath "powershell.exe" `
        -ArgumentList "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", $encodedFirstRun `
        -WindowStyle Hidden | Out-Null
} catch {
    Write-Warning "Could not start the first check-in; the scheduled tasks will run it: $_"
}

Write-Host "Post-installation script completed"
Write-Host ""
Write-Host "Configuration Summary:"
Write-Host "  API URL: $(if ($ApiUrl) { $ApiUrl } else { 'Not configured' })"
Write-Host "  Passphrase: $(if ($Passphrase) { '[CONFIGURED]' } else { 'Not set' })"
Write-Host "  Auto-Configure: $AUTO_CONFIGURE"
Write-Host "  osquery: $(if (Test-Path 'C:\Program Files\osquery\osqueryi.exe') { 'Installed' } else { 'Missing' })"
Write-Host "  Kernel Process Telemetry Log: $(if ($ProcessLogEnabled) { 'Enabled' } else { 'Unavailable' })"
Write-Host ""
Write-Host "Registry Locations:"
Write-Host "  Policy (MDM): HKLM\SOFTWARE\Policies\ReportMate (highest precedence)"
Write-Host "  Settings (local): HKLM\SOFTWARE\ReportMate\Settings"
Write-Host "  Credentials: HKLM\SOFTWARE\ReportMate\Secrets (SYSTEM and Administrators only)"
Write-Host "  Deprecated fallbacks: HKLM\SOFTWARE\Config\ReportMate, HKLM\SOFTWARE\ReportMate"
Write-Host ""
Write-Host "Environment Variables (override defaults):"
Write-Host "  REPORTMATE_API_URL - Override production API URL"
Write-Host "  REPORTMATE_PASSPHRASE - Override production passphrase"
Write-Host "  REPORTMATE_AUTO_CONFIGURE - Override auto-configuration setting"
Write-Host ""
Write-Host "Next steps:"
Write-Host "1. Configuration is ready - ReportMate will use registry settings automatically"
Write-Host "2. Check configuration: & 'C:\Program Files\ReportMate\managedreportsrunner.exe' info"
Write-Host "3. Run data collection: & 'C:\Program Files\ReportMate\managedreportsrunner.exe' run"

}
catch {
    Write-Host "ReportMate postinstall failed: $_" -ForegroundColor Red

    # preinstall.ps1 disabled every ReportMate scheduled task before the
    # payload copy, counting on this script to re-register them. If we bail
    # out before the task-registration section runs, the device is left with
    # the previous tasks permanently disabled and data collection silently
    # dead (the 2026.06.10.0032 fleet regression). Re-enable whatever tasks
    # still exist so the worst case after a failed install is the previous
    # task set running against whichever binary is on disk.
    try {
        $taskFolder = Get-ReportMateTaskFolder
        foreach ($taskName in $ReportMateTaskNames) {
            $task = Get-ReportMateTask -Folder $taskFolder -Name $taskName
            if ($task -and -not $task.Enabled) {
                $task.Enabled = $true
                Write-Host "Re-enabled task after failed install: $taskName"
            }
        }
    } catch {
        Write-Warning "Could not re-enable scheduled tasks after failure: $_"
    }

    exit 1
}

exit 0
