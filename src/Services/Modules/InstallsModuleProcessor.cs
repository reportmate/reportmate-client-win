#nullable enable
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.IO;
using System.Text.Json;
using System.Linq;
using System.Diagnostics;
using System.Globalization;
using Microsoft.Extensions.Logging;
using ReportMate.WindowsClient.Models.Modules;
using ReportMate.WindowsClient.Services.Modules;
using ReportMate.WindowsClient.Models;

namespace ReportMate.WindowsClient.Services.Modules
{
        /// <summary>
        /// Installs module processor - Managed software systems with enhanced Cimian integration
        /// </summary>
        public class InstallsModuleProcessor : BaseModuleProcessor<InstallsData>
        {
            private readonly ILogger<InstallsModuleProcessor> _logger;
            
            // JSON serializer options to support reflection-based deserialization
            private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true,
                ReadCommentHandling = JsonCommentHandling.Skip,
                TypeInfoResolver = ReportMateJsonContext.Default
            };

        public override string ModuleId => "installs";

        /// <summary>
        /// Flag to bypass the running process check.
        /// Set to true when running in a triggered context (e.g. --run-module) where we know it's safe.
        /// </summary>
        public bool BypassRunningCheck { get; set; } = false;

        public InstallsModuleProcessor(ILogger<InstallsModuleProcessor> logger)
        {
            _logger = logger;
        }            /// <summary>
            /// Maps Cimian's detailed status values to ReportMate's simplified dashboard statuses
            /// Uses only: Installed, Pending, Warning, Error, Removed
            /// Updated for Cimian v2025.09.03+ enhanced status vocabulary
            /// </summary>
            private static string MapCimianStatusToReportMate(string cimianStatus, bool hasInstallLoop = false)
            {
                if (string.IsNullOrEmpty(cimianStatus))
                    return "Pending";  // Default unknown to Pending

                // Map enhanced Cimian status vocabulary to ReportMate statuses
                return cimianStatus.ToLowerInvariant() switch
                {
                    // A package that reinstalls every run is not healthy, whatever
                    // status it reports. This argument was accepted here and never
                    // read, so a looping item mapped straight to Installed and the
                    // dashboard counted no Cimian install loops at all. Guarded
                    // arms must precede the unguarded ones or they never match.
                    "installed" when hasInstallLoop => "Warning",
                    "success" when hasInstallLoop => "Warning",

                    // SUCCESS MAPPINGS - Successfully installed and working
                    "installed" => "Installed",
                    "success" => "Installed",
                    
                    // ERROR MAPPINGS - Failed installation or critical issues
                    "failed" => "Error",
                    "error" => "Error", 
                    "fail" => "Error",
                    
                    // WARNING MAPPINGS - Installed but with issues or install loops
                    "warning" => "Warning",
                    "install loop" => "Warning",  // Install Loop → Warning (per spec)
                    "not installed" => "Warning", // Not Installed → Warning (per spec)
                    
                    // PENDING MAPPINGS - Needs action or in progress
                    "pending" => "Pending",
                    "pending install" => "Pending", // Pending Install → Pending (per spec)
                    "skipped" => "Pending",         // Skipped → Pending (per spec)
                    "unknown" => "Pending",         // Unknown → Pending (per spec)
                    "available" => "Pending",
                    "update available" => "Pending",
                    "downloading" => "Pending",
                    "installing" => "Pending",
                    
                    // REMOVED - Uninstalled or removed
                    "removed" => "Removed",
                    "uninstalled" => "Removed",
                    
                    _ => "Pending" // Default unknown to Pending
                };
            }

            /// <summary>
            /// Maps Cimian event status values to ReportMate dashboard statuses
            /// Specifically for events.json status field mapping per Cimian v25.9.3+ specification
            /// </summary>
            private static string MapCimianEventStatusToReportMate(string eventStatus)
            {
                if (string.IsNullOrEmpty(eventStatus))
                    return "Pending";  // Default unknown to Pending

                // Map Cimian event status vocabulary to ReportMate statuses
                return eventStatus.ToLowerInvariant() switch
                {
                    // SUCCESS MAPPINGS - Operation completed successfully
                    "success" => "Installed",  // Success → Installed (per spec)
                    
                    // ERROR MAPPINGS - Operation failed with error  
                    "failed" => "Error",       // Failed → Error (per spec)
                    
                    // WARNING MAPPINGS - Operation completed with warnings
                    "warning" => "Warning",    // Warning → Warning (per spec)
                    
                    // PENDING MAPPINGS - Operation waiting/queued/skipped/unknown
                    "pending" => "Pending",    // Pending → Pending (per spec)
                    "skipped" => "Pending",    // Skipped → Pending (per spec)
                    "unknown" => "Pending",    // Unknown → Pending (per spec)
                    
                    _ => "Pending" // Default unknown to Pending
                };
            }        public override async Task<InstallsData> ProcessModuleAsync(
            Dictionary<string, List<Dictionary<string, object>>> osqueryResults, 
            string deviceId)
        {
            // Check if managedsoftwareupdate is running to avoid race conditions
            // Skip this check if BypassRunningCheck is true (e.g. triggered run)
            if (!BypassRunningCheck && IsManagedSoftwareUpdateRunning())
            {
                var msg = "Cimian managedsoftwareupdate is currently running. Skipping Installs module collection to avoid race conditions.";
                throw new ModuleSkippedException(msg);
            }

            _logger.LogDebug("Processing Installs module for device {DeviceId}", deviceId);
            _logger.LogDebug("Available osquery result keys: {Keys}", string.Join(", ", osqueryResults.Keys));

            var data = new InstallsData
            {
                ModuleId = ModuleId,
                DeviceId = deviceId,
                CollectedAt = DateTime.UtcNow
            };

            // Process Cimian information
            data.Cimian = await ProcessCimianInfo(osqueryResults);
            
            // Process Cimian configuration (config.yaml)
            ProcessCimianConfiguration(osqueryResults, data);
            
            // Process Cimian reports data (sessions, items, events)
            ProcessCimianReports(osqueryResults, data);
            
            // Process cache status
            ProcessCacheStatus(osqueryResults, data);

            // Process run log
            ProcessRunLog(data);

            // Enrich items with category/developer from catalog files (mirroring Mac/Munki approach)
            EnrichItemsWithCatalogMetadata(data);

            data.LastCheckIn = DateTime.UtcNow;

            _logger.LogInformation("Installs module processed for device {DeviceId} - Cimian installed: {CimianInstalled}, Items: {ItemCount}",
                deviceId, data.Cimian?.IsInstalled ?? false, data.Cimian?.Items?.Count ?? 0);

            return data;
        }

        private bool IsManagedSoftwareUpdateRunning()
        {
            try
            {
                var processes = Process.GetProcesses();
                foreach (var p in processes)
                {
                    if (p.ProcessName.Equals("managedsoftwareupdate", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                return false;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to check if managedsoftwareupdate is running");
                return false; // Assume not running if check fails
            }
        }

        private async Task<CimianInfo> ProcessCimianInfo(Dictionary<string, List<Dictionary<string, object>>> osqueryResults)
        {
            var cimianInfo = new CimianInfo();

            // Check Cimian installation from services
            if (osqueryResults.TryGetValue("cimian_service_status", out var services))
            {
                foreach (var service in services)
                {
                    var serviceName = GetStringValue(service, "name");
                    var status = GetStringValue(service, "status");
                    cimianInfo.Services.Add($"{serviceName}: {status}");
                    
                    if (status.Equals("Running", StringComparison.OrdinalIgnoreCase))
                    {
                        cimianInfo.Status = "Active";
                        cimianInfo.IsInstalled = true;
                    }
                }
            }

            // Check for Cimian scheduled tasks
            await CheckCimianScheduledTasks(cimianInfo);

            // Check active Cimian processes
            if (osqueryResults.TryGetValue("cimian_active_processes", out var processes))
            {
                foreach (var process in processes)
                {
                    var processName = GetStringValue(process, "name");
                    var path = GetStringValue(process, "path");
                    cimianInfo.ActiveProcesses.Add($"{processName} ({path})");
                }
                
                if (processes.Any())
                {
                    cimianInfo.Status = "Running";
                }
            }

            // Check registry configuration
            if (osqueryResults.TryGetValue("cimian_package_registry", out var regConfig))
            {
                foreach (var config in regConfig)
                {
                    var name = GetStringValue(config, "name");
                    var data = GetStringValue(config, "data");
                    cimianInfo.RegistryConfig[name] = data;
                }
            }

            // Check bootstrap mode
            if (osqueryResults.TryGetValue("cimian_bootstrap_status", out var bootstrapFlag))
            {
                cimianInfo.BootstrapFlagPresent = bootstrapFlag.Any();
            }

            // Collect pending packages from various sources
            CollectPendingPackages(osqueryResults, cimianInfo);

            // Collect catalogs from manifest files (mirroring Mac/Munki approach)
            CollectCatalogsFromManifests(cimianInfo);

            // Check recent session activity
            if (osqueryResults.TryGetValue("cimian_log_sessions", out var logDirs))
            {
                cimianInfo.TotalSessions = logDirs.Count;
                
                if (logDirs.Any())
                {
                    var latestSession = logDirs
                        .OrderByDescending(d => GetStringValue(d, "mtime"))
                        .FirstOrDefault();
                        
                    if (latestSession != null)
                    {
                        var mtimeStr = GetStringValue(latestSession, "mtime");
                        if (DateTime.TryParse(mtimeStr, out var mtime))
                        {
                            cimianInfo.LastSessionTime = mtime;
                        }
                    }
                }
            }

            // Check managed software version info and Cimian executable version
            if (osqueryResults.TryGetValue("cimian_managed_software", out var managedSoft))
            {
                var cimianSoftware = managedSoft.FirstOrDefault();
                if (cimianSoftware != null)
                {
                    var registryVersion = GetStringValue(cimianSoftware, "version");
                    
                    // Instead of using registry version directly, try to get full version from executable
                    var cimianExePath = @"C:\Program Files\Cimian\managedsoftwareupdate.exe";
                    if (File.Exists(cimianExePath))
                    {
                        var versionFromExecution = await ExecuteManagedsoftwareupdateVersionAsync(cimianExePath);
                        if (!string.IsNullOrEmpty(versionFromExecution))
                        {
                            cimianInfo.Version = versionFromExecution;
                            _logger.LogDebug("Set Cimian version from --version command: {Version}", versionFromExecution);
                        }
                        else if (!string.IsNullOrEmpty(registryVersion))
                        {
                            // Transform registry version to full format (add 20 prefix if missing)
                            var fullVersion = registryVersion.StartsWith("20") ? registryVersion : "20" + registryVersion;
                            cimianInfo.Version = fullVersion;
                            _logger.LogDebug("Set Cimian version from registry (transformed): {RegistryVersion} -> {FullVersion}", registryVersion, fullVersion);
                        }
                    }
                    else if (!string.IsNullOrEmpty(registryVersion))
                    {
                        // Transform registry version to full format (add 20 prefix if missing)
                        var fullVersion = registryVersion.StartsWith("20") ? registryVersion : "20" + registryVersion;
                        cimianInfo.Version = fullVersion;
                        _logger.LogDebug("Set Cimian version from registry (exe not found, transformed): {RegistryVersion} -> {FullVersion}", registryVersion, fullVersion);
                    }
                    
                    var installDateStr = GetStringValue(cimianSoftware, "install_date");
                    if (DateTime.TryParse(installDateStr, out var installDate))
                    {
                        cimianInfo.LastRun = installDate;
                    }
                }
            }

            // Check executable version directly from file system
            if (osqueryResults.TryGetValue("cimian_executable_version", out var exeVersion))
            {
                var cimianExe = exeVersion.FirstOrDefault();
                if (cimianExe != null)
                {
                    var version = GetStringValue(cimianExe, "version");
                    if (!string.IsNullOrEmpty(version))
                    {
                        cimianInfo.Version = version;
                        cimianInfo.IsInstalled = true;
                        _logger.LogDebug("Found Cimian executable version: {Version}", version);
                    }
                }
            }

            // Fallback: Try to get version directly from executing the executable with --version flag
            if (string.IsNullOrEmpty(cimianInfo.Version))
            {
                try
                {
                    var cimianExePath = @"C:\Program Files\Cimian\managedsoftwareupdate.exe";
                    if (File.Exists(cimianExePath))
                    {
                        // First try to execute with --version flag to get the full version string
                        var versionFromExecution = await ExecuteManagedsoftwareupdateVersionAsync(cimianExePath);
                        if (!string.IsNullOrEmpty(versionFromExecution))
                        {
                            cimianInfo.Version = versionFromExecution;
                            cimianInfo.IsInstalled = true;
                            _logger.LogDebug("Found Cimian executable version via --version command: {Version}", versionFromExecution);
                        }
                        else
                        {
                            // Fallback to FileVersionInfo if command execution fails
                            var versionInfo = FileVersionInfo.GetVersionInfo(cimianExePath);
                            if (!string.IsNullOrEmpty(versionInfo.FileVersion))
                            {
                                cimianInfo.Version = versionInfo.FileVersion;
                                cimianInfo.IsInstalled = true;
                                _logger.LogDebug("Found Cimian executable version via FileVersionInfo fallback: {Version}", versionInfo.FileVersion);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("Failed to get Cimian executable version: {Error}", ex.Message);
                }
            }

            // Final fallback: Check Windows registry for Cimian in installed programs, 
            // but if found, try to get the full version from the executable instead
            if (string.IsNullOrEmpty(cimianInfo.Version))
            {
                try
                {
                    using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                    if (key != null)
                    {
                        foreach (var subKeyName in key.GetSubKeyNames())
                        {
                            using var subKey = key.OpenSubKey(subKeyName);
                            if (subKey != null)
                            {
                                var displayName = subKey.GetValue("DisplayName")?.ToString();
                                var displayVersion = subKey.GetValue("DisplayVersion")?.ToString();

                                if (!string.IsNullOrEmpty(displayName) && displayName.Contains("Cimian", StringComparison.OrdinalIgnoreCase))
                                {
                                    if (!string.IsNullOrEmpty(displayVersion))
                                    {
                                        // Try to get the full version from the executable instead of using registry version
                                        var cimianExePath = @"C:\Program Files\Cimian\managedsoftwareupdate.exe";
                                        if (File.Exists(cimianExePath))
                                        {
                                            var versionFromExecution = await ExecuteManagedsoftwareupdateVersionAsync(cimianExePath);
                                            if (!string.IsNullOrEmpty(versionFromExecution))
                                            {
                                                cimianInfo.Version = versionFromExecution;
                                                _logger.LogDebug("Found Cimian version via --version command (registry fallback): {Version}", versionFromExecution);
                                            }
                                            else
                                            {
                                                // Use registry version as final fallback
                                                cimianInfo.Version = displayVersion;
                                                _logger.LogDebug("Found Cimian version in Windows registry (command failed): {Version}", displayVersion);
                                            }
                                        }
                                        else
                                        {
                                            // Use registry version if executable not found
                                            cimianInfo.Version = displayVersion;
                                            _logger.LogDebug("Found Cimian version in Windows registry (exe not found): {Version}", displayVersion);
                                        }
                                        
                                        cimianInfo.IsInstalled = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("Failed to get Cimian version from Windows registry: {Error}", ex.Message);
                }
            }            // Check reports and configuration data
            if (osqueryResults.TryGetValue("cimian_managed_items", out var reports))
            {
                foreach (var report in reports)
                {
                    var filename = GetStringValue(report, "filename");
                    var path = GetStringValue(report, "path");
                    var size = GetStringValue(report, "size");
                    var mtime = GetStringValue(report, "mtime");
                    
                    if (!string.IsNullOrEmpty(filename))
                    {
                        cimianInfo.Reports[filename] = new CimianReportFileInfo { Size = size, Mtime = mtime };
                        _logger.LogDebug("Found Cimian report: {Filename} (Size: {Size}, Modified: {Mtime})", filename, size, mtime);
                    }
                }
            }

            // Also populate reports from cimian_reports_* queries for completeness
            var reportQueries = new[] { "cimian_reports_sessions", "cimian_reports_items", "cimian_reports_events" };
            foreach (var queryName in reportQueries)
            {
                if (osqueryResults.TryGetValue(queryName, out var reportFiles))
                {
                    foreach (var reportFile in reportFiles)
                    {
                        var path = GetStringValue(reportFile, "path");
                        var size = GetStringValue(reportFile, "size");
                        var mtime = GetStringValue(reportFile, "mtime");
                        
                        if (!string.IsNullOrEmpty(path))
                        {
                            var filename = Path.GetFileName(path);
                            if (!cimianInfo.Reports.ContainsKey(filename))
                            {
                                cimianInfo.Reports[filename] = new CimianReportFileInfo { Size = size, Mtime = mtime };
                                _logger.LogDebug("Found Cimian report file from {QueryName}: {Filename} (Size: {Size}, Modified: {Mtime})", queryName, filename, size, mtime);
                            }
                        }
                    }
                }
            }

            // Set default status if not already set
            if (string.IsNullOrEmpty(cimianInfo.Status))
            {
                cimianInfo.Status = cimianInfo.IsInstalled ? "Installed" : "Not Installed";
            }

            return cimianInfo;
        }

        private void ProcessCimianConfiguration(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, InstallsData data)
        {
            _logger.LogDebug("Processing Cimian configuration...");
            
            // First, try to read config.yaml directly from the standard path
            var standardConfigPath = @"C:\ProgramData\ManagedInstalls\config.yaml";
            var cimianConfig = ReadCimianConfigurationFile(standardConfigPath);
            
            if (cimianConfig != null)
            {
                _logger.LogInformation("Successfully loaded Cimian config.yaml from standard path: {ConfigPath}", standardConfigPath);
                
                // Add configuration information to the Cimian data
                if (data.Cimian == null)
                {
                    data.Cimian = new CimianInfo();
                }
                
                // Store primary configuration data from config.yaml
                data.Cimian.Config = cimianConfig;
                
                _logger.LogInformation("Loaded Cimian configuration with {ConfigCount} settings from {ConfigPath}", 
                    cimianConfig.Count, standardConfigPath);
                return;
            }
            
            // Fallback: Process Cimian configuration file from osquery results if direct read fails
            if (osqueryResults.TryGetValue("cimian_configuration", out var configFiles))
            {
                var configFile = configFiles.FirstOrDefault();
                if (configFile != null)
                {
                    var configPath = GetStringValue(configFile, "path");
                    var configSize = GetStringValue(configFile, "size");
                    var configMtime = GetStringValue(configFile, "mtime");
                    
                    _logger.LogDebug("Processing Cimian configuration from osquery: {ConfigPath} (Size: {Size}, Modified: {Mtime})", 
                        configPath, configSize, configMtime);
                    
                    // Read and parse the config.yaml file
                    cimianConfig = ReadCimianConfigurationFile(configPath);
                    if (cimianConfig != null)
                    {
                        // Add configuration information to the Cimian data
                        if (data.Cimian == null)
                        {
                            data.Cimian = new CimianInfo();
                        }
                        
                        // Store primary configuration data from config.yaml
                        data.Cimian.Config = cimianConfig;
                        
                        _logger.LogInformation("Loaded Cimian configuration with {ConfigCount} settings from {ConfigPath}", 
                            cimianConfig.Count, configPath);
                    }
                }
            }
            else
            {
                _logger.LogDebug("No cimian_configuration data found in osquery results");
            }
        }

        private Dictionary<string, object>? ReadCimianConfigurationFile(string configPath)
        {
            try
            {
                _logger.LogDebug("Attempting to read Cimian config file: {ConfigPath}", configPath);
                
                if (!File.Exists(configPath))
                {
                    _logger.LogDebug("Cimian configuration file not found: {ConfigPath}", configPath);
                    return null;
                }

                var yamlContent = File.ReadAllText(configPath);
                _logger.LogDebug("Read {ByteCount} bytes from config file: {ConfigPath}", yamlContent.Length, configPath);
                
                if (string.IsNullOrWhiteSpace(yamlContent))
                {
                    _logger.LogWarning("Cimian configuration file is empty: {ConfigPath}", configPath);
                    return null;
                }
                
                // Parse YAML content using simple parsing (since we don't have YamlDotNet dependency)
                // This is a basic YAML parser for simple key-value pairs
                var config = new Dictionary<string, object>();
                var lines = yamlContent.Split('\n', StringSplitOptions.RemoveEmptyEntries);
                
                _logger.LogDebug("Processing {LineCount} lines from YAML config", lines.Length);
                
                foreach (var line in lines)
                {
                    var trimmedLine = line.Trim();
                    if (string.IsNullOrEmpty(trimmedLine) || trimmedLine.StartsWith("#"))
                        continue;
                        
                    var colonIndex = trimmedLine.IndexOf(':');
                    if (colonIndex > 0)
                    {
                        var key = trimmedLine.Substring(0, colonIndex).Trim();
                        var value = trimmedLine.Substring(colonIndex + 1).Trim();
                        
                        // Remove quotes if present
                        if ((value.StartsWith("\"") && value.EndsWith("\"")) || 
                            (value.StartsWith("'") && value.EndsWith("'")))
                        {
                            value = value.Substring(1, value.Length - 2);
                        }
                        
                        // Handle boolean values
                        if (value.Equals("true", StringComparison.OrdinalIgnoreCase))
                        {
                            config[key] = true;
                        }
                        else if (value.Equals("false", StringComparison.OrdinalIgnoreCase))
                        {
                            config[key] = false;
                        }
                        // Handle numeric values
                        else if (int.TryParse(value, out var intValue))
                        {
                            config[key] = intValue;
                        }
                        else
                        {
                            config[key] = value;
                        }
                        
                        _logger.LogDebug("Parsed config key: {Key} = {Value}", key, config[key]);
                    }
                }
                
                _logger.LogInformation("Successfully parsed Cimian configuration file with {ConfigCount} settings from {ConfigPath}", config.Count, configPath);
                
                // Log key configuration values for debugging
                if (config.ContainsKey("ClientIdentifier"))
                    _logger.LogDebug("Found ClientIdentifier: {ClientId}", config["ClientIdentifier"]);
                if (config.ContainsKey("SoftwareRepoURL"))
                    _logger.LogDebug("Found SoftwareRepoURL: {RepoURL}", config["SoftwareRepoURL"]);
                
                return config;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to read Cimian configuration file from {ConfigPath}", configPath);
                return null;
            }
        }

        private void ProcessCimianReports(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, InstallsData data)
        {
            try
            {
                const string CIMIAN_REPORTS_PATH = @"C:\ProgramData\ManagedInstalls\reports";
                
                // Process sessions report - always try direct file access first
                var sessionsPath = Path.Combine(CIMIAN_REPORTS_PATH, "sessions.json");
                if (File.Exists(sessionsPath))
                {
                    var sessions = ReadCimianSessionsReport(sessionsPath);
                    // Store sessions in Cimian data structure only
                    if (data.Cimian != null)
                    {
                        data.Cimian.Sessions.AddRange(sessions.Take(20));
                    }
                    _logger.LogInformation("Loaded {Count} sessions from enhanced Cimian sessions report", sessions.Count);
                }
                else if (osqueryResults.TryGetValue("cimian_reports_sessions", out var sessionsQuery))
                {
                    // Fallback to osquery result if direct file access fails
                    var sessionsFile = sessionsQuery.FirstOrDefault();
                    if (sessionsFile != null)
                    {
                        var path = GetStringValue(sessionsFile, "path");
                        var sessions = ReadCimianSessionsReport(path);
                        // Store sessions in Cimian data structure only
                        if (data.Cimian != null)
                        {
                            data.Cimian.Sessions.AddRange(sessions.Take(20));
                        }
                        _logger.LogDebug("Loaded {Count} sessions from Cimian reports (osquery fallback)", sessions.Count);
                    }
                }

                // Process items report - enhanced package intelligence
                var itemsPath = Path.Combine(CIMIAN_REPORTS_PATH, "items.json");
                if (File.Exists(itemsPath))
                {
                    var items = ReadCimianItemsReport(itemsPath);
                    ProcessManagedItemsFromReport(items, data);
                    _logger.LogInformation("Loaded {Count} managed items from enhanced Cimian items report", items.Count);
                }
                else if (osqueryResults.TryGetValue("cimian_reports_items", out var itemsQuery))
                {
                    // Fallback to osquery result
                    var itemsFile = itemsQuery.FirstOrDefault();
                    if (itemsFile != null)
                    {
                        var path = GetStringValue(itemsFile, "path");
                        var items = ReadCimianItemsReport(path);
                        ProcessManagedItemsFromReport(items, data);
                        _logger.LogDebug("Loaded {Count} managed items from Cimian reports (osquery fallback)", items.Count);
                    }
                }

                // Process events from the LATEST SESSION's events.jsonl (authoritative for what happened this run)
                // This is the key fix: read from the session's events.jsonl, not reports/events.json
                const string CIMIAN_LOGS_PATH = @"C:\ProgramData\ManagedInstalls\logs";
                _logger.LogDebug("Looking for session events in: {LogsPath}", CIMIAN_LOGS_PATH);
                
                if (Directory.Exists(CIMIAN_LOGS_PATH) && data.Cimian != null)
                {
                    // Cimian's log layout is logs/YYYY-MM-DD/HHMM/events.jsonl. Walk both
                    // levels so we land on an actual session directory rather than the
                    // date folder (which has no events.jsonl of its own). Validate folder
                    // names against the expected formats so a stray subdir like `tmp` or
                    // `old` can't sort lexicographically ahead of a real session and
                    // strand us on a directory that always returns 0 events.
                    var sessionDir = Directory.EnumerateDirectories(CIMIAN_LOGS_PATH)
                        .Select(dateDir => new { Path = dateDir, Name = Path.GetFileName(dateDir) })
                        .Where(d => DateTime.TryParseExact(
                            d.Name, "yyyy-MM-dd",
                            CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                        .OrderByDescending(d => d.Name)
                        .SelectMany(dateDir => Directory.EnumerateDirectories(dateDir.Path)
                            .Select(timeDir => new
                            {
                                Path = timeDir,
                                DateName = dateDir.Name,
                                TimeName = Path.GetFileName(timeDir)
                            }))
                        .Where(s => DateTime.TryParseExact(
                            s.TimeName, "HHmm",
                            CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                        .Select(s => new
                        {
                            s.Path,
                            SessionId = $"{s.DateName}-{s.TimeName}"
                        })
                        .OrderByDescending(s => s.SessionId)
                        .FirstOrDefault();

                    if (sessionDir != null)
                    {
                        _logger.LogDebug("Reading events from latest session: {SessionId} ({SessionDir})",
                            sessionDir.SessionId, sessionDir.Path);

                        var sessionEvents = ReadCimianEventData(sessionDir.Path, sessionDir.SessionId);
                        if (sessionEvents.Any())
                        {
                            data.Cimian.Events.AddRange(sessionEvents);
                            _logger.LogInformation("Loaded {Count} events from latest session {SessionId} events.jsonl",
                                sessionEvents.Count, sessionDir.SessionId);
                        }
                        else
                        {
                            _logger.LogDebug("No events found in session {SessionId}", sessionDir.SessionId);
                        }
                    }
                    else
                    {
                        _logger.LogDebug("No session directories found under {LogsPath}", CIMIAN_LOGS_PATH);
                    }
                }
                else
                {
                    _logger.LogDebug("Cimian logs path does not exist or Cimian data is null");
                }
                
                // Fallback: Try reports/events.json if no session events loaded
                if (data.Cimian?.Events?.Count == 0)
                {
                    var eventsPath = Path.Combine(CIMIAN_REPORTS_PATH, "events.json");
                    if (File.Exists(eventsPath))
                    {
                        var events = ReadCimianEventsReport(eventsPath);
                        if (data.Cimian != null && events.Any())
                        {
                            data.Cimian.Events.AddRange(events.Take(100));
                            _logger.LogDebug("Loaded {Count} events from reports/events.json (fallback)", events.Count);
                        }
                    }
                }

                // Set bootstrap mode status
                if (data.Cimian != null)
                {
                    data.BootstrapModeActive = data.Cimian.BootstrapFlagPresent;
                }

                // Enhanced cache status from most recent session
                if (data.Cimian?.Sessions?.Any() == true)
                {
                    var latestSession = data.Cimian?.Sessions?.FirstOrDefault();
                    if (latestSession?.CacheSizeMb > 0)
                    {
                        data.CacheStatus["cache_size_mb"] = latestSession.CacheSizeMb;
                        data.CacheStatus["last_updated"] = latestSession.StartTime.ToString("O");
                    }
                }

                // Workaround for upstream Cimian gap: items.json never reflects the run's
                // per-item outcome (last_seen_in_session is always empty, install/failure
                // counts stay 0, current_status doesn't flip after a successful install).
                // Walk events.jsonl ourselves and rewrite each touched item's per-run
                // fields so the dashboard can answer "what did the last run actually do?"
                // — same model the Mac collector derives from ManagedInstallReport.plist.
                // See docs/CIMIAN_ITEMS_JSON_FINALIZATION.md for the upstream fix.
                FinalizeItemsFromEvents(data);

                _logger.LogInformation("Enhanced Cimian reports processing completed - Sessions: {Sessions}, Items: {Items}, Events: {Events}",
                    (data.Cimian?.Sessions?.Count ?? 0), (data.Cimian?.Items?.Count ?? 0), (data.Cimian?.Events?.Count ?? 0));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error processing enhanced Cimian reports data");
            }
        }

        /// <summary>
        /// Determines status from recent attempts in the reports data
        /// </summary>
        private string DetermineStatusFromRecentAttempts(Dictionary<string, object> reportItem)
        {
            try
            {
                // Check if recent_attempts exists and has data
                if (reportItem.TryGetValue("recent_attempts", out var attemptsObj) && attemptsObj != null)
                {
                    var attemptsJson = JsonSerializer.Serialize(attemptsObj, JsonOptions);
                    var attempts = JsonSerializer.Deserialize<List<Dictionary<string, object>>>(attemptsJson, JsonOptions);
                    
                    if (attempts != null && attempts.Count > 0)
                    {
                        // Get the most recent attempt status
                        var lastAttempt = attempts.Last();
                        if (lastAttempt.TryGetValue("status", out var statusObj))
                        {
                            var status = statusObj?.ToString();
                            if (!string.IsNullOrEmpty(status))
                            {
                                return status;
                            }
                        }
                    }
                }

                // Check if there's a current_status field
                if (reportItem.TryGetValue("current_status", out var currentStatusObj))
                {
                    var currentStatus = currentStatusObj?.ToString();
                    if (!string.IsNullOrEmpty(currentStatus))
                    {
                        return currentStatus;
                    }
                }

                // Fallback - determine status from installed vs latest versions
                var installedVersion = GetDictValue(reportItem, "installed_version");
                var latestVersion = GetDictValue(reportItem, "latest_version");
                
                if (string.IsNullOrEmpty(installedVersion) || installedVersion == "Unknown")
                {
                    return "Error"; // Not installed
                }
                
                if (!string.IsNullOrEmpty(latestVersion) && installedVersion != latestVersion)
                {
                    return "Pending"; // Update available
                }
                
                return "Installed"; // Up to date
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error determining status from recent attempts, using fallback");
                return "Unknown";
            }
        }

        /// <summary>
        /// Generates clean Cimian data snapshot directly from Cimian reports for clean integration
        /// This replaces the external PowerShell script approach
        /// Stores snapshot data directly in InstallsData.CimianSnapshot instead of separate file
        /// </summary>
        private void GenerateCimianSnapshot(InstallsData data, string sessionId)
        {
            try
            {
                _logger.LogDebug("Generating Cimian data snapshot internally for session {SessionId}...", sessionId);
                
                const string CIMIAN_REPORTS_PATH = @"C:\ProgramData\ManagedInstalls\reports";
                
                // No longer saving to file system - storing directly in data object
                // This keeps snapshot data contained within the module data structure
                
                // Check if Cimian reports exist
                if (!Directory.Exists(CIMIAN_REPORTS_PATH))
                {
                    _logger.LogDebug("Cimian reports directory not found: {Path}", CIMIAN_REPORTS_PATH);
                    return;
                }

                var itemsPath = Path.Combine(CIMIAN_REPORTS_PATH, "items.json");
                var sessionsPath = Path.Combine(CIMIAN_REPORTS_PATH, "sessions.json");
                var eventsPath = Path.Combine(CIMIAN_REPORTS_PATH, "events.json");

                if (!File.Exists(itemsPath) || !File.Exists(sessionsPath))
                {
                    _logger.LogDebug("Required Cimian report files not found for data generation");
                    return;
                }

                // Load data using source generator context
                var items = JsonSerializer.Deserialize(SharedFileReader.ReadAllText(itemsPath), ReportMateJsonContext.Default.ListDictionaryStringObject);
                var sessions = JsonSerializer.Deserialize(SharedFileReader.ReadAllText(sessionsPath), ReportMateJsonContext.Default.ListDictionaryStringObject);
                
                List<Dictionary<string, object>>? events = null;
                if (File.Exists(eventsPath))
                {
                    events = JsonSerializer.Deserialize(SharedFileReader.ReadAllText(eventsPath), ReportMateJsonContext.Default.ListDictionaryStringObject);
                }

                if (items == null || sessions == null)
                {
                    _logger.LogWarning("Failed to parse Cimian report data for data generation");
                    return;
                }

                // Get latest session
                var latestSession = sessions
                    .Where(s => s.ContainsKey("end_time") && s["end_time"] != null)
                    .OrderByDescending(s => s["end_time"]?.ToString())
                    .FirstOrDefault();
                    
                if (latestSession == null)
                {
                    latestSession = sessions
                        .OrderByDescending(s => s.ContainsKey("start_time") ? s["start_time"]?.ToString() : "")
                        .FirstOrDefault();
                }

                if (latestSession == null)
                {
                    _logger.LogWarning("No sessions found for data generation");
                    return;
                }

                // Build managed packages from items
                var managedPackages = new List<Dictionary<string, object>>();
                foreach (var item in items)
                {
                    var packageName = item.GetValueOrDefault("item_name", "Unknown")?.ToString() ?? "Unknown";
                    var currentVersion = item.GetValueOrDefault("installed_version", "Not Installed")?.ToString() ?? "Not Installed";
                    var latestVersion = item.GetValueOrDefault("latest_version", "Unknown")?.ToString() ?? "Unknown";
                    
                    // Determine status based on item data and recent attempts
                    var status = "Unknown";
                    var hasErrors = false;
                    
                    // Check recent attempts for status
                    if (item.ContainsKey("recent_attempts") && item["recent_attempts"] is JsonElement attemptsElement)
                    {
                        var attempts = JsonSerializer.Deserialize(attemptsElement.GetRawText(), ReportMate.WindowsClient.Models.ReportMateJsonContext.Default.ListDictionaryStringObject);
                        if (attempts?.Any() == true)
                        {
                            var latestAttempt = attempts.OrderByDescending(a => a.GetValueOrDefault("timestamp", "")?.ToString()).FirstOrDefault();
                            if (latestAttempt?.GetValueOrDefault("status", "")?.ToString() == "Error")
                            {
                                hasErrors = true;
                            }
                        }
                    }
                    
                    // Determine final status
                    if (hasErrors)
                    {
                        status = "Error";
                    }
                    else if (!string.IsNullOrEmpty(currentVersion) && currentVersion != "Not Installed")
                    {
                        if (!string.IsNullOrEmpty(latestVersion) && currentVersion != latestVersion)
                        {
                            status = "Update Available";
                        }
                        else
                        {
                            status = "Installed";
                        }
                    }
                    else
                    {
                        status = "Pending Install";
                    }
                    
                    managedPackages.Add(new Dictionary<string, object>
                    {
                        ["name"] = packageName,
                        ["version"] = currentVersion,
                        ["latestVersion"] = latestVersion,
                        ["status"] = status,
                        ["lastUpdate"] = latestSession.GetValueOrDefault("start_time", DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffK"))
                    });
                }

                // Extract warnings and errors from events
                var recentWarnings = new List<Dictionary<string, object>>();
                var recentErrors = new List<Dictionary<string, object>>();
                
                if (events != null)
                {
                    recentWarnings = events
                        .Where(e => e.GetValueOrDefault("level", "")?.ToString()?.ToUpper() is "WARNING" or "WARN")
                        .OrderByDescending(e => e.GetValueOrDefault("timestamp", "")?.ToString())
                        .Take(10)
                        .Select(e => new Dictionary<string, object>
                        {
                            ["sessionId"] = latestSession.GetValueOrDefault("session_id", ""),
                            ["package"] = e.GetValueOrDefault("package", ""),
                            ["message"] = e.GetValueOrDefault("message", ""),
                            ["timestamp"] = e.GetValueOrDefault("timestamp", "")
                        })
                        .ToList();
                        
                    recentErrors = events
                        .Where(e => e.GetValueOrDefault("level", "")?.ToString()?.ToUpper() == "ERROR")
                        .OrderByDescending(e => e.GetValueOrDefault("timestamp", "")?.ToString())
                        .Take(5)
                        .Select(e => new Dictionary<string, object>
                        {
                            ["sessionId"] = latestSession.GetValueOrDefault("session_id", ""),
                            ["package"] = e.GetValueOrDefault("package", ""),
                            ["message"] = e.GetValueOrDefault("message", ""),
                            ["timestamp"] = e.GetValueOrDefault("timestamp", "")
                        })
                        .ToList();
                }

                // Calculate cache size
                var cachePath = latestSession.ContainsKey("config") && latestSession["config"] is JsonElement configElement
                    ? JsonSerializer.Deserialize(configElement.GetRawText(), ReportMate.WindowsClient.Models.ReportMateJsonContext.Default.DictionaryStringObject)?.GetValueOrDefault("cache_path", "")?.ToString()
                    : "";
                    
                var cacheSizeMb = 0.0;
                if (!string.IsNullOrEmpty(cachePath) && Directory.Exists(cachePath))
                {
                    try
                    {
                        var cacheSize = Directory.GetFiles(cachePath, "*", SearchOption.AllDirectories)
                            .Sum(file => new FileInfo(file).Length);
                        cacheSizeMb = Math.Round(cacheSize / (1024.0 * 1024.0), 2);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Error calculating cache size for path: {CachePath}", cachePath);
                    }
                }

                // Build Cimian data snapshot
                var cimianSnapshot = new Dictionary<string, object>
                {
                    ["timestamp"] = DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss.fffK"),
                    ["summary"] = new Dictionary<string, object>
                    {
                        ["cacheSizeMb"] = cacheSizeMb,
                        ["totalPackagesManaged"] = managedPackages.Count,
                        ["packagesWithWarnings"] = recentWarnings.Select(w => w["package"]).Distinct().Count(),
                        ["packagesWithErrors"] = recentErrors.Select(e => e["package"]).Distinct().Count(),
                        ["packagesWithUpdates"] = managedPackages.Count(p => p["status"]?.ToString() == "Update Available")
                    },
                    ["lastRun"] = new Dictionary<string, object>
                    {
                        ["sessionId"] = latestSession.GetValueOrDefault("session_id", ""),
                        ["timestamp"] = latestSession.GetValueOrDefault("start_time", ""),
                        ["startTime"] = latestSession.GetValueOrDefault("start_time", ""),
                        ["endTime"] = latestSession.ContainsKey("end_time") && latestSession["end_time"] != null ? latestSession["end_time"] : "",
                        ["runType"] = latestSession.GetValueOrDefault("run_type", ""),
                        ["status"] = latestSession.GetValueOrDefault("status", ""),
                        ["durationSeconds"] = latestSession.GetValueOrDefault("duration_seconds", 0),
                        ["packagesHandled"] = latestSession.ContainsKey("packages_handled") ? latestSession["packages_handled"] : new List<object>(),
                        ["installLoopDetected"] = latestSession.GetValueOrDefault("install_loop_detected", false)
                    },
                    ["config"] = latestSession.ContainsKey("config") && latestSession["config"] is JsonElement configEl
                        ? JsonSerializer.Deserialize<Dictionary<string, object>>(configEl.GetRawText(), JsonOptions) ?? new Dictionary<string, object>()
                        : new Dictionary<string, object>(),
                    ["managedPackages"] = managedPackages,
                    ["recentWarnings"] = recentWarnings,
                    ["recentErrors"] = recentErrors.Any() ? recentErrors.First() : new Dictionary<string, object>()
                };

                // Store Cimian data snapshot directly in InstallsData object
                // This keeps the snapshot as part of the module data structure
                data.CimianSnapshot = cimianSnapshot;
                
                _logger.LogInformation("Cimian data snapshot generated for session {SessionId} and stored in module data - {PackageCount} packages, {UpdateCount} updates, {ErrorCount} errors", 
                    sessionId, managedPackages.Count, managedPackages.Count(p => p["status"]?.ToString() == "Update Available"), recentErrors.Count);

            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error generating Cimian snapshot internally");
            }
        }

        /// <summary>
        /// Process Cimian data structure for clean, focused reporting
        /// Transforms current complex Cimian data into the format needed for dashboard
        /// Returns true if processing was successful, false if fallback processing should be used
        /// Reads from CimianSnapshot stored in InstallsData object
        /// </summary>
        private bool ProcessCimianData(InstallsData data, string sessionId)
        {
            try
            {
                _logger.LogInformation("Processing Cimian data from object snapshot for {SessionId}...", sessionId);
                
                // Check if Cimian snapshot exists in the data object
                if (data.CimianSnapshot == null)
                {
                    _logger.LogWarning("Cimian snapshot not found in data object for session {SessionId}, falling back to standard processing", sessionId);
                    ProcessCimianDataFallback(data);
                    return false;
                }

                // Use Cimian snapshot from data object
                var cimianSnapshot = data.CimianSnapshot;
                
                if (cimianSnapshot == null)
                {
                    _logger.LogWarning("Failed to access Cimian snapshot from data object, falling back to standard processing");
                    ProcessCimianDataFallback(data);
                    return false;
                }

                _logger.LogInformation("Successfully loaded Cimian snapshot, processing clean Cimian data format");

                // Ensure data.Cimian exists
                if (data.Cimian == null)
                {
                    data.Cimian = new CimianInfo();
                }

                // Extract managed packages from Cimian snapshot
                if (cimianSnapshot.ContainsKey("managedPackages") && cimianSnapshot["managedPackages"] is JsonElement packagesElement)
                {
                    var packages = JsonSerializer.Deserialize<List<Dictionary<string, object>>>(packagesElement.GetRawText(), JsonOptions);
                    
                    data.Cimian.Items.Clear();
                    
                    foreach (var package in packages ?? new())
                    {
                        var item = new CimianItem
                        {
                            ItemName = package.GetValueOrDefault("name", "Unknown").ToString() ?? "Unknown",
                            InstalledVersion = package.GetValueOrDefault("version", "Unknown").ToString() ?? "Unknown", 
                            LatestVersion = package.GetValueOrDefault("latestVersion", "Unknown").ToString() ?? "Unknown",
                            CurrentStatus = package.GetValueOrDefault("status", "Unknown").ToString() ?? "Unknown",
                            LastUpdate = package.ContainsKey("lastUpdate") && DateTime.TryParse(package["lastUpdate"].ToString(), out var lastUpdate) ? lastUpdate : DateTime.UtcNow,
                            InstallCount = 0,
                            UpdateCount = 0,
                            FailureCount = 0,
                            LastSeenInSession = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffK"),
                            Type = "cimian"
                        };
                        
                        data.Cimian.Items.Add(item);
                    }
                    
                    _logger.LogInformation("Loaded {PackageCount} packages from Cimian snapshot", data.Cimian.Items.Count);
                }

                // Extract configuration from Cimian snapshot
                if (cimianSnapshot.ContainsKey("config") && cimianSnapshot["config"] is JsonElement configElement)
                {
                    data.Cimian.Config = JsonSerializer.Deserialize<Dictionary<string, object>>(configElement.GetRawText(), JsonOptions) ?? new();
                }

                // Extract last run info from Cimian snapshot  
                if (cimianSnapshot.ContainsKey("lastRun") && cimianSnapshot["lastRun"] is JsonElement lastRunElement)
                {
                    var lastRun = JsonSerializer.Deserialize<Dictionary<string, object>>(lastRunElement.GetRawText(), JsonOptions);
                    if (lastRun != null)
                    {
                        // Add to CacheStatus for API consumption
                        data.CacheStatus["cimian_last_run"] = lastRun;
                        data.CacheStatus["cimian_packages_handled"] = lastRun.GetValueOrDefault("packagesHandled", new List<object>());
                        data.CacheStatus["cimian_duration_seconds"] = lastRun.GetValueOrDefault("durationSeconds", 0);
                        data.CacheStatus["cimian_install_loop_detected"] = lastRun.GetValueOrDefault("installLoopDetected", false);
                    }
                }

                // Extract summary stats from Cimian snapshot
                if (cimianSnapshot.ContainsKey("summary") && cimianSnapshot["summary"] is JsonElement summaryElement)
                {
                    var summary = JsonSerializer.Deserialize<Dictionary<string, object>>(summaryElement.GetRawText(), JsonOptions);
                    if (summary != null)
                    {
                        data.CacheStatus["cimian_total_packages"] = summary.GetValueOrDefault("totalPackagesManaged", 0);
                        data.CacheStatus["cimian_packages_with_updates"] = summary.GetValueOrDefault("packagesWithUpdates", 0);
                        data.CacheStatus["cimian_packages_with_warnings"] = summary.GetValueOrDefault("packagesWithWarnings", 0);
                        data.CacheStatus["cimian_packages_with_errors"] = summary.GetValueOrDefault("packagesWithErrors", 0);
                        data.CacheStatus["cimian_cache_size_mb"] = summary.GetValueOrDefault("cacheSizeMb", 0.0);
                    }
                }

                _logger.LogInformation("Cimian data integration completed successfully");
                return true;

            } catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing Cimian snapshot, falling back to standard processing");
                ProcessCimianDataFallback(data);
                return false;
            }
        }

        private void ProcessCimianDataFallback(InstallsData data)
        {
            try
            {
                _logger.LogDebug("Processing Cimian data transformation...");
                
                const string CIMIAN_REPORTS_PATH = @"C:\ProgramData\ManagedInstalls\reports";
                
                // Check if Cimian reports exist
                if (!Directory.Exists(CIMIAN_REPORTS_PATH))
                {
                    _logger.LogDebug("Cimian reports directory not found: {Path}", CIMIAN_REPORTS_PATH);
                    return;
                }

                var itemsPath = Path.Combine(CIMIAN_REPORTS_PATH, "items.json");
                var sessionsPath = Path.Combine(CIMIAN_REPORTS_PATH, "sessions.json");
                var eventsPath = Path.Combine(CIMIAN_REPORTS_PATH, "events.json");

                if (!File.Exists(itemsPath) || !File.Exists(sessionsPath))
                {
                    _logger.LogDebug("Required Cimian report files not found");
                    return;
                }

                // Load and process the Cimian reports using source generator context
                var items = JsonSerializer.Deserialize(SharedFileReader.ReadAllText(itemsPath), ReportMateJsonContext.Default.ListDictionaryStringObject);
                var sessions = JsonSerializer.Deserialize(SharedFileReader.ReadAllText(sessionsPath), ReportMateJsonContext.Default.ListDictionaryStringObject);
                
                if (items == null || sessions == null)
                {
                    _logger.LogWarning("Failed to parse Cimian report data");
                    return;
                }

                // Get latest session for config and timing
                var latestSession = sessions.OrderByDescending(s => 
                    s.ContainsKey("start_time") ? s["start_time"].ToString() : "").FirstOrDefault();

                if (latestSession == null)
                {
                    _logger.LogWarning("No sessions found in Cimian reports");
                    return;
                }

                // Build Cimian structure - ensure data.Cimian exists
                if (data.Cimian == null)
                {
                    data.Cimian = new CimianInfo();
                }

                // Update Cimian configuration from latest session
                if (latestSession.ContainsKey("config") && latestSession["config"] is JsonElement configElement)
                {
                    data.Cimian.Config = JsonSerializer.Deserialize(configElement.GetRawText(), ReportMate.WindowsClient.Models.ReportMateJsonContext.Default.DictionaryStringObject) ?? new();
                }

                // Process managed packages with clean status mapping
                data.Cimian.Items.Clear();
                var errorsCount = 0;
                var warningsCount = 0;
                var updatesCount = 0;

                foreach (var itemDict in items)
                {
                    var originalStatus = GetDictValue(itemDict, "current_status");
                    
                    var item = new CimianItem
                    {
                        Id = GetDictValue(itemDict, "id"),
                        ItemName = GetDictValue(itemDict, "item_name"),
                        DisplayName = GetDictValue(itemDict, "display_name"),
                        CurrentStatus = originalStatus,  // Preserve original Cimian status
                        LatestVersion = GetDictValue(itemDict, "latest_version"),
                        InstalledVersion = GetDictValue(itemDict, "installed_version"),
                        LastSeenInSession = GetDictValue(itemDict, "last_seen_in_session"),
                        LastError = GetDictValue(itemDict, "last_error") ?? string.Empty, // Error messages
                        LastWarning = GetDictValue(itemDict, "last_warning") ?? string.Empty // Warning messages
                    };

                    // Clean status mapping for Cimian - PRIORITIZE FAILURE STATES
                    var mappedStatus = "Unknown";
                    
                    // Check failure states FIRST before version matching
                    // This creates a SIMPLIFIED status for filtering while preserving original in CurrentStatus
                    if (originalStatus?.Equals("Error", StringComparison.OrdinalIgnoreCase) == true ||
                        originalStatus?.Equals("Install Loop", StringComparison.OrdinalIgnoreCase) == true ||
                        originalStatus?.Equals("Failed", StringComparison.OrdinalIgnoreCase) == true ||
                        HasFailedAttempts(itemDict))
                    {
                        mappedStatus = "Failed";  // Map Install Loop and failures to Failed
                        errorsCount++;
                    }
                    else if (originalStatus?.Equals("Pending", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        mappedStatus = "Pending";
                        updatesCount++;
                    }
                    else if (!string.IsNullOrEmpty(item.InstalledVersion) && !string.IsNullOrEmpty(item.LatestVersion))
                    {
                        if (item.InstalledVersion == item.LatestVersion)
                        {
                            mappedStatus = "Installed";
                        }
                        else
                        {
                            mappedStatus = "Pending";  // Update available → Pending
                            updatesCount++;
                        }
                    }
                    else if (!string.IsNullOrEmpty(item.InstalledVersion))
                    {
                        mappedStatus = "Installed";
                    }
                    else
                    {
                        mappedStatus = "Pending";
                    }

                    // Log the status determination for debugging
                    _logger.LogInformation("ITEM STATUS MAPPING - Item [{id}]: original_status='{originalStatus}', failure_count={failureCount}, mapped_status='{mappedStatus}'", 
                        GetDictValue(itemDict, "id"), 
                        item.CurrentStatus ?? "null", 
                        GetDictValue(itemDict, "failure_count") ?? "0",
                        mappedStatus);

                    // Check for warnings
                    if (HasWarningAttempts(itemDict) && mappedStatus != "Failed")
                    {
                        mappedStatus = "Warning";
                        warningsCount++;
                    }

                    // CRITICAL FIX: Store mapped status separately, preserve original CurrentStatus
                    item.MappedStatus = mappedStatus;  // Simplified for filtering: Failed/Pending/Warning/Installed/Unknown
                    // item.CurrentStatus already contains original: Error/Install Loop/Not Available/Warning/Pending/Installed
                    data.Cimian.Items.Add(item);
                }

                // Update summary data
                data.Cimian.Status = errorsCount > 0 ? "Error" : warningsCount > 0 ? "Warning" : "Active";

                // Store Cimian summary in CacheStatus for easy access
                data.CacheStatus["cimian_total_packages"] = data.Cimian.Items.Count;
                data.CacheStatus["cimian_updates_available"] = updatesCount;
                data.CacheStatus["cimian_errors"] = errorsCount;
                data.CacheStatus["cimian_warnings"] = warningsCount;
                data.CacheStatus["cimian_last_run"] = GetDictValue(latestSession, "end_time") ?? GetDictValue(latestSession, "start_time");

                _logger.LogInformation("Processed Cimian Cimian data: {Packages} packages, {Updates} updates, {Errors} errors, {Warnings} warnings", 
                    data.Cimian.Items.Count, updatesCount, errorsCount, warningsCount);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error processing Cimian Cimian data");
            }
        }

        private bool HasFailedAttempts(Dictionary<string, object> itemDict)
        {
            if (itemDict.ContainsKey("recent_attempts") && itemDict["recent_attempts"] is JsonElement attemptsElement)
            {
                try
                {
                    foreach (var attempt in attemptsElement.EnumerateArray())
                    {
                        if (attempt.TryGetProperty("status", out var statusProp) && 
                            statusProp.GetString() == "Error")
                        {
                            return true;
                        }
                    }
                }
                catch { }
            }
            return false;
        }

        private bool HasWarningAttempts(Dictionary<string, object> itemDict)
        {
            // Don't use historical warnings to override correct status from version comparison
            // Status should be: Installed (versions match), Pending (update available), or Error (current failures)
            // Historical warnings should not change a correctly "Installed" package to "Warning"
            return false;
        }

        private void ProcessCacheStatus(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, InstallsData data)
        {
            if (osqueryResults.TryGetValue("cimian_cached_packages", out var cacheFiles))
            {
                var totalSize = 0L;
                var fileCount = cacheFiles.Count;
                var latestFile = "";
                DateTime latestMtime = DateTime.MinValue;

                foreach (var file in cacheFiles)
                {
                    var sizeStr = GetStringValue(file, "size");
                    if (long.TryParse(sizeStr, out var size))
                    {
                        totalSize += size;
                    }

                    var mtimeStr = GetStringValue(file, "mtime");
                    if (DateTime.TryParse(mtimeStr, out var mtime) && mtime > latestMtime)
                    {
                        latestMtime = mtime;
                        latestFile = GetStringValue(file, "filename");
                    }
                }

                // Store as individual properties instead of anonymous object
                data.CacheStatus["total_size_bytes"] = totalSize;
                data.CacheStatus["file_count"] = fileCount;
                data.CacheStatus["latest_file"] = latestFile;
                data.CacheStatus["latest_modification"] = latestMtime.ToString("O");
            }
        }

        private CimianSession? ReadCimianSessionData(string sessionDir, string sessionId)
        {
            try
            {
                var sessionFile = Path.Combine(sessionDir, "session.json");
                if (!File.Exists(sessionFile))
                {
                    return null;
                }

                var json = SharedFileReader.ReadAllText(sessionFile);
                using var document = JsonDocument.Parse(json);
                var root = document.RootElement;

                var session = new CimianSession
                {
                    SessionId = sessionId,
                    RunType = root.GetProperty("run_type").GetString() ?? "",
                    Status = root.GetProperty("status").GetString() ?? ""
                };

                if (root.TryGetProperty("start_time", out var startTimeProp))
                {
                    if (DateTime.TryParse(startTimeProp.GetString(), out var startTime))
                    {
                        session.StartTime = startTime;
                    }
                }

                if (root.TryGetProperty("end_time", out var endTimeProp) && endTimeProp.ValueKind != JsonValueKind.Null)
                {
                    if (DateTime.TryParse(endTimeProp.GetString(), out var endTime))
                    {
                        session.EndTime = endTime;
                        session.Duration = endTime - session.StartTime;
                    }
                }

                if (root.TryGetProperty("summary", out var summaryProp))
                {
                    session.TotalActions = summaryProp.GetProperty("total_actions").GetInt32();
                    session.Installs = summaryProp.GetProperty("installs").GetInt32();
                    session.Updates = summaryProp.GetProperty("updates").GetInt32();
                    session.Removals = summaryProp.GetProperty("removals").GetInt32();
                    session.Successes = summaryProp.GetProperty("successes").GetInt32();
                    session.Failures = summaryProp.GetProperty("failures").GetInt32();

                    if (summaryProp.TryGetProperty("packages_handled", out var packagesProp))
                    {
                        foreach (var pkg in packagesProp.EnumerateArray())
                        {
                            session.PackagesHandled.Add(pkg.GetString() ?? "");
                        }
                    }
                }

                if (root.TryGetProperty("environment", out var envProp))
                {
                    foreach (var envItem in envProp.EnumerateObject())
                    {
                        session.Environment[envItem.Name] = envItem.Value.ToString();
                    }
                }

                // Enhanced logging metadata extraction
                if (root.TryGetProperty("system_info", out var systemInfoProp))
                {
                    foreach (var sysItem in systemInfoProp.EnumerateObject())
                    {
                        session.SystemInfo[sysItem.Name] = sysItem.Value.ToString();
                    }
                }

                if (root.TryGetProperty("flags", out var flagsProp))
                {
                    foreach (var flagItem in flagsProp.EnumerateObject())
                    {
                        if (flagItem.Value.ValueKind == JsonValueKind.True || flagItem.Value.ValueKind == JsonValueKind.False)
                        {
                            session.Flags[flagItem.Name] = flagItem.Value.GetBoolean();
                        }
                    }
                }

                if (root.TryGetProperty("performance_metrics", out var perfProp))
                {
                    foreach (var perfItem in perfProp.EnumerateObject())
                    {
                        session.PerformanceMetrics[perfItem.Name] = perfItem.Value.ToString();
                    }
                }

                if (root.TryGetProperty("failed_items", out var failedItemsProp))
                {
                    foreach (var failedItem in failedItemsProp.EnumerateArray())
                    {
                        var failedPackage = failedItem.GetString();
                        if (!string.IsNullOrEmpty(failedPackage))
                        {
                            session.FailedItems.Add(failedPackage);
                        }
                    }
                }

                if (root.TryGetProperty("blocking_applications", out var blockingAppsProp))
                {
                    foreach (var blockingItem in blockingAppsProp.EnumerateObject())
                    {
                        var packageName = blockingItem.Name;
                        var blockingApps = new List<string>();
                        
                        foreach (var appItem in blockingItem.Value.EnumerateArray())
                        {
                            var appName = appItem.GetString();
                            if (!string.IsNullOrEmpty(appName))
                            {
                                blockingApps.Add(appName);
                            }
                        }
                        
                        if (blockingApps.Any())
                        {
                            session.BlockingApplications[packageName] = blockingApps;
                        }
                    }
                }

                return session;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Failed to read Cimian session data from {SessionDir}: {Error}", sessionDir, ex.Message);
                return null;
            }
        }

        /// <summary>
        /// Cross-references the latest session's events.jsonl with items.json to derive
        /// per-run outcome state, mirroring how the Mac collector cross-references
        /// ManagedInstallReport.plist's InstallResults/RemovalResults with ManagedInstalls.
        ///
        /// Cimian's items.json is currently a static catalog snapshot — every item ships
        /// with last_seen_in_session="", install_count=0, failure_count=0 regardless of
        /// what just happened. This method rewrites those fields for items the run
        /// actually acted on (install/update/remove with a terminal status), and leaves
        /// other items' LastSeenInSession empty so downstream filters can distinguish
        /// "touched this run" from "merely status-checked."
        /// </summary>
        private void FinalizeItemsFromEvents(InstallsData data)
        {
            var items = data.Cimian?.Items;
            var sessionEvents = data.Cimian?.Events;
            if (items is null || items.Count == 0 || sessionEvents is null || sessionEvents.Count == 0)
                return;

            // Latest session id: prefer the id the events themselves carry — they are
            // what this method reads, and reports/sessions.json is flushed at the end of
            // a run, so its newest entry can still be the previous session. Falling back
            // to sessions.json keeps this working when the events stream is untagged.
            var latestSessionId = sessionEvents
                .Where(e => !string.IsNullOrWhiteSpace(e.SessionId))
                .OrderByDescending(e => e.Timestamp)
                .Select(e => e.SessionId)
                .FirstOrDefault();
            if (string.IsNullOrEmpty(latestSessionId))
            {
                latestSessionId = data.Cimian?.Sessions?
                    .OrderByDescending(s => s.StartTime)
                    .Select(s => s.SessionId)
                    .FirstOrDefault(id => !string.IsNullOrWhiteSpace(id));
            }
            if (string.IsNullOrEmpty(latestSessionId))
                return;

            // Filter to install/update/remove events from the latest session that name
            // a package and carry a terminal status. status_check events ("installed"
            // status with no action) are deliberately excluded — they verify state,
            // they don't represent an action.
            static bool IsActionEvent(CimianEvent e) =>
                e.Action.Equals("install",   StringComparison.OrdinalIgnoreCase) ||
                e.Action.Equals("update",    StringComparison.OrdinalIgnoreCase) ||
                e.Action.Equals("upgrade",   StringComparison.OrdinalIgnoreCase) ||
                e.Action.Equals("remove",    StringComparison.OrdinalIgnoreCase) ||
                e.Action.Equals("uninstall", StringComparison.OrdinalIgnoreCase) ||
                e.EventType.Equals("install", StringComparison.OrdinalIgnoreCase) ||
                e.EventType.Equals("update",  StringComparison.OrdinalIgnoreCase) ||
                e.EventType.Equals("remove",  StringComparison.OrdinalIgnoreCase);

            static bool IsTerminalStatus(string status) =>
                status.Equals("completed", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("success",   StringComparison.OrdinalIgnoreCase) ||
                status.Equals("installed", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("removed",   StringComparison.OrdinalIgnoreCase) ||
                status.Equals("failed",    StringComparison.OrdinalIgnoreCase) ||
                status.Equals("error",     StringComparison.OrdinalIgnoreCase);

            var actedOnLatest = sessionEvents
                .Where(e => e.SessionId == latestSessionId)
                .Where(e => !string.IsNullOrEmpty(e.Package))
                .Where(IsActionEvent)
                .Where(e => IsTerminalStatus(e.Status))
                .GroupBy(e => e.Package, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(
                    g => g.Key,
                    g => g.OrderByDescending(e => e.Timestamp).First(),
                    StringComparer.OrdinalIgnoreCase);

            // Cumulative counts derived from ALL loaded events, not just the latest
            // session — Cimian itself reads 7 days of history for this same purpose.
            // Use the same IsActionEvent / IsTerminalStatus predicates as the per-
            // session outcome detection above so events using EventType (instead of
            // Action) and the "installed"/"removed" success vocabulary aren't
            // undercounted.
            static bool IsInstallishAction(CimianEvent e) =>
                e.Action.Equals("install",   StringComparison.OrdinalIgnoreCase) ||
                e.Action.Equals("update",    StringComparison.OrdinalIgnoreCase) ||
                e.Action.Equals("upgrade",   StringComparison.OrdinalIgnoreCase) ||
                e.EventType.Equals("install", StringComparison.OrdinalIgnoreCase) ||
                e.EventType.Equals("update",  StringComparison.OrdinalIgnoreCase);

            static bool IsSuccessStatus(string status) =>
                status.Equals("completed", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("success",   StringComparison.OrdinalIgnoreCase) ||
                status.Equals("installed", StringComparison.OrdinalIgnoreCase);

            static bool IsFailureStatus(string status) =>
                status.Equals("failed", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("error",  StringComparison.OrdinalIgnoreCase);

            var installCounts = sessionEvents
                .Where(e => !string.IsNullOrEmpty(e.Package))
                .Where(IsInstallishAction)
                .Where(e => IsSuccessStatus(e.Status))
                .GroupBy(e => e.Package, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

            var failureCounts = sessionEvents
                .Where(e => !string.IsNullOrEmpty(e.Package))
                .Where(IsActionEvent)
                .Where(e => IsFailureStatus(e.Status))
                .GroupBy(e => e.Package, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

            int touched = 0, succeeded = 0, failed = 0;
            foreach (var item in items)
            {
                if (string.IsNullOrEmpty(item.ItemName)) continue;

                // Rewrite cumulative counters Cimian leaves at zero. Use the events-
                // derived value; preserve a higher pre-existing value if Cimian ever
                // starts populating it correctly.
                if (installCounts.TryGetValue(item.ItemName, out var ic) && ic > item.InstallCount)
                    item.InstallCount = ic;
                if (failureCounts.TryGetValue(item.ItemName, out var fc) && fc > item.FailureCount)
                    item.FailureCount = fc;

                if (!actedOnLatest.TryGetValue(item.ItemName, out var latest))
                {
                    // Item wasn't acted on this run — leave LastSeenInSession empty so
                    // the "Last Run" filter excludes it. Don't touch CurrentStatus;
                    // Cimian's catalog-snapshot value is the best we have for those.
                    item.LastSeenInSession = string.Empty;
                    continue;
                }

                touched++;
                item.LastSeenInSession = latestSessionId;
                item.LastAttemptTime = latest.Timestamp == default ? null : latest.Timestamp;

                var success = latest.Status.Equals("completed", StringComparison.OrdinalIgnoreCase) ||
                              latest.Status.Equals("success",   StringComparison.OrdinalIgnoreCase) ||
                              latest.Status.Equals("installed", StringComparison.OrdinalIgnoreCase) ||
                              latest.Status.Equals("removed",   StringComparison.OrdinalIgnoreCase);

                var isRemoval = latest.Action.Equals("remove",    StringComparison.OrdinalIgnoreCase) ||
                                latest.Action.Equals("uninstall", StringComparison.OrdinalIgnoreCase) ||
                                latest.EventType.Equals("remove", StringComparison.OrdinalIgnoreCase);

                if (success)
                {
                    succeeded++;
                    // A postinstall CIMIAN-WARNING or a LoopGuard suppression leaves the
                    // install itself completed but the item marked Warning by Cimian, with
                    // the reason in last_warning. That verdict is this run's, not a stale
                    // one, so it survives the rewrite; only a clean success clears it.
                    var cimianWarned = !isRemoval &&
                        item.CurrentStatus.Equals("Warning", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrEmpty(item.LastWarning);
                    if (cimianWarned)
                    {
                        item.MappedStatus = "Warning";
                        item.LastAttemptStatus = "Warning";
                        item.WarningCount = Math.Max(item.WarningCount, 1);
                    }
                    else
                    {
                        item.CurrentStatus = isRemoval ? "Removed" : "Installed";
                        item.MappedStatus = isRemoval ? "Removed" : "Installed";
                        item.LastAttemptStatus = item.CurrentStatus;
                        // Clear error/warning text from prior failed runs — this is a
                        // per-run rewrite and stale messages would otherwise leak into
                        // the success view.
                        item.LastWarning = string.Empty;
                    }
                    if (!isRemoval) item.LastSuccessfulTime = item.LastAttemptTime;
                    item.LastError = string.Empty;
                }
                else
                {
                    failed++;
                    item.CurrentStatus = "Failed";
                    item.MappedStatus = "Failed";
                    item.LastAttemptStatus = "Failed";
                    // Always overwrite LastError on failure — even when the event
                    // doesn't carry text, stale text from a prior run would be
                    // misleading. Build a deterministic fallback from action+status.
                    item.LastError =
                        !string.IsNullOrEmpty(latest.Error)   ? latest.Error :
                        !string.IsNullOrEmpty(latest.Message) ? latest.Message :
                        !string.IsNullOrEmpty(latest.Action) && !string.IsNullOrEmpty(latest.Status)
                            ? $"{latest.Action} failed with status '{latest.Status}'" :
                        !string.IsNullOrEmpty(latest.Action)  ? $"{latest.Action} failed" :
                        !string.IsNullOrEmpty(latest.Status)  ? $"Operation failed with status '{latest.Status}'" :
                        "Operation failed";
                }
            }

            _logger.LogInformation(
                "Cimian items finalized from events for session {SessionId}: {Touched} touched ({Succeeded} succeeded, {Failed} failed)",
                latestSessionId, touched, succeeded, failed);
        }

        private List<CimianEvent> ReadCimianEventData(string sessionDir, string sessionId)
        {
            var events = new List<CimianEvent>();
            
            try
            {
                var eventsFile = Path.Combine(sessionDir, "events.jsonl");
                if (!File.Exists(eventsFile))
                {
                    _logger.LogDebug("Session events file not found: {EventsFile}", eventsFile);
                    return events;
                }

                var lines = SharedFileReader.ReadCompleteLines(eventsFile);
                _logger.LogDebug("Reading {LineCount} lines from events.jsonl in session {SessionId}", lines.Count, sessionId);
                
                // Read ALL events from the session (not just last 20)
                foreach (var line in lines)
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;

                    try
                    {
                        using var document = JsonDocument.Parse(line);
                        var root = document.RootElement;

                        static string GetStr(JsonElement parent, string name)
                        {
                            // TryGetProperty throws if invoked on a non-object element
                            // (e.g. a malformed events.jsonl line that's an array or
                            // a scalar). Guard ValueKind so corrupt lines don't blow
                            // up parsing — the outer try/catch will then skip them.
                            if (parent.ValueKind != JsonValueKind.Object) return string.Empty;
                            if (!parent.TryGetProperty(name, out var prop) || prop.ValueKind == JsonValueKind.Null)
                                return string.Empty;
                            return prop.ValueKind == JsonValueKind.String ? (prop.GetString() ?? string.Empty) : prop.ToString();
                        }

                        var cimianEvent = new CimianEvent
                        {
                            EventId = GetStr(root, "event_id"),
                            SessionId = sessionId,
                            Level = GetStr(root, "level"),
                            EventType = GetStr(root, "event_type"),
                            Action = GetStr(root, "action"),
                            Status = GetStr(root, "status"),
                            Message = GetStr(root, "message")
                        };

                        if (root.TryGetProperty("timestamp", out var timestampProp))
                        {
                            if (DateTime.TryParse(timestampProp.GetString(), out var timestamp))
                            {
                                cimianEvent.Timestamp = timestamp;
                            }
                        }

                        // Cimian renamed package/version to package_name/package_version;
                        // accept either spelling so old session logs still parse.
                        cimianEvent.Package = GetStr(root, "package_name");
                        if (string.IsNullOrEmpty(cimianEvent.Package))
                            cimianEvent.Package = GetStr(root, "package");

                        cimianEvent.Version = GetStr(root, "package_version");
                        if (string.IsNullOrEmpty(cimianEvent.Version))
                            cimianEvent.Version = GetStr(root, "version");

                        if (root.TryGetProperty("error", out var errorProp) && errorProp.ValueKind != JsonValueKind.Null)
                        {
                            cimianEvent.Error = errorProp.GetString() ?? "";
                        }

                        if (root.TryGetProperty("progress", out var progressProp) && progressProp.ValueKind != JsonValueKind.Null)
                        {
                            cimianEvent.Progress = progressProp.GetInt32();
                        }

                        if (root.TryGetProperty("duration", out var durationProp) && durationProp.ValueKind != JsonValueKind.Null)
                        {
                            if (long.TryParse(durationProp.GetString(), out var durationMs))
                            {
                                cimianEvent.Duration = TimeSpan.FromMilliseconds(durationMs);
                            }
                        }

                        if (root.TryGetProperty("source", out var sourceProp))
                        {
                            if (sourceProp.TryGetProperty("file", out var fileProp))
                            {
                                cimianEvent.SourceFile = fileProp.GetString() ?? "";
                            }
                            if (sourceProp.TryGetProperty("function", out var funcProp))
                            {
                                cimianEvent.SourceFunction = funcProp.GetString() ?? "";
                            }
                            if (sourceProp.TryGetProperty("line", out var lineProp))
                            {
                                cimianEvent.SourceLine = lineProp.GetInt32();
                            }
                        }

                        if (root.TryGetProperty("context", out var contextProp))
                        {
                            foreach (var contextItem in contextProp.EnumerateObject())
                            {
                                cimianEvent.Context[contextItem.Name] = contextItem.Value.ToString();
                            }
                        }

                        // Enhanced logging data extraction
                        if (root.TryGetProperty("batch_id", out var batchIdProp))
                        {
                            cimianEvent.BatchId = batchIdProp.GetString() ?? "";
                        }

                        if (root.TryGetProperty("installer_type", out var installerTypeProp))
                        {
                            cimianEvent.InstallerType = installerTypeProp.GetString() ?? "";
                        }

                        if (root.TryGetProperty("installer_path", out var installerPathProp))
                        {
                            cimianEvent.InstallerPath = installerPathProp.GetString() ?? "";
                        }

                        if (root.TryGetProperty("installer_output", out var installerOutputProp))
                        {
                            cimianEvent.InstallerOutput = installerOutputProp.GetString() ?? "";
                        }

                        if (root.TryGetProperty("checkonly_mode", out var checkOnlyProp))
                        {
                            cimianEvent.CheckOnlyMode = checkOnlyProp.GetBoolean();
                        }

                        if (root.TryGetProperty("system_context", out var systemContextProp))
                        {
                            foreach (var contextItem in systemContextProp.EnumerateObject())
                            {
                                cimianEvent.SystemContext[contextItem.Name] = contextItem.Value.ToString();
                            }
                        }

                        if (root.TryGetProperty("performance_counters", out var perfCountersProp))
                        {
                            foreach (var counterItem in perfCountersProp.EnumerateObject())
                            {
                                cimianEvent.PerformanceCounters[counterItem.Name] = counterItem.Value.ToString();
                            }
                        }

                        events.Add(cimianEvent);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug("Failed to parse Cimian event line: {Error}", ex.Message);
                        continue;
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Failed to read Cimian event data from {SessionDir}: {Error}", sessionDir, ex.Message);
            }

            return events;
        }

        private List<CimianSession> ReadCimianSessionsReport(string filePath)
        {
            var sessions = new List<CimianSession>();
            
            try
            {
                if (!File.Exists(filePath))
                {
                    _logger.LogDebug("Cimian sessions report file not found: {FilePath}", filePath);
                    return sessions;
                }

                var json = SharedFileReader.ReadAllText(filePath);
                using var document = JsonDocument.Parse(json);

                // sessions.json is expected to be a JSON array. If Cimian writes
                // null/{}/scalar (early-bootstrap states or a corrupted report),
                // EnumerateArray throws and aborts the whole load — guard explicitly
                // so the rest of the installs module still gets best-effort data.
                if (document.RootElement.ValueKind != JsonValueKind.Array)
                {
                    _logger.LogDebug("Cimian sessions report at {FilePath} is not a JSON array (kind={Kind})",
                        filePath, document.RootElement.ValueKind);
                    return sessions;
                }

                foreach (var sessionElement in document.RootElement.EnumerateArray())
                {
                    // Cimian's session schema moved hostname/user/process_id/log_version
                    // under an "environment" sub-object. Read top-level first for
                    // backwards compatibility, then fall back to environment.
                    JsonElement envElement = default;
                    var hasEnv = sessionElement.TryGetProperty("environment", out envElement)
                                 && envElement.ValueKind == JsonValueKind.Object;

                    static string ReadString(JsonElement parent, string name)
                    {
                        if (parent.ValueKind != JsonValueKind.Object) return string.Empty;
                        if (!parent.TryGetProperty(name, out var prop) || prop.ValueKind == JsonValueKind.Null)
                            return string.Empty;
                        return prop.ValueKind == JsonValueKind.String ? (prop.GetString() ?? string.Empty) : prop.ToString();
                    }

                    static int ReadInt(JsonElement parent, string name)
                    {
                        if (parent.ValueKind != JsonValueKind.Object) return 0;
                        if (!parent.TryGetProperty(name, out var prop) || prop.ValueKind == JsonValueKind.Null) return 0;
                        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out var i)) return i;
                        return int.TryParse(prop.ToString(), out var parsed) ? parsed : 0;
                    }

                    var hostname = ReadString(sessionElement, "hostname");
                    if (string.IsNullOrEmpty(hostname) && hasEnv) hostname = ReadString(envElement, "hostname");

                    var user = ReadString(sessionElement, "user");
                    if (string.IsNullOrEmpty(user) && hasEnv) user = ReadString(envElement, "user");

                    var processId = ReadInt(sessionElement, "process_id");
                    if (processId == 0 && hasEnv) processId = ReadInt(envElement, "process_id");

                    var logVersion = ReadString(sessionElement, "log_version");
                    if (string.IsNullOrEmpty(logVersion) && hasEnv) logVersion = ReadString(envElement, "log_version");

                    var session = new CimianSession
                    {
                        SessionId = ReadString(sessionElement, "session_id"),
                        RunType = ReadString(sessionElement, "run_type"),
                        Status = ReadString(sessionElement, "status"),
                        DurationSeconds = ReadInt(sessionElement, "duration_seconds"),
                        Hostname = hostname,
                        User = user,
                        ProcessId = processId,
                        LogVersion = logVersion
                    };

                    // Parse config section with enhanced Cimian configuration data
                    if (sessionElement.TryGetProperty("config", out var configProp))
                    {
                        foreach (var configItem in configProp.EnumerateObject())
                        {
                            session.Config[configItem.Name] = configItem.Value.ToString();
                        }
                    }

                    // Parse enhanced summary section
                    if (sessionElement.TryGetProperty("summary", out var summaryProp))
                    {
                        if (summaryProp.TryGetProperty("total_packages_managed", out var totalPackagesProp))
                            session.TotalPackagesManaged = totalPackagesProp.GetInt32();
                        if (summaryProp.TryGetProperty("packages_installed", out var packagesInstalledProp))
                            session.PackagesInstalled = packagesInstalledProp.GetInt32();
                        if (summaryProp.TryGetProperty("packages_pending", out var packagesPendingProp))
                            session.PackagesPending = packagesPendingProp.GetInt32();
                        if (summaryProp.TryGetProperty("packages_failed", out var packagesFailedProp))
                            session.PackagesFailed = packagesFailedProp.GetInt32();
                        if (summaryProp.TryGetProperty("cache_size_mb", out var cacheSizeProp))
                            session.CacheSizeMb = cacheSizeProp.GetDouble();
                        
                        // Legacy fields - try summary first, then top-level for backwards compatibility
                        if (summaryProp.TryGetProperty("total_actions", out var totalActionsProp))
                            session.TotalActions = totalActionsProp.GetInt32();
                        if (summaryProp.TryGetProperty("installs", out var installsProp))
                            session.Installs = installsProp.GetInt32();
                        if (summaryProp.TryGetProperty("updates", out var updatesProp))
                            session.Updates = updatesProp.GetInt32();
                        if (summaryProp.TryGetProperty("removals", out var removalsProp))
                            session.Removals = removalsProp.GetInt32();
                        if (summaryProp.TryGetProperty("successes", out var successesProp))
                            session.Successes = successesProp.GetInt32();
                        if (summaryProp.TryGetProperty("failures", out var failuresProp))
                            session.Failures = failuresProp.GetInt32();

                        if (summaryProp.TryGetProperty("packages_handled", out var packagesProp))
                        {
                            foreach (var pkg in packagesProp.EnumerateArray())
                            {
                                var packageName = pkg.GetString();
                                if (!string.IsNullOrEmpty(packageName))
                                {
                                    session.PackagesHandled.Add(packageName);
                                }
                            }
                        }
                    }

                    if (sessionElement.TryGetProperty("start_time", out var startTimeProp) && 
                        startTimeProp.ValueKind != JsonValueKind.Null &&
                        DateTime.TryParse(startTimeProp.GetString(), out var startTime))
                    {
                        session.StartTime = startTime;
                    }

                    if (sessionElement.TryGetProperty("end_time", out var endTimeProp) && 
                        endTimeProp.ValueKind != JsonValueKind.Null &&
                        DateTime.TryParse(endTimeProp.GetString(), out var endTime))
                    {
                        session.EndTime = endTime;
                        session.Duration = endTime - session.StartTime;
                    }

                    if (sessionElement.TryGetProperty("environment", out var envProp))
                    {
                        foreach (var envItem in envProp.EnumerateObject())
                        {
                            session.Environment[envItem.Name] = envItem.Value.ToString();
                        }
                    }

                    sessions.Add(session);
                }

                // Sort by start time descending (most recent first)
                sessions = sessions.OrderByDescending(s => s.StartTime).ToList();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to read Cimian sessions report from {FilePath}", filePath);
            }

            return sessions;
        }

        /// <summary>
        /// One JSON value as a plain object: strings, numbers, booleans, lists and
        /// dictionaries, nested to any depth. Cimian's items report holds arrays of
        /// strings as well as arrays of objects, and numbers that are not Int32.
        /// </summary>
        internal static object JsonValue(JsonElement value)
        {
            switch (value.ValueKind)
            {
                case JsonValueKind.String:
                    return value.GetString() ?? "";
                case JsonValueKind.Number:
                    if (value.TryGetInt32(out var i)) return i;
                    if (value.TryGetInt64(out var l)) return l;
                    return value.GetDouble();
                case JsonValueKind.True:
                    return true;
                case JsonValueKind.False:
                    return false;
                case JsonValueKind.Array:
                    // An array of objects stays a list of dictionaries, the shape the
                    // recent_attempts readers expect; any other array is a plain list.
                    if (value.EnumerateArray().All(e => e.ValueKind == JsonValueKind.Object))
                    {
                        var records = new List<Dictionary<string, object>>();
                        foreach (var element in value.EnumerateArray())
                        {
                            records.Add((Dictionary<string, object>)JsonValue(element));
                        }
                        return records;
                    }
                    var list = new List<object>();
                    foreach (var element in value.EnumerateArray())
                    {
                        list.Add(JsonValue(element));
                    }
                    return list;
                case JsonValueKind.Object:
                    var map = new Dictionary<string, object>();
                    foreach (var property in value.EnumerateObject())
                    {
                        map[property.Name] = JsonValue(property.Value);
                    }
                    return map;
                default:
                    return "";
            }
        }

        internal List<Dictionary<string, object>> ReadCimianItemsReport(string filePath)
        {
            var items = new List<Dictionary<string, object>>();
            
            try
            {
                if (!File.Exists(filePath))
                {
                    _logger.LogDebug("Cimian items report file not found: {FilePath}", filePath);
                    return items;
                }

                var json = SharedFileReader.ReadAllText(filePath);
                if (string.IsNullOrWhiteSpace(json) || json.Trim() == "null")
                {
                    _logger.LogDebug("Cimian items report is null or empty: {FilePath}", filePath);
                    return items;
                }

                using var document = JsonDocument.Parse(json);
                
                // Check if the root element is null or not an array
                if (document.RootElement.ValueKind == JsonValueKind.Null)
                {
                    _logger.LogDebug("Cimian items report contains null value: {FilePath}", filePath);
                    return items;
                }

                if (document.RootElement.ValueKind != JsonValueKind.Array)
                {
                    _logger.LogDebug("Cimian items report is not an array (found {ValueKind}): {FilePath}", document.RootElement.ValueKind, filePath);
                    return items;
                }
                
                foreach (var itemElement in document.RootElement.EnumerateArray())
                {
                    if (itemElement.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    try
                    {
                        var item = new Dictionary<string, object>();
                        foreach (var property in itemElement.EnumerateObject())
                        {
                            item[property.Name] = JsonValue(property.Value);
                        }

                        items.Add(item);
                    }
                    catch (Exception ex)
                    {
                        // One unreadable item must not discard the whole report.
                        _logger.LogWarning(ex, "Skipping unreadable Cimian item in {FilePath}", filePath);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to read Cimian items report from {FilePath}", filePath);
            }

            return items;
        }

        /// <summary>
        /// Reads a string property, trying each name in order, and returns "" when
        /// none is present or the value is null. Cimian's report schema evolves, and
        /// a missing key must never cost us the whole report.
        /// </summary>
        private static string ReadString(JsonElement element, params string[] names)
        {
            foreach (var name in names)
            {
                if (element.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String)
                {
                    return prop.GetString() ?? "";
                }
            }
            return "";
        }

        private List<CimianEvent> ReadCimianEventsReport(string filePath)
        {
            var events = new List<CimianEvent>();
            
            try
            {
                if (!File.Exists(filePath))
                {
                    _logger.LogDebug("Cimian events report file not found: {FilePath}", filePath);
                    return events;
                }

                var json = SharedFileReader.ReadAllText(filePath);
                using var document = JsonDocument.Parse(json);
                
                // Handle null or empty JSON
                if (document.RootElement.ValueKind == JsonValueKind.Null)
                {
                    _logger.LogDebug("Cimian events report contains null - no events to process");
                    return events;
                }
                
                // Handle non-array JSON
                if (document.RootElement.ValueKind != JsonValueKind.Array)
                {
                    _logger.LogDebug("Cimian events report is not an array - no events to process");
                    return events;
                }
                
                foreach (var eventElement in document.RootElement.EnumerateArray())
                {
                    // Every field here is optional. Cimian's events.json schema has
                    // moved -- it now emits package_name/package_version and no longer
                    // emits source_file/source_function/source_line at all -- and the
                    // reader used to demand all of them with GetProperty. The first
                    // event threw KeyNotFoundException, the outer catch swallowed it,
                    // and the method returned an EMPTY list, so a device silently
                    // reported no Cimian events at all while its install log was full
                    // of them. Read defensively and keep going.
                    try
                    {
                        var cimianEvent = new CimianEvent
                        {
                            EventId = ReadString(eventElement, "event_id"),
                            SessionId = ReadString(eventElement, "session_id"),
                            Level = ReadString(eventElement, "level"),
                            EventType = ReadString(eventElement, "event_type"),
                            Action = ReadString(eventElement, "action"),
                            Status = MapCimianEventStatusToReportMate(ReadString(eventElement, "status")),
                            Message = ReadString(eventElement, "message"),
                            SourceFile = ReadString(eventElement, "source_file"),
                            SourceFunction = ReadString(eventElement, "source_function"),
                            // package_name/package_version are the current names;
                            // package/version are kept so older clients still parse.
                            Package = ReadString(eventElement, "package_name", "package"),
                            Version = ReadString(eventElement, "package_version", "version"),
                            LogFile = ReadString(eventElement, "log_file"),
                            Error = ReadString(eventElement, "error")
                        };

                        if (eventElement.TryGetProperty("source_line", out var sourceLineProp) &&
                            sourceLineProp.ValueKind == JsonValueKind.Number &&
                            sourceLineProp.TryGetInt32(out var sourceLine))
                        {
                            cimianEvent.SourceLine = sourceLine;
                        }

                        if (eventElement.TryGetProperty("context", out var contextProp) && contextProp.ValueKind == JsonValueKind.Object)
                        {
                            foreach (var contextItem in contextProp.EnumerateObject())
                            {
                                cimianEvent.Context[contextItem.Name] = contextItem.Value.ToString();
                            }
                        }

                        // Cimian's status verdict now travels with its own reason and
                        // detection method. They explain WHY an item was judged the way
                        // it was, which is the difference between "detection is wrong"
                        // and "the install never ran", so carry them in the context.
                        foreach (var name in new[] { "status_reason", "status_reason_code", "detection_method", "target_version" })
                        {
                            var value = ReadString(eventElement, name);
                            if (!string.IsNullOrEmpty(value))
                            {
                                cimianEvent.Context[name] = value;
                            }
                        }

                        if (eventElement.TryGetProperty("timestamp", out var timestampProp) &&
                            DateTime.TryParse(timestampProp.GetString(), out var timestamp))
                        {
                            cimianEvent.Timestamp = timestamp;
                        }

                        if (eventElement.TryGetProperty("progress", out var progressProp) &&
                            progressProp.ValueKind == JsonValueKind.Number &&
                            progressProp.TryGetInt32(out var progress))
                        {
                            cimianEvent.Progress = progress;
                        }

                        events.Add(cimianEvent);
                    }
                    catch (Exception ex)
                    {
                        // One malformed record must not discard the whole report.
                        _logger.LogWarning(ex, "Skipping unreadable Cimian event in {FilePath}", filePath);
                    }
                }

                // Sort by timestamp descending (most recent first)
                events = events.OrderByDescending(e => e.Timestamp).ToList();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to read Cimian events report from {FilePath}", filePath);
            }

            return events;
        }

        internal void ProcessManagedItemsFromReport(List<Dictionary<string, object>> items, InstallsData data)
        {
            try
            {
                _logger.LogInformation("Processing {ItemCount} items from Cimian report", items.Count);
                
                // Cimian's items.json is already the authoritative, filtered view of managed software.
                
                foreach (var item in items)
                {
                    // Debug: Log all available keys in this item
                    var availableKeys = string.Join(", ", item.Keys);
                    _logger.LogDebug("Processing item with keys: {AvailableKeys}", availableKeys);
                    
                    // Enhanced: Extract version and status from recent_attempts array
                    string extractedVersion = "";
                    string cimianStatus = "";
                    
                    if (item.TryGetValue("recent_attempts", out var attemptsList) && 
                        attemptsList is List<Dictionary<string, object>> attemptArray && 
                        attemptArray.Count > 0)
                    {
                        // Get the most recent attempt (latest entry in the array)
                        var latestAttempt = attemptArray.LastOrDefault();
                        if (latestAttempt != null)
                        {
                            extractedVersion = GetDictValue(latestAttempt, "version");
                            cimianStatus = GetDictValue(latestAttempt, "status");
                            _logger.LogDebug("Extracted from recent_attempts - version: '{Version}', status: '{Status}'", 
                                extractedVersion, cimianStatus);
                        }
                    }
                    
                    // Primary fields - use actual Cimian field names (Cimian uses "installed_version" for installed, "latest_version" for latest)
                    var latestVersion = GetDictValue(item, "latest_version");
                    var installedVersion = GetDictValue(item, "installed_version"); // FIXED: Cimian uses "installed_version" not "version"
                    
                    // ENHANCED: Prioritize direct fields over recent_attempts for more reliable version data
                    if (string.IsNullOrEmpty(extractedVersion))
                    {
                        // Use installed_version as primary, fall back to latest_version
                        if (!string.IsNullOrEmpty(installedVersion))
                        {
                            extractedVersion = installedVersion;
                            _logger.LogDebug("Using installed_version: {Version} for item {ItemId}", installedVersion, GetDictValue(item, "id"));
                        }
                        else if (!string.IsNullOrEmpty(latestVersion))
                        {
                            extractedVersion = latestVersion;
                            _logger.LogDebug("Using latest_version: {Version} for item {ItemId}", latestVersion, GetDictValue(item, "id"));
                        }
                        else
                        {
                            extractedVersion = "Unknown";
                            _logger.LogWarning("No version found for item {ItemId}", GetDictValue(item, "id"));
                        }
                    }
                    
                    // CRITICAL FIX: Determine status based on failure states FIRST, then version comparison
                    // PRESERVE ORIGINAL: Store original Cimian status before any transformations
                    var originalCimianStatus = GetDictValue(item, "current_status");
                    string determinedStatus;
                    
                    // PRIORITY 1: Check for failure states BEFORE version matching
                    if (originalCimianStatus?.Equals("Error", StringComparison.OrdinalIgnoreCase) == true ||
                        originalCimianStatus?.Equals("Install Loop", StringComparison.OrdinalIgnoreCase) == true ||
                        originalCimianStatus?.Equals("Failed", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        determinedStatus = "Failed";
                        _logger.LogInformation("STATUS DETERMINATION - Item {ItemId}: current_status='{CurrentStatus}' -> 'Failed' (prioritizing failure state over version comparison)", 
                            GetDictValue(item, "id"), originalCimianStatus);
                    }
                    else if (!string.IsNullOrEmpty(latestVersion) && !string.IsNullOrEmpty(installedVersion))
                    {
                        try
                        {
                            // Parse versions for semantic comparison
                            var installedVer = new Version(installedVersion);
                            var latestVer = new Version(latestVersion);
                            
                            if (installedVer >= latestVer)
                            {
                                determinedStatus = "Installed"; // Installed version is current or newer
                                _logger.LogInformation("STATUS DETERMINATION - Item {ItemId}: installed_version='{InstalledVersion}' >= latest_version='{LatestVersion}' -> 'Installed'", 
                                    GetDictValue(item, "id"), installedVersion, latestVersion);
                            }
                            else
                            {
                                determinedStatus = "Pending"; // Update available
                                _logger.LogInformation("STATUS DETERMINATION - Item {ItemId}: installed_version='{InstalledVersion}' < latest_version='{LatestVersion}' -> 'Pending'", 
                                    GetDictValue(item, "id"), installedVersion, latestVersion);
                            }
                        }
                        catch (Exception ex)
                        {
                            // Fall back to string comparison if version parsing fails
                            if (latestVersion.Equals(installedVersion, StringComparison.OrdinalIgnoreCase))
                            {
                                determinedStatus = "Installed";
                                _logger.LogInformation("STATUS DETERMINATION - Item {ItemId}: String comparison - versions match -> 'Installed'", 
                                    GetDictValue(item, "id"));
                            }
                            else
                            {
                                determinedStatus = "Pending";
                                _logger.LogInformation("STATUS DETERMINATION - Item {ItemId}: String comparison - versions differ -> 'Pending' (parse error: {Error})", 
                                    GetDictValue(item, "id"), ex.Message);
                            }
                        }
                    }
                    else
                    {
                        // Fall back to Cimian status if version comparison isn't possible
                        determinedStatus = string.IsNullOrEmpty(originalCimianStatus) ?
                            cimianStatus : originalCimianStatus;
                        _logger.LogInformation("STATUS DETERMINATION - Item {ItemId}: No version comparison possible, using fallback status: '{Status}'", 
                            GetDictValue(item, "id"), determinedStatus);
                    }
                    
                    // Use the determined status for mapping purposes (simplified status)
                    // but keep originalCimianStatus for detailed tracking
                    var mappedStatus = determinedStatus;
                    
                    // Check for install loop detection flag
                    bool hasInstallLoop = false;
                    if (item.TryGetValue("install_loop_detected", out var installLoopObj) && 
                        installLoopObj != null &&
                        bool.TryParse(installLoopObj.ToString(), out var loopDetected))
                    {
                        hasInstallLoop = loopDetected;
                    }
                    
                    // FIXED: Don't force status to Error just because version is unknown
                    // Trust the actual current_status from Cimian items.json
                    if (extractedVersion == "Unknown" || string.IsNullOrEmpty(extractedVersion))
                    {
                        _logger.LogWarning("Version unknown for item {ItemId}, but preserving actual status: '{Status}'", 
                            GetDictValue(item, "id"), cimianStatus);
                        // Keep the determined status from version comparison or current_status fallback
                    }
                    
                    // Map Cimian's detailed status to ReportMate's simplified dashboard status
                    var reportMateStatus = MapCimianStatusToReportMate(mappedStatus, hasInstallLoop);
                    
                    // Debug: Log key field values
                    var itemId = GetDictValue(item, "id");
                    var itemName = GetDictValue(item, "item_name") ?? GetDictValue(item, "name") ?? itemId;
                    var displayName = GetDictValue(item, "display_name") ?? itemName;
                    
                    _logger.LogInformation("Item [{ItemId}]: name='{ItemName}', display_name='{DisplayName}', version='{Version}', original_status='{OriginalStatus}', mapped_status='{MappedStatus}' -> reportmate_status='{ReportMateStatus}'", 
                        itemId, itemName, displayName, extractedVersion, originalCimianStatus, mappedStatus, reportMateStatus);

                    var managedInstall = new ManagedInstall
                    {
                        Id = itemId,
                        Name = itemName,
                        DisplayName = displayName,
                        ItemType = GetDictValue(item, "item_type"),
                        Status = reportMateStatus, // Enhanced: Use mapped ReportMate status
                        Version = extractedVersion, // Enhanced: Use version from recent_attempts
                        InstalledVersion = GetDictValue(item, "installed_version"), // FIXED: Use correct Cimian field name
                        LastSeenInSession = GetDictValue(item, "last_seen_in_session"),
                        LastAttemptStatus = GetDictValue(item, "last_attempt_status"),
                        InstallMethod = GetDictValue(item, "install_method"),
                        Type = GetDictValue(item, "type"),
                        Source = "Cimian"
                    };

                    // Also create CimianItem for the CimianInfo.Items collection  
                    var cimianItem = new CimianItem
                    {
                        Id = itemId,
                        ItemName = itemName,
                        DisplayName = displayName,
                        ItemType = GetDictValue(item, "item_type"),
                        CurrentStatus = originalCimianStatus ?? "Unknown", // Store ORIGINAL Cimian status (Error, Install Loop, etc.)
                        MappedStatus = mappedStatus, // Store simplified status (Failed, Pending, Installed, etc.)
                        // The catalog's version; an old attempt must not pass for the latest one.
                        LatestVersion = string.IsNullOrEmpty(latestVersion) ? extractedVersion : latestVersion,
                        InstalledVersion = GetDictValue(item, "installed_version"), // FIXED: Use correct Cimian field name
                        LastSeenInSession = GetDictValue(item, "last_seen_in_session"),
                        LastAttemptStatus = GetDictValue(item, "last_attempt_status"),
                        InstallMethod = GetDictValue(item, "install_method"),
                        Type = GetDictValue(item, "type"),
                        LastError = GetDictValue(item, "last_error") ?? string.Empty, // Error messages for failed installs
                        LastWarning = GetDictValue(item, "last_warning") ?? string.Empty, // Warning messages for install loops
                        StatusReason = NullIfEmpty(GetDictValue(item, "status_reason")),
                        StatusReasonCode = NullIfEmpty(GetDictValue(item, "status_reason_code")),
                        DetectionMethod = NullIfEmpty(GetDictValue(item, "detection_method"))
                    };

                    // Parse timestamps
                    if (item.TryGetValue("last_successful_time", out var lastSuccessObj) && 
                        DateTime.TryParse(lastSuccessObj.ToString(), out var lastSuccess))
                    {
                        managedInstall.LastSuccessfulTime = lastSuccess;
                        managedInstall.InstallDate = lastSuccess; // Keep compatibility
                        cimianItem.LastSuccessfulTime = lastSuccess;
                    }

                    if (item.TryGetValue("last_attempt_time", out var lastAttemptObj) && 
                        DateTime.TryParse(lastAttemptObj.ToString(), out var lastAttempt))
                    {
                        managedInstall.LastAttemptTime = lastAttempt;
                        cimianItem.LastAttemptTime = lastAttempt;
                    }

                    if (item.TryGetValue("last_update", out var lastUpdateObj) && 
                        DateTime.TryParse(lastUpdateObj.ToString(), out var lastUpdate))
                    {
                        managedInstall.LastUpdate = lastUpdate;
                        cimianItem.LastUpdate = lastUpdate;
                    }

                    // Parse boolean values
                    if (item.TryGetValue("install_loop_detected", out var loopObj) && 
                        bool.TryParse(loopObj.ToString(), out var hasLoop))
                    {
                        managedInstall.HasInstallLoop = hasLoop;
                        cimianItem.InstallLoopDetected = hasLoop;
                    }

                    // Parse counts  
                    if (item.TryGetValue("install_runs", out var installRunsObj) && 
                        int.TryParse(installRunsObj.ToString(), out var installRuns))
                    {
                        managedInstall.InstallCount = installRuns;
                        cimianItem.InstallCount = installRuns;
                    }

                    if (item.TryGetValue("update_count", out var updateCountObj) && 
                        int.TryParse(updateCountObj.ToString(), out var updateCount))
                    {
                        managedInstall.UpdateCount = updateCount;
                        cimianItem.UpdateCount = updateCount;
                    }

                    if (item.TryGetValue("failure_count", out var failureCountObj) && 
                        int.TryParse(failureCountObj.ToString(), out var failureCount))
                    {
                        managedInstall.FailureCount = failureCount;
                        cimianItem.FailureCount = failureCount;
                    }

                    // Enhanced fields: Parse additional counts
                    if (item.TryGetValue("warning_count", out var warningCountObj) && 
                        int.TryParse(warningCountObj.ToString(), out var warningCount))
                    {
                        cimianItem.WarningCount = warningCount;
                    }
                    
                    if (item.TryGetValue("removal_count", out var removalCountObj) && 
                        int.TryParse(removalCountObj.ToString(), out var removalCount))
                    {
                        // Store removal count if we add it to model later
                        _logger.LogDebug("Item [{ItemId}]: removal_count='{RemovalCount}'", itemId, removalCount);
                    }

                    if (item.TryGetValue("total_sessions", out var totalSessionsObj) && 
                        int.TryParse(totalSessionsObj.ToString(), out var totalSessions))
                    {
                        managedInstall.TotalSessions = totalSessions;
                        cimianItem.TotalSessions = totalSessions;
                    }

                    // Parse recent attempts array
                    if (item.TryGetValue("recent_attempts", out var recentAttemptsObj) && 
                        recentAttemptsObj is List<Dictionary<string, object>> recentAttempts)
                    {
                        managedInstall.RecentAttempts = recentAttempts;
                        cimianItem.RecentAttempts = recentAttempts;
                    }

                    // Add CimianItem to the CimianInfo.Items collection
                    if (data.Cimian != null)
                    {
                        data.Cimian.Items.Add(cimianItem);
                    }

                    // Add to pending packages list if not installed
                    if (data.Cimian != null && 
                        (managedInstall.Status.Equals("Pending", StringComparison.OrdinalIgnoreCase) ||
                         managedInstall.Status.Equals("Install Loop", StringComparison.OrdinalIgnoreCase) ||
                         managedInstall.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase)))
                    {
                        var packageName = !string.IsNullOrEmpty(managedInstall.DisplayName) ? managedInstall.DisplayName : managedInstall.Name;
                        if (!string.IsNullOrEmpty(packageName) && !data.Cimian.PendingPackages.Contains(packageName))
                        {
                            data.Cimian.PendingPackages.Add(packageName);
                        }
                    }

                    // Categorize based on status for better organization
                    if (managedInstall.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase) ||
                        managedInstall.Status.Equals("Install Loop", StringComparison.OrdinalIgnoreCase))
                    {
                        // Removed deprecated RecentInstalls usage
                    }
                    else
                    {
                        // Removed deprecated RecentInstalls usage
                    }

                    _logger.LogDebug("Processed managed item: {Name} (Status: {Status}, Version: {Version}, Install Method: {Method})", 
                        managedInstall.Name, managedInstall.Status, managedInstall.Version, managedInstall.InstallMethod);
                }

                _logger.LogInformation("Processed {Count} managed items from Cimian reports, {PendingCount} pending packages identified", 
                    items.Count, data.Cimian?.PendingPackages.Count ?? 0);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error processing managed items from report");
            }
        }

        private static string? NullIfEmpty(string value) => string.IsNullOrEmpty(value) ? null : value;

        private string GetDictValue(Dictionary<string, object> dict, string key)
        {
            return dict.TryGetValue(key, out var value) ? value?.ToString() ?? "" : "";
        }

        /// <summary>
        /// Extract package name from Cimian error/warning messages
        /// </summary>
        private string? ExtractPackageNameFromMessage(string? message)
        {
            if (string.IsNullOrEmpty(message))
                return null;

            // Common patterns in Cimian error messages:
            // "Package 'PackageName' install failed"
            // "Failed to install PackageName"
            // "Error installing 'PackageName'"
            // "PackageName.nupkg could not be installed"
            // "Download failed for PackageName"
            
            // Pattern 1: Package 'Name' or Package "Name"
            var pattern1 = @"Package\s+['""]([^'""]+)['""]";
            var match1 = System.Text.RegularExpressions.Regex.Match(message, pattern1, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (match1.Success)
                return match1.Groups[1].Value;

            // Pattern 2: installing 'Name' or installing "Name"
            var pattern2 = @"installing\s+['""]([^'""]+)['""]";
            var match2 = System.Text.RegularExpressions.Regex.Match(message, pattern2, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (match2.Success)
                return match2.Groups[1].Value;

            // Pattern 3: Name.nupkg
            var pattern3 = @"([a-zA-Z0-9\.\-_]+)\.nupkg";
            var match3 = System.Text.RegularExpressions.Regex.Match(message, pattern3, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (match3.Success)
                return match3.Groups[1].Value;

            // Pattern 4: Failed to install PackageName (look for word after "install")
            var pattern4 = @"(?:failed\s+to\s+install|install\s+failed)\s+([a-zA-Z0-9\.\-_]+)";
            var match4 = System.Text.RegularExpressions.Regex.Match(message, pattern4, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (match4.Success)
                return match4.Groups[1].Value;

            // Pattern 5: Download failed for PackageName
            var pattern5 = @"(?:download\s+failed\s+for|failed\s+to\s+download)\s+([a-zA-Z0-9\.\-_]+)";
            var match5 = System.Text.RegularExpressions.Regex.Match(message, pattern5, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (match5.Success)
                return match5.Groups[1].Value;

            return null;
        }

        /// <summary>
        /// Shapes a run-outcome message the way MunkiReport does: name the package when
        /// the run touched exactly one, otherwise count them. Hoisted out of
        /// GenerateEventsAsync so the naming rule is directly testable — losing it is
        /// what produced messages like "1 packages installed or updated", which both
        /// reads as broken English and hides a name the payload already carried.
        /// </summary>
        public static string FormatActionMessage(
            IReadOnlyList<InstallEventItem> items, string singularVerb, string pluralNoun)
        {
            if (items.Count == 1)
            {
                var only = items[0];
                return string.IsNullOrEmpty(only.Version)
                    ? $"{only.Name} {singularVerb}"
                    : $"{only.Name} {only.Version} {singularVerb}";
            }
            return $"{items.Count} {pluralNoun} {singularVerb}";
        }

        /// <summary>
        /// Emits separate events per category for the latest Cimian run, mirroring the
        /// Mac client's generateMunkiEvents shape: success events for installs/updates/
        /// removals (each named individually when there is only one), an error event for
        /// failed items, and a warning event for warning items + operational warnings.
        /// </summary>
        public override Task<List<ReportMateEvent>> GenerateEventsAsync(InstallsData data)
        {
            var events = new List<ReportMateEvent>();

            try
            {
                var allItems = data.Cimian?.Items ?? new List<CimianItem>();
                var sessionEvents = data.Cimian?.Events ?? new List<CimianEvent>();
                var latestSession = data.Cimian?.Sessions?.OrderByDescending(s => s.StartTime).FirstOrDefault();

                // The events stream and sessions.json are written by different Cimian
                // stages, so the newest log folder and the newest sessions.json entry are
                // not always the same run — reports/sessions.json is flushed at the end of
                // a session, and a collection that lands mid-run sees the previous entry.
                // Filtering events by the sessions.json id then discards every event and
                // forces the items.json fallback below. Pair them up instead: when the
                // loaded events name a session that sessions.json also knows about, use
                // that record so counters and events describe the same run.
                var eventsSessionId = sessionEvents
                    .Where(e => !string.IsNullOrWhiteSpace(e.SessionId))
                    .OrderByDescending(e => e.Timestamp)
                    .Select(e => e.SessionId)
                    .FirstOrDefault();

                if (!string.IsNullOrEmpty(eventsSessionId) &&
                    !string.Equals(eventsSessionId, latestSession?.SessionId, StringComparison.OrdinalIgnoreCase))
                {
                    var pairedSession = data.Cimian?.Sessions?.FirstOrDefault(s =>
                        string.Equals(s.SessionId, eventsSessionId, StringComparison.OrdinalIgnoreCase));
                    if (pairedSession != null)
                    {
                        _logger.LogDebug(
                            "Pairing installs events with session {EventsSession} (sessions.json newest was {ReportsSession})",
                            eventsSessionId, latestSession?.SessionId ?? "none");
                        latestSession = pairedSession;
                    }
                }

                // Scope per-session filtering by the id the loaded events actually carry.
                // That is also the id FinalizeItemsFromEvents stamps onto the items it
                // touched, so item markers and event filtering can't drift apart. Only
                // when no events were loaded does sessions.json supply the id, matching
                // whatever Cimian itself wrote into items.json.
                var sessionId = string.IsNullOrEmpty(eventsSessionId)
                    ? latestSession?.SessionId ?? string.Empty
                    : eventsSessionId;

                // Item is in-session if it was last touched by this session id, or if we have
                // no session id at all (legacy data without sessions.json or events log).
                bool InSession(CimianItem i) =>
                    string.IsNullOrEmpty(sessionId) ||
                    string.Equals(i.LastSeenInSession, sessionId, StringComparison.OrdinalIgnoreCase);

                var failedItemStatuses = new[] { "Error", "Failed", "Install Loop" };
                var failedItemsFromCatalog = allItems
                    .Where(i => failedItemStatuses.Any(s =>
                        i.CurrentStatus.Equals(s, StringComparison.OrdinalIgnoreCase) ||
                        (i.MappedStatus?.Equals("Failed", StringComparison.OrdinalIgnoreCase) == true)))
                    .Where(i => !string.IsNullOrEmpty(i.ItemName) && InSession(i))
                    .GroupBy(i => i.ItemName, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new InstallEventItem(g.Key, g.First().LatestVersion, g.First().LastError));

                // Cimian's items.json doesn't reliably mark items as Failed when an
                // install attempt fails — its `current_status` snapshot lags. Pull
                // failures directly from the session's events.jsonl too, where
                // event_type/action ∈ {install,update,remove} and status == failed.
                var failedItemsFromEvents = sessionEvents
                    .Where(e => string.IsNullOrEmpty(sessionId) || e.SessionId == sessionId)
                    .Where(e => !string.IsNullOrEmpty(e.Package))
                    .Where(e => e.Status.Equals("failed", StringComparison.OrdinalIgnoreCase) ||
                                e.Status.Equals("error", StringComparison.OrdinalIgnoreCase))
                    .Where(e =>
                        e.Action.Equals("install", StringComparison.OrdinalIgnoreCase) ||
                        e.Action.Equals("update", StringComparison.OrdinalIgnoreCase) ||
                        e.Action.Equals("upgrade", StringComparison.OrdinalIgnoreCase) ||
                        e.Action.Equals("remove", StringComparison.OrdinalIgnoreCase) ||
                        e.Action.Equals("uninstall", StringComparison.OrdinalIgnoreCase) ||
                        e.EventType.Equals("install", StringComparison.OrdinalIgnoreCase) ||
                        e.EventType.Equals("update", StringComparison.OrdinalIgnoreCase) ||
                        e.EventType.Equals("remove", StringComparison.OrdinalIgnoreCase))
                    .GroupBy(e => e.Package, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new InstallEventItem(g.Key, g.First().Version,
                        !string.IsNullOrEmpty(g.First().Error) ? g.First().Error : g.First().Message));

                var failedItems = failedItemsFromCatalog
                    .Concat(failedItemsFromEvents)
                    .GroupBy(i => i.Name, StringComparer.OrdinalIgnoreCase)
                    .Select(g => g.First())
                    .ToList();

                var failedItemNames = failedItems.Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var warningItemStatuses = new[] { "Warning", "Not Available" };
                var warningItems = allItems
                    .Where(i => warningItemStatuses.Any(s =>
                        i.CurrentStatus.Equals(s, StringComparison.OrdinalIgnoreCase) ||
                        (i.MappedStatus?.Equals("Warning", StringComparison.OrdinalIgnoreCase) == true)))
                    .Where(i => !string.IsNullOrEmpty(i.ItemName) && !failedItemNames.Contains(i.ItemName) && InSession(i))
                    .GroupBy(i => i.ItemName, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new InstallEventItem(g.Key, g.First().LatestVersion, g.First().LastWarning))
                    .ToList();

                var knownItemNames = allItems.Select(i => i.ItemName).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var operationalWarningEvents = sessionEvents
                    .Where(e => string.IsNullOrEmpty(sessionId) || e.SessionId == sessionId)
                    .Where(e =>
                        e.Level.Equals("WARN", StringComparison.OrdinalIgnoreCase) ||
                        e.Level.Equals("WARNING", StringComparison.OrdinalIgnoreCase))
                    .Where(e => string.IsNullOrEmpty(e.Package) || !knownItemNames.Contains(e.Package))
                    .ToList();

                // Cimian's ingest paths emit different success vocabulary depending on source:
                // raw events use "Success", session reports use "completed", and items.json
                // status maps as "Installed". Treat all three as a successful outcome.
                static bool IsSuccessfulEventStatus(string? status) =>
                    !string.IsNullOrEmpty(status) &&
                    (
                        status.Equals("Success", StringComparison.OrdinalIgnoreCase) ||
                        status.Equals("completed", StringComparison.OrdinalIgnoreCase) ||
                        status.Equals("Installed", StringComparison.OrdinalIgnoreCase)
                    );

                // Per-package outcomes for the latest session, derived from the events log.
                // Each package event with a successful status and Action ∈ {install,update,remove}
                // becomes part of a per-action success event below.
                var sessionSuccessEvents = sessionEvents
                    .Where(e => !string.IsNullOrEmpty(sessionId) && e.SessionId == sessionId)
                    .Where(e => IsSuccessfulEventStatus(e.Status))
                    .Where(e => !string.IsNullOrEmpty(e.Package))
                    .ToList();

                bool MatchesAction(CimianEvent e, params string[] actions) =>
                    actions.Any(a =>
                        e.Action.Equals(a, StringComparison.OrdinalIgnoreCase) ||
                        e.EventType.Equals(a, StringComparison.OrdinalIgnoreCase));

                var installedItems = sessionSuccessEvents
                    .Where(e => MatchesAction(e, "install"))
                    .GroupBy(e => e.Package, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new InstallEventItem(g.Key, g.First().Version))
                    .ToList();

                var updatedItems = sessionSuccessEvents
                    .Where(e => MatchesAction(e, "update", "upgrade"))
                    .GroupBy(e => e.Package, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new InstallEventItem(g.Key, g.First().Version))
                    .ToList();

                var removedItems = sessionSuccessEvents
                    .Where(e => MatchesAction(e, "remove", "uninstall"))
                    .GroupBy(e => e.Package, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new InstallEventItem(g.Key, g.First().Version))
                    .ToList();

                // Fallback when the events log is sparse but session counters confirm activity:
                // pull items touched by this session from items.json. This keeps event counts
                // aligned with what the Items table shows while preserving per-item naming.
                // When the session reports both installs AND updates we cannot tell from
                // items.json alone which item went into which bucket, so we emit a single
                // combined success event below rather than guessing.
                bool fallbackMixedActions = false;
                if (!installedItems.Any() && !updatedItems.Any() && !removedItems.Any() && latestSession != null
                    && (latestSession.Installs + latestSession.Updates + latestSession.Removals) > 0)
                {
                    var touched = allItems
                        .Where(i => !string.IsNullOrEmpty(i.ItemName)
                                    && i.LastSeenInSession == sessionId
                                    && i.CurrentStatus.Equals("Installed", StringComparison.OrdinalIgnoreCase))
                        .Select(i => new InstallEventItem(i.ItemName,
                            string.IsNullOrEmpty(i.InstalledVersion) ? i.LatestVersion : i.InstalledVersion))
                        .ToList();

                    if (touched.Any())
                    {
                        var hasInstalls = latestSession.Installs > 0;
                        var hasUpdates = latestSession.Updates > 0;
                        var hasRemovals = latestSession.Removals > 0;
                        var distinctActions = (hasInstalls ? 1 : 0) + (hasUpdates ? 1 : 0) + (hasRemovals ? 1 : 0);

                        if (distinctActions <= 1)
                        {
                            if (hasUpdates) updatedItems = touched;
                            else if (hasRemovals) removedItems = touched;
                            else installedItems = touched;
                        }
                        else
                        {
                            // Mixed run with no per-event detail — fold into installedItems as
                            // the carrier for the combined event below. The flag tells the
                            // emitter to switch to combined-action wording, but the item
                            // names are still known and must survive into the message.
                            installedItems = touched;
                            fallbackMixedActions = true;
                        }
                    }
                }

                Dictionary<string, object> SessionDetails(string moduleStatus, string? action = null)
                {
                    var d = new Dictionary<string, object> { ["module_status"] = moduleStatus };
                    if (action != null) d["action"] = action;
                    if (latestSession != null)
                    {
                        d["session_id"] = latestSession.SessionId ?? "unknown";
                        d["run_type"] = latestSession.RunType ?? "unknown";
                        d["duration_seconds"] = latestSession.DurationSeconds;
                    }
                    return d;
                }

                // The message is what makes a warning or failure actionable on the
                // dashboard; Munki sends its text and Cimian's must arrive the same way.
                static List<Dictionary<string, object>> SerializeItems(IEnumerable<InstallEventItem> items, int max = 20) =>
                    items.Take(max).Select(i =>
                    {
                        var d = new Dictionary<string, object>
                        {
                            ["name"] = i.Name,
                            ["version"] = i.Version ?? string.Empty
                        };
                        if (!string.IsNullOrWhiteSpace(i.Message)) d["message"] = i.Message.Trim();
                        return d;
                    }).ToList();

                if (installedItems.Any())
                {
                    var details = SessionDetails("success", fallbackMixedActions ? "install_or_update" : "install");
                    details["count"] = installedItems.Count;
                    details["items"] = SerializeItems(installedItems);
                    if (fallbackMixedActions && latestSession != null)
                    {
                        details["session_installs"] = latestSession.Installs;
                        details["session_updates"] = latestSession.Updates;
                        details["session_removals"] = latestSession.Removals;
                    }
                    // A mixed run only means we can't say *which* verb applies to each
                    // item — it never means we don't know the items. Route through the
                    // same formatter so a single package is still named, and so the count
                    // form can't produce "1 packages".
                    string message = fallbackMixedActions
                        ? FormatActionMessage(installedItems, "installed or updated", "packages")
                        : FormatActionMessage(installedItems, "installed", "packages");
                    events.Add(CreateEvent("success", message, details));
                }

                if (updatedItems.Any())
                {
                    var details = SessionDetails("success", "update");
                    details["count"] = updatedItems.Count;
                    details["items"] = SerializeItems(updatedItems);
                    events.Add(CreateEvent("success",
                        FormatActionMessage(updatedItems, "updated", "packages"),
                        details));
                }

                if (removedItems.Any())
                {
                    var details = SessionDetails("success", "remove");
                    details["count"] = removedItems.Count;
                    details["items"] = SerializeItems(removedItems);
                    events.Add(CreateEvent("success",
                        FormatActionMessage(removedItems, "removed", "packages"),
                        details));
                }

                if (failedItems.Any())
                {
                    var details = SessionDetails("error");
                    details["count"] = failedItems.Count;
                    details["failed_items"] = SerializeItems(failedItems);
                    string message = failedItems.Count == 1
                        ? (string.IsNullOrEmpty(failedItems[0].Version)
                            ? $"{failedItems[0].Name} failed to install"
                            : $"{failedItems[0].Name} {failedItems[0].Version} failed to install")
                        : $"{failedItems.Count} failed installs";
                    events.Add(CreateEvent("error", message, details));
                }

                if (warningItems.Any() || operationalWarningEvents.Any())
                {
                    var details = SessionDetails("warning");
                    details["item_warning_count"] = warningItems.Count;
                    details["operational_warning_count"] = operationalWarningEvents.Count;
                    if (warningItems.Any())
                        details["warning_items"] = SerializeItems(warningItems);
                    if (operationalWarningEvents.Any())
                    {
                        details["operational_warnings"] = operationalWarningEvents
                            .Take(10)
                            .Select(e => new Dictionary<string, object>
                            {
                                ["message"] = e.Message,
                                ["action"] = e.Action,
                                ["event_type"] = e.EventType,
                                ["timestamp"] = e.Timestamp.ToString("O")
                            })
                            .ToList();
                    }

                    var totalWarnings = warningItems.Count + operationalWarningEvents.Count;
                    string message = (warningItems.Count == 1 && operationalWarningEvents.Count == 0)
                        ? $"{warningItems[0].Name} warning"
                        : $"{totalWarnings} warning{(totalWarnings == 1 ? "" : "s")}";
                    events.Add(CreateEvent("warning", message, details));
                }

                // "Not available" means Cimian is genuinely absent. IsInstalled comes
                // from the service and task probes, which can miss on a machine whose
                // items.json and sessions prove Cimian just ran; those count as
                // installed, or a working device reports itself as unmanaged.
                var cimianEvident = data.Cimian?.IsInstalled == true ||
                                    (data.Cimian?.Items?.Count ?? 0) > 0 ||
                                    (data.Cimian?.Sessions?.Count ?? 0) > 0 ||
                                    !string.IsNullOrEmpty(data.Cimian?.Version);
                if (!events.Any() && !cimianEvident)
                {
                    events.Add(CreateEvent("warning", "Installs system not available",
                        new Dictionary<string, object>
                        {
                            ["recommendation"] = "Install Cimian for managed software deployment",
                            ["module_status"] = "warning"
                        }));
                }

                _logger.LogInformation(
                    "Installs events for device {DeviceId}: {Count} total (installs={I}, updates={U}, removals={R}, errors={E}, warnings={W}, op-warnings={OW})",
                    data.DeviceId, events.Count,
                    installedItems.Count, updatedItems.Count, removedItems.Count,
                    failedItems.Count, warningItems.Count, operationalWarningEvents.Count);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error generating events from Cimian data");
                events.Add(CreateEvent("error", "Installs monitoring error",
                    new Dictionary<string, object>
                    {
                        ["error"] = ex.Message,
                        ["module_status"] = "error"
                    }));
            }

            return Task.FromResult(events);
        }

        public readonly record struct InstallEventItem(string Name, string? Version, string? Message = null);

        private void CollectPendingPackages(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, CimianInfo cimianInfo)
        {
            try
            {
                // Try to collect pending packages from manifest files
                if (osqueryResults.TryGetValue("cimian_manifests_structure", out var manifests))
                {
                    foreach (var manifest in manifests)
                    {
                        var manifestPath = GetStringValue(manifest, "path");
                        var manifestName = GetStringValue(manifest, "manifest_name");
                        
                        if (!string.IsNullOrEmpty(manifestPath) && File.Exists(manifestPath))
                        {
                            try
                            {
                                var yamlContent = File.ReadAllText(manifestPath);
                                // Simple parsing for managed_installs - you could use a proper YAML parser here
                                if (yamlContent.Contains("managed_installs:"))
                                {
                                    var lines = yamlContent.Split('\n');
                                    bool inManagedInstalls = false;
                                    
                                    foreach (var line in lines)
                                    {
                                        var trimmedLine = line.Trim();
                                        if (trimmedLine.StartsWith("managed_installs:"))
                                        {
                                            inManagedInstalls = true;
                                            continue;
                                        }
                                        
                                        if (inManagedInstalls)
                                        {
                                            if (trimmedLine.StartsWith("-"))
                                            {
                                                var packageName = trimmedLine.Substring(1).Trim();
                                                if (!string.IsNullOrEmpty(packageName) && !cimianInfo.PendingPackages.Contains(packageName))
                                                {
                                                    cimianInfo.PendingPackages.Add(packageName);
                                                }
                                            }
                                            else if (!trimmedLine.StartsWith(" ") && !string.IsNullOrEmpty(trimmedLine))
                                            {
                                                // We've moved to a different section
                                                inManagedInstalls = false;
                                            }
                                        }
                                    }
                                }
                            }
                            catch (Exception ex)
                            {
                                _logger.LogWarning("Failed to parse manifest file {ManifestPath}: {Error}", manifestPath, ex.Message);
                            }
                        }
                    }
                }

                // Also try to get pending packages from self-serve manifest
                if (osqueryResults.TryGetValue("cimian_self_serve_manifest", out var selfServeManifests))
                {
                    foreach (var selfServe in selfServeManifests)
                    {
                        var selfServePath = GetStringValue(selfServe, "path");
                        if (!string.IsNullOrEmpty(selfServePath) && File.Exists(selfServePath))
                        {
                            try
                            {
                                var yamlContent = File.ReadAllText(selfServePath);
                                if (yamlContent.Contains("managed_installs:"))
                                {
                                    var lines = yamlContent.Split('\n');
                                    bool inManagedInstalls = false;
                                    
                                    foreach (var line in lines)
                                    {
                                        var trimmedLine = line.Trim();
                                        if (trimmedLine.StartsWith("managed_installs:"))
                                        {
                                            inManagedInstalls = true;
                                            continue;
                                        }
                                        
                                        if (inManagedInstalls && trimmedLine.StartsWith("-"))
                                        {
                                            var packageName = trimmedLine.Substring(1).Trim();
                                            if (!string.IsNullOrEmpty(packageName) && !cimianInfo.PendingPackages.Contains(packageName))
                                            {
                                                cimianInfo.PendingPackages.Add(packageName);
                                            }
                                        }
                                    }
                                }
                            }
                            catch (Exception ex)
                            {
                                _logger.LogWarning("Failed to parse self-serve manifest file {SelfServePath}: {Error}", selfServePath, ex.Message);
                            }
                        }
                    }
                }

                _logger.LogDebug("Collected {Count} pending packages from Cimian manifests", cimianInfo.PendingPackages.Count);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error collecting pending packages from Cimian data");
            }
        }

        public override async Task<bool> ValidateModuleDataAsync(InstallsData data)
        {
            var baseValid = await base.ValidateModuleDataAsync(data);
            
            var isValid = baseValid && data.ModuleId == ModuleId;

            if (!isValid)
            {
                _logger.LogWarning("Installs module validation failed for device {DeviceId}", data.DeviceId);
            }

            return isValid;
        }

        /// <summary>
        /// Generate enhanced analytics from structured logging data
        /// </summary>
        private Dictionary<string, object> GenerateEnhancedAnalytics(InstallsData data)
        {
            var analytics = new Dictionary<string, object>();

            try
            {
                // Performance analytics
                if (data.Cimian?.Sessions?.Any() == true)
                {
                    var sessions = data.Cimian?.Sessions ?? new List<CimianSession>();
                    analytics["performance"] = new PerformanceAnalytics
                    {
                        AvgSessionDuration = sessions.Average(s => s.DurationSeconds),
                        TotalSessions = sessions.Count,
                        SuccessfulSessions = sessions.Count(s => s.Status.Equals("completed", StringComparison.OrdinalIgnoreCase)),
                        FailedSessions = sessions.Count(s => s.Status.Equals("failed", StringComparison.OrdinalIgnoreCase)),
                        SuccessRate = sessions.Any() ? (double)sessions.Count(s => s.Status.Equals("completed", StringComparison.OrdinalIgnoreCase)) / sessions.Count * 100 : 0,
                        AvgPackagesPerSession = sessions.Average(s => s.TotalPackagesManaged),
                        TotalInstalls = sessions.Sum(s => s.Installs),
                        TotalUpdates = sessions.Sum(s => s.Updates),
                        TotalRemovals = sessions.Sum(s => s.Removals)
                    };

                    // Batch operations analytics
                    var batchOperations = sessions.SelectMany(s => s.BatchOperations).ToList();
                    if (batchOperations.Any())
                    {
                        analytics["batch_operations"] = new BatchOperationsAnalytics
                        {
                            TotalBatches = batchOperations.Count,
                            AvgBatchSize = batchOperations.Average(b => b.TotalItems),
                            BatchSuccessRate = (double)batchOperations.Sum(b => b.SuccessfulItems) / batchOperations.Sum(b => b.TotalItems) * 100,
                            AvgBatchDuration = batchOperations.Where(b => b.Duration.HasValue).Any() ? 
                                               batchOperations.Where(b => b.Duration.HasValue).Average(b => b.Duration!.Value.TotalSeconds) : 0
                        };
                    }

                    // Blocking applications analytics
                    var allBlockingApps = sessions.SelectMany(s => s.BlockingApplications).ToList();
                    if (allBlockingApps.Any())
                    {
                        var blockingAppsDict = allBlockingApps
                            .SelectMany(ba => ba.Value.Select(app => new Dictionary<string, object> { ["Package"] = ba.Key, ["App"] = app }))
                            .GroupBy(x => (string)x["App"])
                            .OrderByDescending(g => g.Count())
                            .Take(10)
                            .ToDictionary(g => g.Key, g => new BlockingApplicationInfo
                            {
                                Count = g.Count(),
                                AffectedPackages = g.Select(x => (string)x["Package"]).Distinct().ToList()
                            });
                        
                        analytics["blocking_applications"] = blockingAppsDict;
                    }

                    // Performance trends (if we have timestamped data)
                    var sortedSessions = sessions.OrderBy(s => s.StartTime).ToList();
                    if (sortedSessions.Count >= 5)
                    {
                        var recentSessions = sortedSessions.TakeLast(5).ToList();
                        var olderSessions = sortedSessions.Take(sortedSessions.Count - 5).ToList();
                        
                        if (olderSessions.Any())
                        {
                            analytics["performance_trends"] = new PerformanceTrends
                            {
                                RecentAvgDuration = recentSessions.Average(s => s.DurationSeconds),
                                HistoricalAvgDuration = olderSessions.Average(s => s.DurationSeconds),
                                RecentSuccessRate = (double)recentSessions.Count(s => s.Successes > s.Failures) / recentSessions.Count * 100,
                                HistoricalSuccessRate = (double)olderSessions.Count(s => s.Successes > s.Failures) / olderSessions.Count * 100
                            };
                        }
                    }
                }

                // Event-level analytics
                if (data.Cimian?.Events?.Any() == true)
                {
                    var events = data.Cimian?.Events ?? new List<CimianEvent>();
                    
                    analytics["events"] = new EventAnalytics
                    {
                        TotalEvents = events.Count,
                        ErrorEvents = events.Count(e => e.Level.Equals("ERROR", StringComparison.OrdinalIgnoreCase)),
                        WarningEvents = events.Count(e => e.Level.Equals("WARNING", StringComparison.OrdinalIgnoreCase)),
                        InstallEvents = events.Count(e => e.EventType.Equals("install", StringComparison.OrdinalIgnoreCase)),
                        AvgInstallDuration = events.Where(e => e.EventType.Equals("install", StringComparison.OrdinalIgnoreCase) && e.Duration.HasValue).Any() ?
                                                        events.Where(e => e.EventType.Equals("install", StringComparison.OrdinalIgnoreCase) && e.Duration.HasValue)
                                                              .Average(e => e.Duration!.Value.TotalSeconds) : 0,
                        MostCommonErrors = events.Where(e => !string.IsNullOrEmpty(e.Error))
                                                      .GroupBy(e => e.Error)
                                                      .OrderByDescending(g => g.Count())
                                                      .Take(5)
                                                      .ToDictionary(g => g.Key, g => g.Count())
                    };

                    // Package-specific analytics
                    var packageEvents = events.Where(e => !string.IsNullOrEmpty(e.Package)).ToList();
                    if (packageEvents.Any())
                    {
                        var packageAnalyticsDict = packageEvents
                            .GroupBy(e => e.Package)
                            .OrderByDescending(g => g.Count())
                            .Take(10)
                            .ToDictionary(g => g.Key, g => new PackageAnalytics
                            {
                                TotalEvents = g.Count(),
                                SuccessEvents = g.Count(e => e.Status.Equals("completed", StringComparison.OrdinalIgnoreCase)),
                                ErrorEvents = g.Count(e => e.Status.Equals("failed", StringComparison.OrdinalIgnoreCase)),
                                AvgDuration = g.Where(e => e.Duration.HasValue).Any() ? 
                                             g.Where(e => e.Duration.HasValue).Average(e => e.Duration!.Value.TotalSeconds) : 0
                            });
                        
                        analytics["package_analytics"] = packageAnalyticsDict;
                    }
                }

                _logger.LogDebug("Generated enhanced analytics with {AnalyticsCount} categories", analytics.Count);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error generating enhanced analytics");
                analytics["error"] = "Failed to generate analytics";
            }

            return analytics;
        }

        /// <summary>
        /// Generate performance recommendations based on analytics
        /// </summary>
        private List<string> GeneratePerformanceRecommendations(Dictionary<string, object> analytics)
        {
            var recommendations = new List<string>();

            try
            {
                // Check session performance
                if (analytics.TryGetValue("performance", out var perfObj) && perfObj is PerformanceAnalytics perfData)
                {
                    if (perfData.SuccessRate < 80)
                    {
                        recommendations.Add($"Session success rate is {perfData.SuccessRate:F1}% - consider investigating common failure patterns");
                    }
                    
                    if (perfData.SuccessRate < 50)
                    {
                        recommendations.Add("Critical: Session success rate is below 50% - immediate attention required");
                    }

                    if (perfData.AvgSessionDuration > 1800) // 30 minutes
                    {
                        recommendations.Add($"Average session duration is {perfData.AvgSessionDuration/60:F1} minutes - consider optimizing package installation order");
                    }
                }

                // Check blocking applications
                if (analytics.TryGetValue("blocking_applications", out var blockingObj))
                {
                    recommendations.Add("Blocking applications detected - consider scheduling installations during maintenance windows");
                }

                // Check performance trends
                if (analytics.TryGetValue("performance_trends", out var trendsObj) && trendsObj is PerformanceTrends trendsData)
                {
                    if (trendsData.RecentAvgDuration > trendsData.HistoricalAvgDuration * 1.5)
                    {
                        recommendations.Add("Recent sessions are taking significantly longer than historical average - investigate system performance");
                    }
                }

                // Check error patterns
                if (analytics.TryGetValue("events", out var eventsObj) && eventsObj is EventAnalytics eventsData)
                {
                    var errorRate = eventsData.TotalEvents > 0 ? (double)eventsData.ErrorEvents / eventsData.TotalEvents * 100 : 0;
                    if (errorRate > 20)
                    {
                        recommendations.Add($"High error rate detected ({errorRate:F1}%) - review error patterns and system health");
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error generating performance recommendations");
                recommendations.Add("Unable to generate performance recommendations due to analysis error");
            }

            return recommendations;
        }

        /// <summary>
        /// Determines if a warning message represents an expected/non-actionable condition
        /// for PACKAGE-LEVEL warnings only. This does NOT apply to operational warnings.
        /// </summary>
        private static bool IsExpectedWarning(string message)
        {
            if (string.IsNullOrEmpty(message)) return false;
            
            // Filter out warnings that are expected for package operations
            // These are normal, expected conditions - not problems
            var expectedWarnings = new[]
            {
                // Architecture mismatch warnings - expected on ARM64 systems with x64 packages
                "Architecture mismatch, skipping",
                "architecture mismatch",
                // Version downgrade prevention - expected behavior, not a problem
                "Refusing downgrade; local version newer",
                "refusing downgrade"
            };
            
            return expectedWarnings.Any(warning =>
                message.Contains(warning, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>
        /// Collects catalog names from manifest files (mirrors Mac/Munki approach).
        /// Reads the catalogs: section from the user's manifest hierarchy.
        /// Falls back to DefaultCatalog from config.yaml if no catalogs found in manifests.
        /// </summary>
        private void CollectCatalogsFromManifests(CimianInfo cimianInfo)
        {
            try
            {
                const string MANIFESTS_PATH = @"C:\ProgramData\ManagedInstalls\manifests";

                if (!Directory.Exists(MANIFESTS_PATH))
                {
                    _logger.LogDebug("Manifests directory not found, skipping catalog collection");
                    return;
                }

                var catalogNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var managedPackages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var processedManifests = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                var userManifest = GetUserSpecificManifest(MANIFESTS_PATH);
                if (!string.IsNullOrEmpty(userManifest))
                {
                    ParseManifestRecursively(Path.Combine(MANIFESTS_PATH, userManifest), MANIFESTS_PATH, managedPackages, processedManifests, catalogNames);
                }
                else
                {
                    var rootManifests = new[] { "Assigned.yaml", "CoreManifest.yaml" };
                    foreach (var manifest in rootManifests)
                    {
                        var manifestPath = Path.Combine(MANIFESTS_PATH, manifest);
                        if (File.Exists(manifestPath))
                        {
                            ParseManifestRecursively(manifestPath, MANIFESTS_PATH, managedPackages, processedManifests, catalogNames);
                        }
                    }
                }

                // Also discover catalogs from the catalogs directory (Mac approach: directory listing)
                const string CATALOGS_PATH = @"C:\ProgramData\ManagedInstalls\catalogs";
                if (Directory.Exists(CATALOGS_PATH))
                {
                    foreach (var catalogFile in Directory.GetFiles(CATALOGS_PATH, "*.yaml"))
                    {
                        var catalogName = Path.GetFileNameWithoutExtension(catalogFile);
                        if (!string.IsNullOrEmpty(catalogName) && !catalogName.StartsWith("."))
                        {
                            catalogNames.Add(catalogName);
                        }
                    }
                }

                if (catalogNames.Any())
                {
                    cimianInfo.Catalogs = catalogNames.OrderBy(c => c).ToList();
                    _logger.LogInformation("Collected {Count} catalogs: {Catalogs}", cimianInfo.Catalogs.Count, string.Join(", ", cimianInfo.Catalogs));
                }
                else
                {
                    // Fallback: use DefaultCatalog from config if available
                    var defaultCatalog = GetCimianConfigValue("DefaultCatalog");
                    if (!string.IsNullOrEmpty(defaultCatalog))
                    {
                        cimianInfo.Catalogs = new List<string> { defaultCatalog };
                        _logger.LogDebug("Using DefaultCatalog from config: {Catalog}", defaultCatalog);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error collecting catalogs from manifests");
            }
        }

        /// <summary>
        /// Reads catalog YAML files to extract category and developer metadata per package,
        /// then enriches CimianItem objects. Mirrors Mac/Munki's collectCatalogMetadata +
        /// enrichInstallsWithCatalogData approach.
        /// </summary>
        private void EnrichItemsWithCatalogMetadata(InstallsData data)
        {
            if (data.Cimian?.Items == null || data.Cimian.Items.Count == 0)
                return;

            try
            {
                const string CATALOGS_PATH = @"C:\ProgramData\ManagedInstalls\catalogs";
                if (!Directory.Exists(CATALOGS_PATH))
                {
                    _logger.LogDebug("Catalogs directory not found, skipping category enrichment");
                    return;
                }

                // Build metadata map: package name -> (category, developer)
                var metadata = new Dictionary<string, (string category, string developer)>(StringComparer.OrdinalIgnoreCase);

                foreach (var catalogFile in Directory.GetFiles(CATALOGS_PATH, "*.yaml"))
                {
                    try
                    {
                        var yamlContent = File.ReadAllText(catalogFile);
                        if (string.IsNullOrWhiteSpace(yamlContent))
                            continue;

                        // Cimian catalog YAML files contain an array of pkgsinfo entries.
                        // Each entry has fields like name, category, developer, version, etc.
                        // Parse with simple line-based YAML approach (same as manifest parsing).
                        ParseCatalogForMetadata(yamlContent, metadata);

                        _logger.LogDebug("Parsed catalog {CatalogFile} for metadata, total entries: {Count}",
                            Path.GetFileName(catalogFile), metadata.Count);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning("Failed to parse catalog file {CatalogFile}: {Error}", catalogFile, ex.Message);
                    }
                }

                if (metadata.Count == 0)
                {
                    _logger.LogDebug("No category/developer metadata found in catalog files");
                    return;
                }

                // Enrich items with catalog metadata
                int enrichedCount = 0;
                foreach (var item in data.Cimian.Items)
                {
                    var itemName = item.ItemName ?? item.DisplayName ?? item.Id;
                    if (string.IsNullOrEmpty(itemName))
                        continue;

                    if (metadata.TryGetValue(itemName, out var meta))
                    {
                        if (string.IsNullOrEmpty(item.Category) && !string.IsNullOrEmpty(meta.category))
                        {
                            item.Category = meta.category;
                        }
                        if (string.IsNullOrEmpty(item.Developer) && !string.IsNullOrEmpty(meta.developer))
                        {
                            item.Developer = meta.developer;
                        }
                        enrichedCount++;
                    }
                }

                _logger.LogInformation("Enriched {Count}/{Total} items with catalog metadata (category/developer)",
                    enrichedCount, data.Cimian.Items.Count);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error enriching items with catalog metadata");
            }
        }

        /// <summary>
        /// Parses a Cimian catalog YAML file to extract package name, category, and developer.
        /// Catalog files are YAML arrays of pkgsinfo dicts, each with fields like:
        ///   - name: PackageName
        ///     category: Management
        ///     developer: IT Department
        ///     version: 1.0.0
        /// </summary>
        private void ParseCatalogForMetadata(string yamlContent, Dictionary<string, (string category, string developer)> metadata)
        {
            var lines = yamlContent.Split('\n');
            string? currentName = null;
            string currentCategory = "";
            string currentDeveloper = "";

            foreach (var line in lines)
            {
                var trimmed = line.Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith("#"))
                    continue;

                // Detect start of a new item entry (YAML list item or top-level key)
                if (trimmed.StartsWith("- name:") || trimmed.StartsWith("- Name:"))
                {
                    // Save previous entry
                    if (!string.IsNullOrEmpty(currentName))
                    {
                        metadata[currentName] = (currentCategory, currentDeveloper);
                    }
                    currentName = trimmed.Substring(trimmed.IndexOf(':') + 1).Trim().Trim('"', '\'');
                    currentCategory = "";
                    currentDeveloper = "";
                    continue;
                }

                // Standalone name field (non-list style)
                if ((trimmed.StartsWith("name:") || trimmed.StartsWith("Name:")) && !trimmed.StartsWith("- "))
                {
                    if (!string.IsNullOrEmpty(currentName))
                    {
                        metadata[currentName] = (currentCategory, currentDeveloper);
                    }
                    currentName = trimmed.Substring(trimmed.IndexOf(':') + 1).Trim().Trim('"', '\'');
                    currentCategory = "";
                    currentDeveloper = "";
                    continue;
                }

                // Category field
                if (trimmed.StartsWith("category:", StringComparison.OrdinalIgnoreCase))
                {
                    currentCategory = trimmed.Substring(trimmed.IndexOf(':') + 1).Trim().Trim('"', '\'');
                    continue;
                }

                // Developer field
                if (trimmed.StartsWith("developer:", StringComparison.OrdinalIgnoreCase))
                {
                    currentDeveloper = trimmed.Substring(trimmed.IndexOf(':') + 1).Trim().Trim('"', '\'');
                    continue;
                }
            }

            // Save last entry
            if (!string.IsNullOrEmpty(currentName))
            {
                metadata[currentName] = (currentCategory, currentDeveloper);
            }
        }

        /// <summary>
        /// Helper to read a specific value from Cimian's config.yaml
        /// </summary>
        private string? GetCimianConfigValue(string key)
        {
            try
            {
                var configPath = @"C:\ProgramData\ManagedInstalls\config.yaml";
                if (!File.Exists(configPath)) return null;

                var config = ReadCimianConfigurationFile(configPath);
                if (config != null && config.TryGetValue(key, out var value))
                {
                    return value?.ToString();
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Error reading Cimian config key: {Key}", key);
            }
            return null;
        }

        /// <summary>
        /// Dynamically parses Cimian manifest files to get currently managed packages
        /// Follows the manifest hierarchy to collect all managed_installs entries
        /// </summary>
        private HashSet<string> GetActivelyManagedPackagesFromManifests()
        {
            var managedPackages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var processedManifests = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            
            try
            {
                const string MANIFESTS_PATH = @"C:\ProgramData\ManagedInstalls\manifests";
                
                if (!Directory.Exists(MANIFESTS_PATH))
                {
                    _logger.LogWarning("Manifests directory not found: {Path}", MANIFESTS_PATH);
                    return managedPackages;
                }

                // Start with the user's specific manifest and follow the inclusion chain
                var userManifest = GetUserSpecificManifest(MANIFESTS_PATH);
                if (!string.IsNullOrEmpty(userManifest))
                {
                    _logger.LogInformation("Starting manifest parsing from user manifest: {UserManifest}", userManifest);
                    ParseManifestRecursively(Path.Combine(MANIFESTS_PATH, userManifest), MANIFESTS_PATH, managedPackages, processedManifests);
                }
                else
                {
                    _logger.LogWarning("Could not determine user-specific manifest, falling back to root manifests");
                    // Fallback: Parse common root manifests
                    var rootManifests = new[] { "Assigned.yaml", "CoreManifest.yaml" };
                    foreach (var manifest in rootManifests)
                    {
                        var manifestPath = Path.Combine(MANIFESTS_PATH, manifest);
                        if (File.Exists(manifestPath))
                        {
                            ParseManifestRecursively(manifestPath, MANIFESTS_PATH, managedPackages, processedManifests);
                        }
                    }
                }

                _logger.LogInformation("Parsed manifests to find {PackageCount} actively managed packages: {Packages}", 
                    managedPackages.Count, string.Join(", ", managedPackages.OrderBy(p => p)));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error parsing Cimian manifests dynamically");
            }

            return managedPackages;
        }

        /// <summary>
        /// Gets the Cimian ClientIdentifier from the configuration file
        /// </summary>
        private string? GetCimianClientIdentifier()
        {
            try
            {
                var standardConfigPath = @"C:\ProgramData\ManagedInstalls\config.yaml";
                var cimianConfig = ReadCimianConfigurationFile(standardConfigPath);
                
                if (cimianConfig != null && cimianConfig.ContainsKey("ClientIdentifier"))
                {
                    return cimianConfig["ClientIdentifier"]?.ToString();
                }
                
                _logger.LogWarning("Could not find ClientIdentifier in Cimian configuration");
                return null;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error reading Cimian ClientIdentifier");
                return null;
            }
        }

        /// <summary>
        /// Gets the most specific manifest file for the current user/machine
        /// </summary>
        private string GetUserSpecificManifest(string manifestsPath)
        {
            try
            {
                // First try to determine the manifest path from Cimian's ClientIdentifier
                var clientIdentifier = GetCimianClientIdentifier();
                if (!string.IsNullOrEmpty(clientIdentifier))
                {
                    _logger.LogDebug("Using Cimian ClientIdentifier for manifest discovery: {ClientIdentifier}", clientIdentifier);
                    
                    // Convert ClientIdentifier path to Windows path separators
                    var manifestPath = clientIdentifier.Replace('/', '\\') + ".yaml";
                    var fullManifestPath = Path.Combine(manifestsPath, manifestPath);
                    
                    if (File.Exists(fullManifestPath))
                    {
                        _logger.LogInformation("Found manifest using ClientIdentifier: {ManifestPath}", manifestPath);
                        return manifestPath;
                    }
                    else
                    {
                        _logger.LogWarning("Manifest not found at ClientIdentifier path: {FullPath}", fullManifestPath);
                    }
                }
                
                // Fallback: Dynamic discovery by recursively searching all manifests
                _logger.LogInformation("ClientIdentifier not available, performing dynamic manifest discovery");
                
                var currentUser = Environment.UserName;
                var computerName = Environment.MachineName;
                
                // Recursively search all manifest directories for user or machine-specific files
                var allManifestFiles = Directory.GetFiles(manifestsPath, "*.yaml", SearchOption.AllDirectories)
                    .Where(f => !Path.GetFileName(f).StartsWith(".")) // Skip hidden files
                    .OrderBy(f => f.Length) // Prefer more specific (longer) paths
                    .ToArray();
                
                // First priority: Look for user-specific manifests
                var userManifests = allManifestFiles
                    .Where(f => Path.GetFileNameWithoutExtension(f).Equals(currentUser, StringComparison.OrdinalIgnoreCase) ||
                               Path.GetFileNameWithoutExtension(f).Equals($"{char.ToUpper(currentUser[0])}{currentUser.Substring(1)}", StringComparison.OrdinalIgnoreCase))
                    .ToArray();
                
                if (userManifests.Any())
                {
                    var userManifest = userManifests.First();
                    var relativePath = Path.GetRelativePath(manifestsPath, userManifest).Replace('/', '\\');
                    _logger.LogInformation("Found user-specific manifest: {UserManifest}", relativePath);
                    return relativePath;
                }
                
                // Second priority: Look for machine-specific manifests
                var machineManifests = allManifestFiles
                    .Where(f => Path.GetFileNameWithoutExtension(f).Equals(computerName, StringComparison.OrdinalIgnoreCase))
                    .ToArray();
                
                if (machineManifests.Any())
                {
                    var machineManifest = machineManifests.First();
                    var relativePath = Path.GetRelativePath(manifestsPath, machineManifest).Replace('/', '\\');
                    _logger.LogInformation("Found machine-specific manifest: {MachineManifest}", relativePath);
                    return relativePath;
                }
                
                // Third priority: Look for any manifest file (use first available)
                if (allManifestFiles.Any())
                {
                    var anyManifest = allManifestFiles.First();
                    var relativePath = Path.GetRelativePath(manifestsPath, anyManifest).Replace('/', '\\');
                    _logger.LogInformation("Using fallback manifest: {FallbackManifest}", relativePath);
                    return relativePath;
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error determining user-specific manifest");
            }

            return "";
        }

        /// <summary>
        /// Recursively parses a manifest file and its included manifests
        /// </summary>
        private void ParseManifestRecursively(string manifestPath, string manifestsBasePath, HashSet<string> managedPackages, HashSet<string> processedManifests, HashSet<string>? catalogNames = null)
        {
            try
            {
                // Prevent infinite loops
                var normalizedPath = Path.GetFullPath(manifestPath).ToLowerInvariant();
                if (processedManifests.Contains(normalizedPath))
                {
                    return;
                }
                processedManifests.Add(normalizedPath);

                if (!File.Exists(manifestPath))
                {
                    _logger.LogDebug("Manifest file not found: {ManifestPath}", manifestPath);
                    return;
                }

                _logger.LogDebug("Parsing manifest: {ManifestPath}", manifestPath);
                var yamlContent = File.ReadAllText(manifestPath);

                if (string.IsNullOrWhiteSpace(yamlContent))
                {
                    return;
                }

                // Parse YAML content - look for managed_installs, included_manifests, and catalogs sections
                var lines = yamlContent.Split('\n', StringSplitOptions.RemoveEmptyEntries);
                bool inManagedInstalls = false;
                bool inIncludedManifests = false;
                bool inCatalogs = false;

                _logger.LogDebug("Parsing {LineCount} lines from {ManifestPath}", lines.Length, Path.GetFileName(manifestPath));

                foreach (var line in lines)
                {
                    var trimmedLine = line.Trim();

                    if (string.IsNullOrEmpty(trimmedLine) || trimmedLine.StartsWith("#"))
                        continue;

                    // Check for section headers
                    if (trimmedLine.StartsWith("managed_installs:", StringComparison.OrdinalIgnoreCase))
                    {
                        inManagedInstalls = true;
                        inIncludedManifests = false;
                        inCatalogs = false;
                        _logger.LogDebug("Entered managed_installs section in {ManifestPath}", Path.GetFileName(manifestPath));
                        continue;
                    }
                    else if (trimmedLine.StartsWith("included_manifests:", StringComparison.OrdinalIgnoreCase))
                    {
                        inManagedInstalls = false;
                        inIncludedManifests = true;
                        inCatalogs = false;
                        _logger.LogDebug("Entered included_manifests section in {ManifestPath}", Path.GetFileName(manifestPath));
                        continue;
                    }
                    else if (trimmedLine.StartsWith("catalogs:", StringComparison.OrdinalIgnoreCase))
                    {
                        inManagedInstalls = false;
                        inIncludedManifests = false;
                        inCatalogs = true;
                        _logger.LogDebug("Entered catalogs section in {ManifestPath}", Path.GetFileName(manifestPath));
                        continue;
                    }
                    else if (trimmedLine.EndsWith(":") && !trimmedLine.StartsWith("-"))
                    {
                        // New section started
                        inManagedInstalls = false;
                        inIncludedManifests = false;
                        inCatalogs = false;
                        continue;
                    }

                    // Parse list items (lines starting with -)
                    if (trimmedLine.StartsWith("- "))
                    {
                        var itemValue = trimmedLine.Substring(2).Trim();

                        if (inManagedInstalls && !string.IsNullOrEmpty(itemValue))
                        {
                            managedPackages.Add(itemValue);
                            _logger.LogInformation("Found managed package: {Package} in {Manifest}", itemValue, Path.GetFileName(manifestPath));
                        }
                        else if (inIncludedManifests && !string.IsNullOrEmpty(itemValue))
                        {
                            // Recursively parse included manifest
                            string includedManifestPath;
                            if (itemValue.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase))
                            {
                                // Already has .yaml extension
                                includedManifestPath = Path.Combine(manifestsBasePath, itemValue);
                            }
                            else
                            {
                                // Add .yaml extension
                                includedManifestPath = Path.Combine(manifestsBasePath, itemValue + ".yaml");
                            }

                            _logger.LogInformation("Following included manifest: {IncludedManifest} -> {IncludedPath}", itemValue, includedManifestPath);
                            ParseManifestRecursively(includedManifestPath, manifestsBasePath, managedPackages, processedManifests, catalogNames);
                        }
                        else if (inCatalogs && catalogNames != null && !string.IsNullOrEmpty(itemValue))
                        {
                            catalogNames.Add(itemValue);
                            _logger.LogDebug("Found catalog: {Catalog} in {Manifest}", itemValue, Path.GetFileName(manifestPath));
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error parsing manifest file: {ManifestPath}", manifestPath);
            }
        }

        /// <summary>
        /// Execute managedsoftwareupdate.exe --version to get the full version string
        /// Falls back to version transformation if command execution fails
        /// </summary>
        private sealed record BoundedRun(int ExitCode, string Output, string Error);

        /// <summary>
        /// Run a child process and give up on it after <paramref name="timeout"/>.
        /// Returns null when it had to be abandoned.
        /// </summary>
        /// <remarks>
        /// The obvious shape for this is wrong, and it was wrong here:
        ///
        ///     var output = await process.StandardOutput.ReadToEndAsync();
        ///     var completed = await Task.Run(() => process.WaitForExit(5000));
        ///
        /// ReadToEndAsync completes when the pipe closes, and the pipe closes when
        /// the child exits. So a child that never exits parks on the first line
        /// forever and the WaitForExit below it — the part carrying the timeout —
        /// is never reached. The timeout reads as present while being unreachable.
        ///
        /// That cost real downtime. This runs from Cimian's postflight, and one of
        /// its callers is schtasks.exe: on a workstation whose Task Scheduler had
        /// degraded, schtasks stopped returning, this method never came back, the
        /// postflight never finished, and Cimian's single-instance mutex was never
        /// released. Every later hourly run exited with "another instance is
        /// running", so the machine silently stopped installing anything while
        /// reporting no errors at all.
        ///
        /// The ordering here is what makes the bound real: start both reads first so
        /// the child can never block on a full pipe, then wait on exit with a
        /// cancellation token, and only await the reads once the child is gone.
        /// </remarks>
        private async Task<BoundedRun?> RunBoundedAsync(ProcessStartInfo processInfo, TimeSpan timeout, string label)
        {
            try
            {
                using var process = new Process { StartInfo = processInfo };
                process.Start();

                var stdout = process.StandardOutput.ReadToEndAsync();
                var stderr = process.StandardError.ReadToEndAsync();

                using var cts = new System.Threading.CancellationTokenSource(timeout);

                try
                {
                    await process.WaitForExitAsync(cts.Token);
                }
                catch (OperationCanceledException)
                {
                    try { process.Kill(entireProcessTree: true); } catch { }

                    // Deliberately a warning, not debug. The previous version logged
                    // this at debug and the symptom — a machine that quietly stops
                    // updating — took a long time to trace back to here.
                    _logger.LogWarning("{Label} did not return within {Seconds:N0}s; abandoning it", label, timeout.TotalSeconds);
                    return null;
                }

                return new BoundedRun(process.ExitCode, await stdout, await stderr);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Error running {Label}: {Error}", label, ex.Message);
                return null;
            }
        }

        private async Task<string?> ExecuteManagedsoftwareupdateVersionAsync(string executablePath)
        {
            var processInfo = new ProcessStartInfo
            {
                FileName = executablePath,
                Arguments = "--version",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            var run = await RunBoundedAsync(processInfo, TimeSpan.FromSeconds(5), "managedsoftwareupdate.exe --version");
            if (run == null)
                return null;

            if (run.ExitCode == 0)
            {
                var version = run.Output.Trim();
                if (!string.IsNullOrEmpty(version))
                {
                    _logger.LogDebug("Successfully retrieved version from managedsoftwareupdate.exe: {Version}", version);
                    return version;
                }
            }
            else
            {
                _logger.LogDebug("managedsoftwareupdate.exe --version failed with exit code {ExitCode}: {Error}", run.ExitCode, run.Error.Trim());
            }

            return null;
        }

        /// <summary>
        /// Check for Cimian scheduled tasks by looking in the task scheduler registry
        /// </summary>
        private async Task CheckCimianScheduledTasks(CimianInfo cimianInfo)
        {
            try
            {
                _logger.LogDebug("Checking for Cimian scheduled tasks");

                // First try schtasks approach
                await TryScheduledTasksCommand(cimianInfo);
                
                // Also try registry approach as fallback
                await TryScheduledTasksRegistry(cimianInfo);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Error checking Cimian scheduled tasks: {Error}", ex.Message);
            }
        }

        private async Task TryScheduledTasksCommand(CimianInfo cimianInfo)
        {
            var processInfo = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = "/query /tn \"Cimian Managed Software Update Hourly\" /fo list",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            // schtasks is an RPC client of the Task Scheduler service, and that
            // service is exactly what stops answering on an affected machine, so this
            // call is the one most likely to hang. TryScheduledTasksRegistry runs
            // after it and reads the same information out of TaskCache without the
            // service, so abandoning this costs nothing.
            var run = await RunBoundedAsync(processInfo, TimeSpan.FromSeconds(5), "schtasks /query for the Cimian hourly task");
            if (run == null)
                return;

            if (run.ExitCode == 0 && !string.IsNullOrEmpty(run.Output))
            {
                var lines = run.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
                string? status = null;

                foreach (var line in lines)
                {
                    var trimmedLine = line.Trim();
                    if (trimmedLine.StartsWith("Status:", StringComparison.OrdinalIgnoreCase))
                    {
                        status = trimmedLine.Substring(7).Trim();
                        break;
                    }
                }

                if (!string.IsNullOrEmpty(status))
                {
                    cimianInfo.Services.Add($"CimianHourlyRunTask: {status.ToUpperInvariant()}");
                    _logger.LogDebug("Found Cimian scheduled task with status: {Status}", status);
                }
            }
            else
            {
                _logger.LogDebug("schtasks query for specific task failed with exit code {ExitCode}", run.ExitCode);
            }
        }

        private Task TryScheduledTasksRegistry(CimianInfo cimianInfo)
        {
            try
            {
                // Check if Cimian task is registered in the task scheduler registry
                var taskPaths = new[]
                {
                    @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Cimian Managed Software Update Hourly",
                    @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows\Cimian Managed Software Update Hourly"
                };

                foreach (var taskPath in taskPaths)
                {
                    try
                    {
                        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(taskPath);
                        if (key != null)
                        {
                            // Task exists in registry
                            cimianInfo.Services.Add("CimianHourlyRunTask: REGISTERED");
                            _logger.LogDebug("Found Cimian scheduled task in registry: {Path}", taskPath);
                            return Task.CompletedTask;
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug("Could not check registry path {Path}: {Error}", taskPath, ex.Message);
                    }
                }

                _logger.LogDebug("Cimian scheduled task not found in registry");
                return Task.CompletedTask;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Error checking scheduled task via registry: {Error}", ex.Message);
                return Task.CompletedTask;
            }
        }

        private void ProcessRunLog(InstallsData data)
        {
            try
            {
                var logPath = @"C:\ProgramData\ManagedInstalls\reports\run.log";
                if (File.Exists(logPath))
                {
                    // Read the log file
                    // Use FileShare.ReadWrite to avoid locking issues if Cimian is running
                    using (var fileStream = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    using (var streamReader = new StreamReader(fileStream))
                    {
                        data.RunLog = streamReader.ReadToEnd();
                    }
                    _logger.LogInformation("Loaded Cimian run log ({Length} chars)", data.RunLog?.Length ?? 0);
                }
                else
                {
                    _logger.LogDebug("Cimian run log not found at {Path}", logPath);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to read Cimian run log");
            }
        }
    }
}
