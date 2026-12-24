#nullable enable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using ReportMate.WindowsClient.Models.Modules;

namespace ReportMate.WindowsClient.Services.Modules
{
    /// <summary>
    /// System module processor - Operating system information
    /// </summary>
    public class SystemModuleProcessor : BaseModuleProcessor<SystemData>
    {
        private readonly ILogger<SystemModuleProcessor> _logger;

        public override string ModuleId => "system";

        public SystemModuleProcessor(ILogger<SystemModuleProcessor> logger)
        {
            _logger = logger;
        }

        public override async Task<SystemData> ProcessModuleAsync(
            Dictionary<string, List<Dictionary<string, object>>> osqueryResults, 
            string deviceId)
        {
            _logger.LogDebug("Processing System module for device {DeviceId}", deviceId);

            var data = new SystemData
            {
                ModuleId = ModuleId,
                DeviceId = deviceId,
                CollectedAt = DateTime.UtcNow
            };

            // Process operating system info
            if (osqueryResults.TryGetValue("os_version", out var osVersion) && osVersion.Count > 0)
            {
                var os = osVersion[0];
                var osName = GetStringValue(os, "name");
                
                // Clean up OS name - extract just Windows version (Windows 10, Windows 11, etc.)
                if (!string.IsNullOrEmpty(osName))
                {
                    // Extract Windows version from full name like "Microsoft Windows 11 Enterprise" -> "Windows 11"
                    if (osName.Contains("Windows"))
                    {
                        var match = System.Text.RegularExpressions.Regex.Match(osName, @"Windows\s+(\d+)");
                        if (match.Success)
                        {
                            data.OperatingSystem.Name = $"Windows {match.Groups[1].Value}";
                        }
                        else
                        {
                            // Fallback - try to clean up common patterns
                            var parts = osName.Replace("Microsoft ", "").Split(' ');
                            if (parts.Length >= 2)
                            {
                                data.OperatingSystem.Name = $"{parts[0]} {parts[1]}";
                            }
                            else
                            {
                                data.OperatingSystem.Name = parts[0];
                            }
                        }
                    }
                    else
                    {
                        data.OperatingSystem.Name = osName;
                    }
                }
                
                // Clean up version string - remove redundant build information
                var version = GetStringValue(os, "version");
                if (!string.IsNullOrEmpty(version))
                {
                    // Remove "(Build XXXXX)" pattern if present
                    var buildPattern = System.Text.RegularExpressions.Regex.Match(version, @"\s*\(Build\s+\d+\)");
                    if (buildPattern.Success)
                    {
                        data.OperatingSystem.Version = version.Replace(buildPattern.Value, "").Trim();
                    }
                    else
                    {
                        data.OperatingSystem.Version = version;
                    }
                }
                
                data.OperatingSystem.Build = GetStringValue(os, "build");
                data.OperatingSystem.Architecture = GetStringValue(os, "arch");
                data.OperatingSystem.Major = GetIntValue(os, "major");
                data.OperatingSystem.Minor = GetIntValue(os, "minor");
                data.OperatingSystem.Patch = GetIntValue(os, "patch");

                // Process install date if available
                var installDateStr = GetStringValue(os, "install_date");
                if (!string.IsNullOrEmpty(installDateStr) && long.TryParse(installDateStr, out var installDateUnix))
                {
                    data.OperatingSystem.InstallDate = InstallDateFromUnix(installDateUnix);
                }
            }

            // Process in-place upgrade markers
            if (osqueryResults.TryGetValue("source_os_markers", out var sourceOsMarkers))
            {
                ProcessSourceOsMarkers(data, sourceOsMarkers);
            }

            // Process display version from registry
            if (osqueryResults.TryGetValue("display_version", out var displayVersion))
            {
                foreach (var entry in displayVersion)
                {
                    var name = GetStringValue(entry, "name");
                    var regData = GetStringValue(entry, "data");
                    
                    if (name == "DisplayVersion" && !string.IsNullOrEmpty(regData))
                    {
                        data.OperatingSystem.DisplayVersion = regData;
                        break;
                    }
                    else if (name == "ReleaseId" && !string.IsNullOrEmpty(regData) && string.IsNullOrEmpty(data.OperatingSystem.DisplayVersion))
                    {
                        data.OperatingSystem.DisplayVersion = regData;
                    }
                }
            }

            // Process OS edition from registry
            if (osqueryResults.TryGetValue("os_edition", out var osEdition))
            {
                foreach (var entry in osEdition)
                {
                    var name = GetStringValue(entry, "name");
                    var regData = GetStringValue(entry, "data");
                    
                    if (name == "EditionID" && !string.IsNullOrEmpty(regData))
                    {
                        data.OperatingSystem.Edition = regData;
                        break;
                    }
                    else if (name == "ProductName" && !string.IsNullOrEmpty(regData) && string.IsNullOrEmpty(data.OperatingSystem.Edition))
                    {
                        data.OperatingSystem.Edition = regData;
                    }
                }
            }

            // Process locale and timezone info
            if (osqueryResults.TryGetValue("locale_info", out var localeInfo))
            {
                foreach (var entry in localeInfo)
                {
                    var name = GetStringValue(entry, "name");
                    var regData = GetStringValue(entry, "data");
                    
                    if (name == "TimeZoneKeyName" && !string.IsNullOrEmpty(regData))
                    {
                        data.OperatingSystem.TimeZone = regData;
                    }
                    else if (name == "LocaleName" && !string.IsNullOrEmpty(regData))
                    {
                        // This should give us the proper locale format like "en-CA"
                        data.OperatingSystem.Locale = regData;
                    }
                    else if (name == "sLanguage" && !string.IsNullOrEmpty(regData) && string.IsNullOrEmpty(data.OperatingSystem.Locale))
                    {
                        // Fallback to language code if LocaleName is not available
                        data.OperatingSystem.Locale = regData;
                    }
                    else if (name == "Default" && !string.IsNullOrEmpty(regData) && string.IsNullOrEmpty(data.OperatingSystem.Locale))
                    {
                        // Final fallback to LCID if nothing else is available
                        data.OperatingSystem.Locale = regData;
                    }
                }
            }

            // Process keyboard layouts - only get user preloaded layouts (not all system layouts)
            _logger.LogDebug("Processing keyboard layouts from osquery results");
            if (osqueryResults.TryGetValue("keyboard_layouts", out var keyboardLayouts) && keyboardLayouts.Any())
            {
                _logger.LogDebug("Found {Count} keyboard layout entries from osquery", keyboardLayouts.Count);
                foreach (var entry in keyboardLayouts)
                {
                    var name = GetStringValue(entry, "name");
                    var regData = GetStringValue(entry, "data");
                    var path = GetStringValue(entry, "path");
                    
                    _logger.LogDebug("Keyboard layout entry: name='{Name}', data='{Data}', path='{Path}'", name, regData, path);
                    
                    // Process preload entries (user's installed layouts) - registry names are like "1", "2", etc.
                    // The actual path would be something like "HKEY_USERS\S-1-...\Keyboard Layout\Preload\1"
                    if (!string.IsNullOrEmpty(regData) && regData.Length == 8)
                    {
                        var layoutName = MapKeyboardLayoutId(regData);
                        _logger.LogDebug("Mapped keyboard layout '{LayoutId}' to '{LayoutName}'", regData, layoutName);
                        if (!data.OperatingSystem.KeyboardLayouts.Contains(layoutName))
                        {
                            data.OperatingSystem.KeyboardLayouts.Add(layoutName);
                            _logger.LogDebug("Added keyboard layout: {LayoutName}", layoutName);
                        }
                    }
                    else
                    {
                        _logger.LogDebug("Skipping keyboard layout entry: data is null or wrong length={DataLength}", regData?.Length);
                    }
                }
                
                _logger.LogDebug("Total keyboard layouts after processing: {Count}", data.OperatingSystem.KeyboardLayouts.Count);
            }
            else
            {
                // Fallback: Use .NET Registry to get keyboard layouts when osquery queries fail
                _logger.LogDebug("No keyboard layouts from osquery, using .NET registry fallback");
                try
                {
                    var keyboardLayoutIds = GetKeyboardLayoutsViaPowerShell();
                    _logger.LogDebug("Found {Count} keyboard layouts via .NET registry", keyboardLayoutIds.Count);
                    foreach (var layoutId in keyboardLayoutIds)
                    {
                        var layoutName = MapKeyboardLayoutId(layoutId);
                        if (!data.OperatingSystem.KeyboardLayouts.Contains(layoutName))
                        {
                            data.OperatingSystem.KeyboardLayouts.Add(layoutName);
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to get keyboard layouts via .NET registry fallback");
                }
            }

            // Process active keyboard layout
            if (osqueryResults.TryGetValue("active_keyboard_layout", out var activeLayout) && activeLayout.Any())
            {
                foreach (var entry in activeLayout)
                {
                    var name = GetStringValue(entry, "name");
                    var regData = GetStringValue(entry, "data");
                    
                    if (name == "Layout Hotkey" && !string.IsNullOrEmpty(regData))
                    {
                        // The hotkey value corresponds to the index in the preloaded layouts
                        if (int.TryParse(regData, out var layoutIndex) && layoutIndex > 0 && layoutIndex <= data.OperatingSystem.KeyboardLayouts.Count)
                        {
                            // Index is 1-based, so subtract 1 for 0-based array access
                            data.OperatingSystem.ActiveKeyboardLayout = data.OperatingSystem.KeyboardLayouts[layoutIndex - 1];
                        }
                        break;
                    }
                }
            }
            else if (data.OperatingSystem.KeyboardLayouts.Count > 0)
            {
                // Fallback: Use the first layout as active if no hotkey registry found
                data.OperatingSystem.ActiveKeyboardLayout = data.OperatingSystem.KeyboardLayouts[0];
            }

            // If no active layout found from hotkey registry, use the first preloaded layout
            if (string.IsNullOrEmpty(data.OperatingSystem.ActiveKeyboardLayout) && data.OperatingSystem.KeyboardLayouts.Count > 0)
            {
                data.OperatingSystem.ActiveKeyboardLayout = data.OperatingSystem.KeyboardLayouts[0];
            }

            // Don't process system keyboard layouts anymore - they add too many unused layouts
            // The user's actual layouts are captured in the preload section above

            // Process Windows services
            if (osqueryResults.TryGetValue("services", out var services))
            {
                foreach (var service in services)
                {
                    var serviceInfo = new SystemService
                    {
                        Name = GetStringValue(service, "name"),
                        DisplayName = GetStringValue(service, "display_name"),
                        Description = GetStringValue(service, "description"),
                        Status = GetStringValue(service, "status"),
                        StartType = GetStringValue(service, "start_type"),
                        Path = GetStringValue(service, "path")
                    };
                    
                    data.Services.Add(serviceInfo);
                }
            }

            // Process environment variables
            if (osqueryResults.TryGetValue("environment_variables", out var envVars))
            {
                foreach (var envVar in envVars)
                {
                    var environmentVariable = new EnvironmentVariable
                    {
                        Name = GetStringValue(envVar, "name"),
                        Value = GetStringValue(envVar, "value")
                    };
                    
                    data.Environment.Add(environmentVariable);
                }
            }

            // Process scheduled tasks
            if (osqueryResults.TryGetValue("scheduled_tasks", out var scheduledTasks))
            {
                foreach (var task in scheduledTasks)
                {
                    var rawAction = GetStringValue(task, "action");
                    var taskName = GetStringValue(task, "name");
                    
                    // Clean up duplicated directory paths in action field (osquery bug workaround)
                    var cleanedAction = CleanDuplicatedPaths(rawAction);
                    
                    var scheduledTask = new ScheduledTask
                    {
                        Name = taskName,
                        Path = GetStringValue(task, "path"),
                        Enabled = GetStringValue(task, "enabled") == "1",
                        Action = cleanedAction,
                        Hidden = GetStringValue(task, "hidden") == "1",
                        State = GetStringValue(task, "state"),
                        LastRunCode = GetStringValue(task, "last_run_code"),
                        LastRunMessage = GetStringValue(task, "last_run_message")
                    };

                    // Parse last run time
                    var lastRunTimeStr = GetStringValue(task, "last_run_time");
                    if (!string.IsNullOrEmpty(lastRunTimeStr) && long.TryParse(lastRunTimeStr, out var lastRunTimeUnix))
                    {
                        scheduledTask.LastRunTime = DateTimeOffset.FromUnixTimeSeconds(lastRunTimeUnix).DateTime;
                    }

                    // Parse next run time
                    var nextRunTimeStr = GetStringValue(task, "next_run_time");
                    if (!string.IsNullOrEmpty(nextRunTimeStr) && long.TryParse(nextRunTimeStr, out var nextRunTimeUnix))
                    {
                        scheduledTask.NextRunTime = DateTimeOffset.FromUnixTimeSeconds(nextRunTimeUnix).DateTime;
                    }

                    // Determine status based on enabled state and current state
                    if (!scheduledTask.Enabled)
                    {
                        scheduledTask.Status = "Disabled";
                    }
                    else if (!string.IsNullOrEmpty(scheduledTask.State))
                    {
                        scheduledTask.Status = scheduledTask.State;
                    }
                    else if (string.IsNullOrEmpty(scheduledTask.LastRunCode) || scheduledTask.LastRunCode == "0")
                    {
                        scheduledTask.Status = "Ready";
                    }
                    else
                    {
                        scheduledTask.Status = "Error";
                    }
                    
                    data.ScheduledTasks.Add(scheduledTask);
                }
                
                _logger.LogDebug("Processed {Count} scheduled tasks", data.ScheduledTasks.Count);
            }

            // Process Windows updates/patches
            if (osqueryResults.TryGetValue("windows_patches", out var patches))
            {
                foreach (var patch in patches)
                {
                    var update = new SystemUpdate
                    {
                        Id = GetStringValue(patch, "hotfix_id"),
                        Title = GetStringValue(patch, "description"),
                        Category = "Windows Update"
                    };

                    var installedOnStr = GetStringValue(patch, "installed_on");
                    if (!string.IsNullOrEmpty(installedOnStr) && DateTime.TryParse(installedOnStr, out var installedOn))
                    {
                        update.InstallDate = installedOn;
                    }
                    
                    data.Updates.Add(update);
                }
            }

            // Process feature update information - extract only the clean UBR number
            string ubrNumber = "";
            
            if (osqueryResults.TryGetValue("detailed_build", out var buildInfo))
            {
                foreach (var entry in buildInfo)
                {
                    var name = GetStringValue(entry, "name");
                    var regData = GetStringValue(entry, "data");
                    
                    if (name == "UBR" && !string.IsNullOrEmpty(regData))
                    {
                        ubrNumber = regData;
                        break;
                    }
                }
            }
            
            // Set clean feature update - just the UBR number with .0 suffix
            if (!string.IsNullOrEmpty(ubrNumber))
            {
                data.OperatingSystem.FeatureUpdate = $"{ubrNumber}.0";
            }
            else if (osqueryResults.TryGetValue("experience_pack", out var experiencePack))
            {
                foreach (var entry in experiencePack)
                {
                    var path = GetStringValue(entry, "path");
                    var regData = GetStringValue(entry, "data");
                    
                    if (path?.Contains("WindowsFeatureExperience") == true && !string.IsNullOrEmpty(regData))
                    {
                        // Extract just the UBR portion from full experience pack version
                        // Format: "1000.26100.4652.0" -> extract "4652.0"
                        var parts = regData.Split('.');
                        if (parts.Length >= 3)
                        {
                            data.OperatingSystem.FeatureUpdate = $"{parts[2]}.{parts.LastOrDefault() ?? "0"}";
                        }
                        else
                        {
                            data.OperatingSystem.FeatureUpdate = regData;
                        }
                        break;
                    }
                }
                
                // If no Feature Experience Pack found, use DisplayVersion as fallback
                if (string.IsNullOrEmpty(data.OperatingSystem.FeatureUpdate))
                {
                    if (!string.IsNullOrEmpty(data.OperatingSystem.DisplayVersion))
                    {
                        data.OperatingSystem.FeatureUpdate = data.OperatingSystem.DisplayVersion;
                    }
                    else
                    {
                        data.OperatingSystem.FeatureUpdate = "";
                    }
                }
            }

            // Process uptime directly if available
            if (osqueryResults.TryGetValue("uptime", out var uptime) && uptime.Count > 0)
            {
                var uptimeInfo = uptime[0];
                var totalSeconds = GetIntValue(uptimeInfo, "total_seconds");
                if (totalSeconds > 0)
                {
                    data.Uptime = TimeSpan.FromSeconds(totalSeconds);
                    data.UptimeString = FormatUptime(data.Uptime.Value);
                    data.LastBootTime = DateTime.UtcNow - data.Uptime.Value;
                }
            }

            // Process system info for additional details
            if (osqueryResults.TryGetValue("system_info", out var systemInfo) && systemInfo.Count > 0)
            {
                var info = systemInfo[0];
                var bootTimeStr = GetStringValue(info, "boot_time");
                if (!string.IsNullOrEmpty(bootTimeStr) && long.TryParse(bootTimeStr, out var bootTimeUnix))
                {
                    data.LastBootTime = DateTimeOffset.FromUnixTimeSeconds(bootTimeUnix).DateTime;
                    data.Uptime = DateTime.UtcNow - data.LastBootTime.Value;
                    data.UptimeString = FormatUptime(data.Uptime.Value);
                }
            }

            // Process Windows Activation status via WMI
            try
            {
                data.OperatingSystem.Activation = GetWindowsActivationStatus();
                _logger.LogDebug("Windows Activation status: {Status} (Code: {Code})", 
                    data.OperatingSystem.Activation?.Status, data.OperatingSystem.Activation?.StatusCode);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to retrieve Windows activation status");
                data.OperatingSystem.Activation = new ActivationInfo
                {
                    IsActivated = false,
                    Status = "Unknown",
                    StatusCode = -1
                };
            }

            // Collect pending Windows Updates via Windows Update Agent API
            var searchStarted = DateTime.UtcNow;
            try
            {
                await CollectPendingWindowsUpdatesAsync(data, searchStarted);
                _logger.LogDebug("Pending Windows Updates: {Count}", data.PendingWindowsUpdatesCount);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to collect pending Windows Updates");
                data.PendingWindowsUpdates.Clear();
                data.PendingWindowsUpdatesCount = 0;
                data.UpdateSearch = new UpdateSearchInfo { Status = "failed", Error = ex.Message, CheckedAt = searchStarted };
            }

            try
            {
                data.Binaries = SystemBinaryInventory.Collect(data.Services, _logger);
                _logger.LogDebug("System binaries: {Count}", data.Binaries.Count);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to collect system binaries");
            }

            _logger.LogInformation("System module processed - OS: {OS} {Version}, Edition: {Edition}, DisplayVersion: {DisplayVersion}, Locale: {Locale}, TimeZone: {TimeZone}, Uptime: {Uptime}, Activation: {Activation}, Services: {ServiceCount}, ScheduledTasks: {TaskCount}, PendingUpdates: {PendingCount}", 
                data.OperatingSystem.Name, data.OperatingSystem.Version, data.OperatingSystem.Edition, 
                data.OperatingSystem.DisplayVersion, data.OperatingSystem.Locale, data.OperatingSystem.TimeZone, 
                data.UptimeString, data.OperatingSystem.Activation?.Status ?? "Unknown", data.Services.Count, data.ScheduledTasks.Count, data.PendingWindowsUpdatesCount);

            return data;
        }

        private string FormatUptime(TimeSpan uptime)
        {
            var parts = new List<string>();
            
            // Calculate total days for larger time periods
            var totalDays = (int)uptime.TotalDays;
            
            // Handle months (approximating 30 days per month)
            if (totalDays >= 30)
            {
                var months = totalDays / 30;
                var remainingDays = totalDays % 30;
                
                parts.Add($"{months}mo");
                if (remainingDays > 0)
                    parts.Add($"{remainingDays}d");
            }
            // Handle weeks (7 days per week)
            else if (totalDays >= 7)
            {
                var weeks = totalDays / 7;
                var remainingDays = totalDays % 7;
                
                parts.Add($"{weeks}w");
                if (remainingDays > 0)
                    parts.Add($"{remainingDays}d");
            }
            // Handle days
            else if (totalDays >= 1)
            {
                parts.Add($"{totalDays}d");
                if (uptime.Hours > 0)
                    parts.Add($"{uptime.Hours}h");
            }
            // Handle hours
            else if (uptime.TotalHours >= 1)
            {
                parts.Add($"{uptime.Hours}h");
                if (uptime.Minutes > 0)
                    parts.Add($"{uptime.Minutes}m");
            }
            // Handle minutes only
            else
            {
                parts.Add($"{uptime.Minutes}m");
            }
            
            return string.Join(", ", parts);
        }

        /// <summary>
        /// Collects pending (not yet installed) Windows Updates using the Windows Update Agent COM API.
        /// This queries ALL pending updates, not just security updates.
        /// </summary>
        private async Task CollectPendingWindowsUpdatesAsync(SystemData data, DateTime searchStarted)
        {
            var script = @"
                try {
                    $UpdateSession = New-Object -ComObject Microsoft.Update.Session
                    $UpdateSearcher = $UpdateSession.CreateUpdateSearcher()
                    $SearchResult = $UpdateSearcher.Search('IsInstalled=0')

                    $updates = @()
                    foreach ($Update in $SearchResult.Updates) {
                        $category = ''
                        if ($Update.Categories.Count -gt 0) {
                            $category = $Update.Categories.Item(0).Name
                        }
                        $releaseDate = $null
                        if ($Update.LastDeploymentChangeTime) {
                            $releaseDate = $Update.LastDeploymentChangeTime.ToString('yyyy-MM-ddTHH:mm:ss.fffK')
                        }

                        # Extract KB article IDs
                        $kbs = @()
                        try {
                            for ($ki = 0; $ki -lt $Update.KBArticleIDs.Count; $ki++) {
                                $kbs += 'KB' + $Update.KBArticleIDs.Item($ki)
                            }
                        } catch {}

                        # Extract CVE IDs
                        $cves = @()
                        try {
                            for ($ci = 0; $ci -lt $Update.CveIDs.Count; $ci++) {
                                $cves += $Update.CveIDs.Item($ci)
                            }
                        } catch {}

                        # Description (truncated to 300 chars)
                        $desc = ''
                        try {
                            if ($Update.Description) {
                                $desc = if ($Update.Description.Length -gt 300) { $Update.Description.Substring(0, 300) } else { $Update.Description }
                            }
                        } catch {}

                        $severity = ''
                        try { $severity = $Update.MsrcSeverity } catch {}

                        $updates += @{
                            Title = $Update.Title
                            KBArticles = ($kbs -join ',')
                            Category = $category
                            Severity = $severity
                            Description = $desc
                            CVEs = @($cves)
                            IsMandatory = [bool]$Update.IsMandatory
                            IsDownloaded = [bool]$Update.IsDownloaded
                            RebootRequired = [bool]$Update.RebootRequired
                            ReleaseDate = $releaseDate
                        }
                    }

                    @{
                        PendingCount = $SearchResult.Updates.Count
                        Updates = @($updates)
                        ResultCode = [int]$SearchResult.ResultCode
                    } | ConvertTo-Json -Depth 4
                } catch {
                    $hr = ''
                    if ($_.Exception.HResult) { $hr = ' (0x{0:X8})' -f $_.Exception.HResult }
                    @{ PendingCount = 0; Updates = @(); Error = ($_.Exception.Message + $hr) } | ConvertTo-Json
                }
            ";

            var result = await PowerShellRunner.ExecuteAsync(script, _logger);
            var failed = new UpdateSearchInfo { Status = "failed", CheckedAt = searchStarted };
            if (string.IsNullOrEmpty(result))
            {
                failed.Error = "The update search returned no output or did not finish";
                data.UpdateSearch = failed;
                return;
            }

            var trimmed = result.Trim();
            var jsonStart = trimmed.IndexOf('{');
            if (jsonStart < 0)
            {
                failed.Error = "The update search returned unreadable output";
                data.UpdateSearch = failed;
                return;
            }

            var jsonContent = trimmed.Substring(jsonStart);
            using var doc = JsonDocument.Parse(jsonContent);
            var root = doc.RootElement;

            if (root.TryGetProperty("PendingCount", out var countProp))
            {
                data.PendingWindowsUpdatesCount = countProp.GetInt32();
            }

            if (root.TryGetProperty("Updates", out var updatesProp) && updatesProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in updatesProp.EnumerateArray())
                {
                    var update = new PendingWindowsUpdate
                    {
                        Title = item.TryGetProperty("Title", out var t) ? t.GetString() ?? "" : "",
                        KbNumber = item.TryGetProperty("KBArticles", out var kb) ? kb.GetString() ?? "" : "",
                        Category = item.TryGetProperty("Category", out var c) ? c.GetString() ?? "" : "",
                        Severity = item.TryGetProperty("Severity", out var sev) ? sev.GetString() ?? "" : "",
                        Description = item.TryGetProperty("Description", out var desc) ? desc.GetString() ?? "" : "",
                        IsMandatory = item.TryGetProperty("IsMandatory", out var m) && m.GetBoolean(),
                        IsDownloaded = item.TryGetProperty("IsDownloaded", out var d) && d.GetBoolean(),
                        RebootRequired = item.TryGetProperty("RebootRequired", out var r) && r.GetBoolean(),
                    };

                    // Parse CVEs array
                    if (item.TryGetProperty("CVEs", out var cvesProp) && cvesProp.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var cve in cvesProp.EnumerateArray())
                        {
                            var cveId = cve.GetString();
                            if (!string.IsNullOrEmpty(cveId))
                                update.Cves.Add(cveId);
                        }
                    }

                    if (item.TryGetProperty("ReleaseDate", out var rd) && rd.ValueKind == JsonValueKind.String)
                    {
                        if (DateTime.TryParse(rd.GetString(), out var releaseDate))
                            update.ReleaseDate = releaseDate;
                    }

                    data.PendingWindowsUpdates.Add(update);
                }
            }

            data.UpdateSearch = UpdateSearchOutcome(root, searchStarted);
            if (data.UpdateSearch.Status != "succeeded")
            {
                _logger.LogWarning("Windows Update search failed: {Error}", data.UpdateSearch.Error);
            }
        }

        /// <summary>
        /// Whether the Windows Update search behind the pending list succeeded. The search
        /// result codes are 2 (succeeded) and 3 (succeeded with errors); anything else, or an
        /// exception from the agent, is a failed search whose empty list proves nothing.
        /// </summary>
        internal static UpdateSearchInfo UpdateSearchOutcome(JsonElement root, DateTime checkedAt)
        {
            var outcome = new UpdateSearchInfo { Status = "failed", CheckedAt = checkedAt };
            if (root.TryGetProperty("Error", out var errProp) && errProp.ValueKind == JsonValueKind.String)
            {
                outcome.Error = errProp.GetString();
                return outcome;
            }
            if (!root.TryGetProperty("ResultCode", out var codeProp) || !codeProp.TryGetInt32(out var code))
            {
                outcome.Error = "The update search reported no result code";
                return outcome;
            }
            if (code is 2 or 3)
            {
                outcome.Status = "succeeded";
                return outcome;
            }
            outcome.Error = code switch
            {
                4 => "The update search failed (result code 4)",
                5 => "The update search was aborted (result code 5)",
                _ => $"The update search did not complete (result code {code})",
            };
            return outcome;
        }

        /// <summary>
        /// Gets Windows activation status via PowerShell/CIM query
        /// Uses PowerShell Get-CimInstance instead of direct WMI for better .NET 8 compatibility
        /// Also detects firmware-embedded (OA3/UEFI) license capability for Entra migration planning
        /// </summary>
        private ActivationInfo GetWindowsActivationStatus()
        {
            var activation = new ActivationInfo
            {
                IsActivated = false,
                Status = "Unknown",
                StatusCode = -1,
                HasFirmwareLicense = false,
                LicenseSource = "Unknown"
            };

            string? tempScript = null;
            try
            {
                // PowerShell script to query Windows activation via CIM with optimized WQL query
                // ApplicationId "55c92734-d682-4d71-983e-d6ec3f16059f" is the Windows OS product
                // Using WQL query directly is ~100x faster than filtering in PowerShell (0.2s vs 12s)
                // OA3xOriginalProductKeyDescription tells us the EDITION of the firmware license
                // Windows Home (Core) licenses can't join domains, so they don't count for Entra migration
                // Only Professional, Enterprise, Education firmware licenses are usable
                // Write to temp file to avoid command-line escaping issues
                // Uses hybrid approach: fast OA3 check via CIM + reliable slmgr for activation status
                var scriptContent = @"
# Fast: Get OA3 firmware key and description (usually instant)
$svc = Get-CimInstance -ClassName SoftwareLicensingService -ErrorAction SilentlyContinue

# Check firmware-embedded (OA3) license key AND edition
# OA3xOriginalProductKey = the key itself
# OA3xOriginalProductKeyDescription = the edition, e.g. '[4.0] Professional OEM:DM' or '[4.0] Core OEM:DM'
$oa3Key = $svc.OA3xOriginalProductKey
$oa3Desc = $svc.OA3xOriginalProductKeyDescription
$hasFirmware = 'false'
$firmwareEdition = ''

if ($oa3Key -and $oa3Key.Trim().Length -ge 25 -and $oa3Key -match '^[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}$') {
    $firmwareEdition = $oa3Desc
    # Only count as usable firmware license if it's Pro, Enterprise, or Education
    # 'Core' = Windows Home which can't join domains/Entra
    if ($oa3Desc -match 'Professional|Enterprise|Education|Pro') {
        $hasFirmware = 'true'
    }
}

# Reliable: Get license info via slmgr (faster and more reliable than SoftwareLicensingProduct CIM query)
# sppsvc stops itself when idle, and a query that lands while it is shutting down fails with
# 0xC004F075. It restarts on the next request, so retry before reporting the state as unknown.
$slmgrOutput = ''
for ($attempt = 1; $attempt -le 3; $attempt++) {
    $slmgrOutput = (cscript //nologo C:\Windows\System32\slmgr.vbs /dli 2>&1) -join ""`n""
    if ($slmgrOutput -notmatch '0xC004F075|service is stopping') { break }
    if ($attempt -lt 3) { Start-Sleep -Seconds 5 }
}
$licStatus = -1
$licName = 'Unknown'
$partialKey = ''
$licSource = 'Unknown'

foreach ($line in $slmgrOutput -split ""`n"") {
    if ($line -match '^Name:\s*(.+)$') { $licName = $Matches[1].Trim() }
    elseif ($line -match '^Partial Product Key:\s*(.+)$') { $partialKey = $Matches[1].Trim() }
    elseif ($line -match '^License Status:\s*(.+)$') {
        $statusText = $Matches[1].Trim()
        $licStatus = switch -Regex ($statusText) {
            'Licensed' { 1 }
            'Unlicensed' { 0 }
            'OOB' { 2 }
            'OOT' { 3 }
            'Non-Genuine' { 4 }
            'Notification' { 5 }
            'Extended' { 6 }
            default { -1 }
        }
    }
    elseif ($line -match '^Description:\s*(.+)$') {
        $desc = $Matches[1].Trim()
        if ($desc -match 'OEM|DM channel|UEFI|firmware') { $licSource = 'Firmware' }
        elseif ($desc -match 'KMSCLIENT') { $licSource = 'GVLK' }
        elseif ($desc -match 'KMS') { $licSource = 'KMS' }
        elseif ($desc -match 'MAK|Multiple Activation') { $licSource = 'MAK' }
        elseif ($desc -match 'RETAIL') { $licSource = 'Retail' }
        elseif ($desc -match 'VOLUME') { $licSource = 'Volume' }
    }
}

# A volume client key (GVLK) activates against either a KMS host or an Activation Object in
# Active Directory, and only the most recent activation block says which. The two behave very
# differently when a device leaves the domain: AD-Based Activation stops renewing at once.
if ($licSource -eq 'GVLK') {
    if ($slmgrOutput -match 'AD Activation client information') { $licSource = 'ADBA' }
    elseif ($slmgrOutput -match 'Key Management Service client information') { $licSource = 'KMS' }
}

if ($licStatus -eq -1 -and $slmgrOutput -match '0xC004F075|service is stopping') { $licSource = 'Unavailable' }

Write-Output ""$licStatus|$licName|$partialKey|$hasFirmware|$licSource|$firmwareEdition""
";
                tempScript = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"rm_activation_{Guid.NewGuid():N}.ps1");
                System.IO.File.WriteAllText(tempScript, BoundedProcess.WithSilentProgress(scriptContent));

                // 30 second timeout (some devices have slow CIM queries)
                var run = BoundedProcess.Run(
                    new System.Diagnostics.ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{tempScript}\""),
                    TimeSpan.FromSeconds(30));
                if (run.TimedOut)
                {
                    _logger.LogWarning("PowerShell activation query timed out after 30 seconds");
                    return activation;
                }

                var output = run.Output.Trim();
                var error = run.Error;

                if (!string.IsNullOrEmpty(error))
                {
                    _logger.LogDebug("PowerShell activation query had warnings: {Error}", error);
                }

                // Parse output: "LicenseStatus|Name|PartialProductKey|HasFirmware|LicenseSource|FirmwareEdition"
                var parts = output.Split('|');
                if (parts.Length >= 3)
                {
                    if (int.TryParse(parts[0], out var licenseStatus))
                    {
                        activation.StatusCode = licenseStatus;
                        activation.LicenseType = parts[1];
                        activation.PartialProductKey = parts[2];
                        
                        // Parse firmware license detection (parts[3])
                        // Only true if firmware has Pro/Enterprise/Education (not Home/Core)
                        if (parts.Length >= 4)
                        {
                            activation.HasFirmwareLicense = string.Equals(parts[3], "true", StringComparison.OrdinalIgnoreCase);
                        }
                        
                        // Parse license source (parts[4])
                        if (parts.Length >= 5 && !string.IsNullOrEmpty(parts[4]))
                        {
                            activation.LicenseSource = parts[4];
                        }
                        
                        // Parse firmware edition description (parts[5])
                        // e.g., "[4.0] Professional OEM:DM" or "[4.0] Core OEM:DM" (Core = Home)
                        if (parts.Length >= 6 && !string.IsNullOrEmpty(parts[5]))
                        {
                            activation.FirmwareEdition = parts[5];
                        }

                        // Map license status codes to readable strings
                        activation.Status = licenseStatus switch
                        {
                            0 => "Unlicensed",
                            1 => "Licensed",
                            2 => "OOBGrace",      // Out-of-box grace period
                            3 => "OOTGrace",      // Out-of-tolerance grace period  
                            4 => "NonGenuineGrace", // Non-genuine grace period
                            5 => "Notification",  // Notification mode
                            6 => "ExtendedGrace", // Extended grace period
                            _ => "Unknown"
                        };

                        // Licensed (1) means activated
                        activation.IsActivated = licenseStatus == 1;
                        
                        _logger.LogDebug("Windows activation found: Status={Status}, Key=***{PartialKey}, Type={LicenseType}, FirmwareLicense={HasFirmware}, FirmwareEdition={FirmwareEdition}, Source={Source}",
                            activation.Status, activation.PartialProductKey, activation.LicenseType, activation.HasFirmwareLicense, activation.FirmwareEdition, activation.LicenseSource);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to query Windows activation status via PowerShell");
            }
            finally
            {
                // Clean up temp script
                if (tempScript != null && System.IO.File.Exists(tempScript))
                {
                    try { System.IO.File.Delete(tempScript); } catch { }
                }
            }

            return activation;
        }

        public override async Task<bool> ValidateModuleDataAsync(SystemData data)
        {
            var baseValid = await base.ValidateModuleDataAsync(data);
            
            var isValid = baseValid && 
                         data.ModuleId == ModuleId &&
                         !string.IsNullOrEmpty(data.OperatingSystem.Name);

            if (!isValid)
            {
                _logger.LogWarning("System module validation failed for device {DeviceId}", data.DeviceId);
            }

            return isValid;
        }

        /// <summary>
        /// Maps keyboard layout IDs to readable names
        /// </summary>
        private string MapKeyboardLayoutId(string layoutId)
        {
            if (string.IsNullOrEmpty(layoutId))
                return "Unknown";

            // Common Windows keyboard layout IDs
            var layouts = new Dictionary<string, string>
            {
                ["00000409"] = "English (United States)",
                ["00001009"] = "English (Canada)",
                ["00000809"] = "English (United Kingdom)",
                ["0000040c"] = "French (France)",
                ["00000c0c"] = "French (Canada)",
                ["00000407"] = "German (Germany)",
                ["0000040a"] = "Spanish (Spain)",
                ["0000080a"] = "Spanish (Mexico)",
                ["00000410"] = "Italian (Italy)",
                ["00000413"] = "Dutch (Netherlands)",
                ["00000416"] = "Portuguese (Brazil)",
                ["00000816"] = "Portuguese (Portugal)",
                ["00000419"] = "Russian",
                ["00000411"] = "Japanese",
                ["00000412"] = "Korean",
                ["00000804"] = "Chinese (Simplified)",
                ["00000404"] = "Chinese (Traditional)",
                ["0000041f"] = "Turkish",
                ["0000041d"] = "Swedish",
                ["0000041e"] = "Thai",
                ["00000401"] = "Arabic (Saudi Arabia)",
                ["0000040d"] = "Hebrew"
            };

            // Try exact match first
            if (layouts.TryGetValue(layoutId.ToUpperInvariant(), out var layoutName))
            {
                return layoutName;
            }

            // Try partial match (first 8 characters for primary language)
            if (layoutId.Length >= 8)
            {
                var primaryId = layoutId.Substring(0, 8).ToUpperInvariant();
                if (layouts.TryGetValue(primaryId, out var primaryLayoutName))
                {
                    return primaryLayoutName;
                }
            }

            // Return the original ID if no mapping found
            return $"Layout {layoutId}";
        }

        /// <summary>
        /// Gets keyboard layouts using .NET registry access when osquery fails
        /// </summary>
        private List<string> GetKeyboardLayoutsViaPowerShell()
        {
            var layouts = new List<string>();
            
            try
            {
                // Try to access the current user's keyboard layout preload settings
                using (var preloadKey = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Keyboard Layout\Preload"))
                {
                    if (preloadKey != null)
                    {
                        var valueNames = preloadKey.GetValueNames();
                        foreach (var valueName in valueNames.OrderBy(v => v))
                        {
                            var layoutId = preloadKey.GetValue(valueName)?.ToString();
                            if (!string.IsNullOrEmpty(layoutId) && layoutId.Length == 8)
                            {
                                layouts.Add(layoutId);
                            }
                        }
                    }
                }
                
                // If no layouts found, add common fallbacks based on system locale
                if (!layouts.Any())
                {
                    _logger.LogDebug("No keyboard layouts found in registry, using locale-based fallbacks");
                    
                    // Check system locale to provide appropriate defaults
                    var culture = System.Globalization.CultureInfo.CurrentCulture;
                    if (culture.Name.StartsWith("en-CA"))
                    {
                        layouts.Add("00001009"); // English (Canada)
                        layouts.Add("00000409"); // English (United States)
                    }
                    else if (culture.Name.StartsWith("en-US"))
                    {
                        layouts.Add("00000409"); // English (United States)
                        layouts.Add("00001009"); // English (Canada)
                    }
                    else if (culture.Name.StartsWith("fr-CA"))
                    {
                        layouts.Add("00000c0c"); // French (Canada)
                        layouts.Add("00001009"); // English (Canada)
                    }
                    else
                    {
                        // Default fallback
                        layouts.Add("00001009"); // English (Canada)
                        layouts.Add("00000409"); // English (United States)
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Registry keyboard layout detection failed, using defaults");
                
                // Ultimate fallback - add common English layouts
                layouts.Add("00001009"); // English (Canada)
                layouts.Add("00000409"); // English (United States)
            }
            
            return layouts.Distinct().ToList();
        }

        private static readonly string PreviousOSVersionPath =
            Path.Combine(@"C:\ProgramData\ManagedReports\cache", "previous_os_version.json");

        private static readonly string PreviousBootTimePath =
            Path.Combine(@"C:\ProgramData\ManagedReports\cache", "previous_boot_time.json");

        public override Task<List<ReportMateEvent>> GenerateEventsAsync(SystemData data)
        {
            var events = new List<ReportMateEvent>();

            // Detect OS version changes
            var osUpdateEvent = DetectOSVersionChange(data);
            if (osUpdateEvent != null)
            {
                events.Add(osUpdateEvent);
            }

            // Detect system reboots
            var rebootEvent = DetectReboot(data);
            if (rebootEvent != null)
            {
                events.Add(rebootEvent);
            }

            if (data != null && !string.IsNullOrEmpty(data.OperatingSystem?.Name))
            {
                var message = $"System module data reported";
                var details = new Dictionary<string, object>
                {
                    ["operating_system"] = data.OperatingSystem?.Name ?? "Unknown",
                    ["version"] = data.OperatingSystem?.Version ?? "Unknown",
                    ["display_version"] = data.OperatingSystem?.DisplayVersion ?? "Unknown",
                    ["uptime"] = data.UptimeString ?? "Unknown",
                    ["module_status"] = "info"
                };

                events.Add(CreateEvent("info", message, details, DateTime.UtcNow));
                _logger.LogInformation("Generated INFO event for system module");
            }
            else
            {
                events.Add(CreateEvent("info", "System module data collection incomplete", 
                    new Dictionary<string, object> { ["module_status"] = "info" }, DateTime.UtcNow));
                _logger.LogInformation("Generated INFO event for incomplete system module data");
            }

            return Task.FromResult(events);
        }

        /// <summary>
        /// The OS install time in this computer's own time zone. The local kind makes the JSON
        /// carry the UTC offset, so a reader can show the local time or convert it exactly.
        /// </summary>
        internal static DateTime InstallDateFromUnix(long unixSeconds) =>
            DateTimeOffset.FromUnixTimeSeconds(unixSeconds).LocalDateTime;

        /// <summary>
        /// Record whether this OS has been upgraded over, and when it last was.
        /// Parsing lives in SourceOsMarkers so it can be tested against the key names
        /// real machines carry.
        /// </summary>
        private void ProcessSourceOsMarkers(SystemData data, List<Dictionary<string, object>> markers)
        {
            var result = SourceOsMarkers.Parse(markers);

            data.OperatingSystem.InPlaceUpgradeCount = result.Count;
            data.OperatingSystem.LastInPlaceUpgrade = result.Newest;

            if (result.Count > 0)
            {
                _logger.LogDebug(
                    "{Count} in-place upgrade marker(s), newest {Newest}, {Undated} undated",
                    result.Count, result.Newest?.ToString("o") ?? "none", result.Undated);
            }
        }

        /// <summary>
        /// Detects OS version changes by comparing current data against stored previous version.
        /// Returns a system event if the version changed, null otherwise.
        /// Persists current version for next comparison.
        /// </summary>
        private ReportMateEvent? DetectOSVersionChange(SystemData data)
        {
            if (data?.OperatingSystem == null || string.IsNullOrEmpty(data.OperatingSystem.DisplayVersion))
                return null;

            var currentDisplay = data.OperatingSystem.DisplayVersion;
            var currentBuild = data.OperatingSystem.Build ?? "";
            var currentVersion = data.OperatingSystem.Version ?? "";
            var osName = data.OperatingSystem.Name ?? "Windows";

            string? previousDisplay = null;
            string? previousBuild = null;

            // Read previous version state
            try
            {
                if (File.Exists(PreviousOSVersionPath))
                {
                    var json = File.ReadAllText(PreviousOSVersionPath);
                    var stored = JsonSerializer.Deserialize(json, ReportMate.WindowsClient.Models.ReportMateJsonContext.Default.DictionaryStringString);
                    if (stored != null)
                    {
                        stored.TryGetValue("display_version", out previousDisplay);
                        stored.TryGetValue("build", out previousBuild);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not read previous OS version state");
            }

            // Always write current version for next comparison
            try
            {
                var stateDir = Path.GetDirectoryName(PreviousOSVersionPath);
                if (!string.IsNullOrEmpty(stateDir) && !Directory.Exists(stateDir))
                    Directory.CreateDirectory(stateDir);

                var state = new Dictionary<string, string>
                {
                    ["name"] = osName,
                    ["version"] = currentVersion,
                    ["display_version"] = currentDisplay,
                    ["build"] = currentBuild,
                    ["platform"] = "Windows",
                    ["recorded_at"] = DateTime.UtcNow.ToString("o")
                };
                var stateJson = JsonSerializer.Serialize(state, new JsonSerializerOptions(ReportMate.WindowsClient.Models.ReportMateJsonContext.Default.Options) { WriteIndented = true });
                File.WriteAllText(PreviousOSVersionPath, stateJson);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not write OS version state");
            }

            // No previous version stored (first run)
            if (string.IsNullOrEmpty(previousDisplay))
            {
                _logger.LogInformation("No previous OS version recorded, storing {DisplayVersion}", currentDisplay);
                return null;
            }

            // Version unchanged
            if (previousDisplay == currentDisplay)
                return null;

            // Version changed — generate event
            var message = $"{osName} updated {previousDisplay} \u2192 {currentDisplay}";
            _logger.LogInformation("{Message}", message);

            return new ReportMateEvent
            {
                ModuleId = "os_update",
                EventType = "system",
                Message = message,
                Timestamp = DateTime.UtcNow,
                Details = new Dictionary<string, object>
                {
                    ["previous_version"] = previousDisplay,
                    ["new_version"] = currentDisplay,
                    ["previous_build"] = previousBuild ?? "",
                    ["new_build"] = currentBuild
                }
            };
        }

        /// <summary>
        /// Detects system reboots by comparing current boot time against stored previous boot time.
        /// Returns a system event if a reboot occurred, null otherwise.
        /// Persists current boot time for next comparison.
        /// </summary>
        private ReportMateEvent? DetectReboot(SystemData data)
        {
            if (data?.LastBootTime == null)
                return null;

            var currentBootTime = data.LastBootTime.Value;
            var currentBootTimeStr = currentBootTime.ToString("o");
            DateTime? previousBootTime = null;

            // Read previous boot time state
            try
            {
                if (File.Exists(PreviousBootTimePath))
                {
                    var json = File.ReadAllText(PreviousBootTimePath);
                    var stored = JsonSerializer.Deserialize(json, ReportMate.WindowsClient.Models.ReportMateJsonContext.Default.DictionaryStringString);
                    if (stored != null && stored.TryGetValue("boot_time", out var storedBootTime))
                    {
                        if (DateTime.TryParse(storedBootTime, null, System.Globalization.DateTimeStyles.RoundtripKind, out var parsed))
                            previousBootTime = parsed;
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not read previous boot time state");
            }

            // Always write current boot time for next comparison
            try
            {
                var stateDir = Path.GetDirectoryName(PreviousBootTimePath);
                if (!string.IsNullOrEmpty(stateDir) && !Directory.Exists(stateDir))
                    Directory.CreateDirectory(stateDir);

                var state = new Dictionary<string, string>
                {
                    ["boot_time"] = currentBootTimeStr,
                    ["uptime"] = data.UptimeString ?? "",
                    ["platform"] = "Windows",
                    ["recorded_at"] = DateTime.UtcNow.ToString("o")
                };
                var stateJson = JsonSerializer.Serialize(state, new JsonSerializerOptions(ReportMate.WindowsClient.Models.ReportMateJsonContext.Default.Options) { WriteIndented = true });
                File.WriteAllText(PreviousBootTimePath, stateJson);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not write boot time state");
            }

            // No previous boot time stored (first run)
            if (previousBootTime == null)
            {
                _logger.LogInformation("No previous boot time recorded, storing {BootTime}", currentBootTimeStr);
                return null;
            }

            // Boot time unchanged (within 60 second tolerance for clock drift)
            if (Math.Abs((currentBootTime - previousBootTime.Value).TotalSeconds) < 60)
                return null;

            // Boot time changed — system was rebooted
            var message = "System reboot detected";
            _logger.LogInformation("{Message} (previous boot: {Previous}, current boot: {Current})",
                message, previousBootTime.Value.ToString("o"), currentBootTimeStr);

            return new ReportMateEvent
            {
                ModuleId = "system",
                EventType = "system",
                Message = message,
                Timestamp = DateTime.UtcNow,
                Details = new Dictionary<string, object>
                {
                    ["previous_boot_time"] = previousBootTime.Value.ToString("o"),
                    ["current_boot_time"] = currentBootTimeStr,
                    ["uptime"] = data.UptimeString ?? ""
                }
            };
        }

        /// <summary>
        /// Clean up duplicated directory paths in scheduled task action fields (workaround for osquery bug)
        /// Example: "C:\Program Files\ReportMate C:\Program Files\ReportMate\managedreportsrunner.exe" -> "C:\Program Files\ReportMate\managedreportsrunner.exe"
        /// </summary>
        private static string CleanDuplicatedPaths(string action)
        {
            if (string.IsNullOrWhiteSpace(action))
                return action;

            // Look for pattern where a directory path is duplicated with space separator
            // Pattern: "path path\file.exe args" -> "path\file.exe args"
            
            // First, check for the specific ReportMate pattern
            if (action.Contains("C:\\Program Files\\ReportMate C:\\Program Files\\ReportMate\\", StringComparison.OrdinalIgnoreCase))
            {
                return action.Replace("C:\\Program Files\\ReportMate C:\\Program Files\\ReportMate\\", "C:\\Program Files\\ReportMate\\");
            }
            
            // More generic pattern for other potential duplications
            var regex = new System.Text.RegularExpressions.Regex(@"^(.+?)\s+\1\\(.+)$");
            var match = regex.Match(action.Trim());
            
            if (match.Success)
            {
                var cleanPath = match.Groups[1].Value;
                var fileAndArgs = match.Groups[2].Value;
                return $"{cleanPath}\\{fileAndArgs}";
            }

            return action;
        }
    }
}
