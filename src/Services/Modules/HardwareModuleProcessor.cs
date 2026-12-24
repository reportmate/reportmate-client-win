#nullable enable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using ReportMate.WindowsClient.Models;
using ReportMate.WindowsClient.Models.Modules;
using ReportMate.WindowsClient.Services.Modules;
using ReportMate.WindowsClient.Configuration;

namespace ReportMate.WindowsClient.Services.Modules
{
    /// <summary>
    /// Storage analysis mode enumeration
    /// </summary>
    public enum StorageAnalysisMode
    {
        /// <summary>Drive totals only (capacity, free space) - fast, ~1 second</summary>
        Quick,
        /// <summary>Full directory analysis with per-folder sizes - slow, can take minutes</summary>
        Deep,
        /// <summary>Deep if cache expired (>24h), otherwise use cache</summary>
        Auto
    }

    /// <summary>
    /// Hardware module processor - Physical device information
    /// </summary>
    public class HardwareModuleProcessor : BaseModuleProcessor<HardwareData>
    {
        private readonly ILogger<HardwareModuleProcessor> _logger;
        private readonly IOsQueryService _osQueryService;
        private readonly IWmiHelperService _wmiHelperService;
        private readonly IMonitorEdidReader _monitorEdidReader;

        /// <summary>Cache file path for storage analysis results</summary>
        private readonly string _storageAnalysisCachePath;
        /// <summary>Cache validity period (24 hours in seconds)</summary>
        private const int CacheValiditySeconds = 24 * 60 * 60;
        /// <summary>Deadline for a single PowerShell helper script (5 minutes)</summary>
        private const int DefaultScriptTimeoutMs = 5 * 60 * 1000;

        /// <summary>Current storage mode (set from configuration or command line)</summary>
        public StorageAnalysisMode StorageMode { get; set; } = StorageAnalysisMode.Auto;

        public override string ModuleId => "hardware";

        public HardwareModuleProcessor(
            ILogger<HardwareModuleProcessor> logger,
            IOsQueryService osQueryService,
            IWmiHelperService wmiHelperService,
            IMonitorEdidReader monitorEdidReader)
        {
            _logger = logger;
            _osQueryService = osQueryService;
            _wmiHelperService = wmiHelperService;
            _monitorEdidReader = monitorEdidReader;
            
            _storageAnalysisCachePath = StorageQueryPolicy.CachePath;
            RemoveLegacyStorageCache();
            
            // Read storage mode from command line option (defaults to "auto")
            var storageModeStr = Program.CurrentStorageMode?.ToLowerInvariant() ?? "auto";
            StorageMode = storageModeStr switch
            {
                "quick" => StorageAnalysisMode.Quick,
                "deep" => StorageAnalysisMode.Deep,
                _ => StorageAnalysisMode.Auto
            };
            _logger.LogDebug("Storage analysis mode set to: {StorageMode}", StorageMode);
        }

        public override async Task<HardwareData> ProcessModuleAsync(
            Dictionary<string, List<Dictionary<string, object>>> osqueryResults, 
            string deviceId)
        {
            _logger.LogDebug("Processing Hardware module for device {DeviceId}", deviceId);

            // Check WMI availability and log appropriate message
            var isWmiAvailable = await _wmiHelperService.IsWmiAvailableAsync();
            if (!isWmiAvailable)
            {
                _logger.LogDebug("Hardware module using fallback data collection methods (osquery, registry, PowerShell) - WMI unavailable");
            }

            var data = new HardwareData
            {
                ModuleId = ModuleId,
                DeviceId = deviceId,
                CollectedAt = DateTime.UtcNow
            };

            // Process system info for hardware specs AND manufacturer/model
            if (osqueryResults.TryGetValue("hardware_system_info", out var systemInfo) && systemInfo.Count > 0)
            {
                var info = systemInfo[0];
                
                // Extract manufacturer first, then model (passing manufacturer to remove redundant prefix)
                data.Manufacturer = CleanManufacturerName(GetStringValue(info, "hardware_vendor"));
                data.Model = CleanModelName(GetStringValue(info, "hardware_model"), data.Manufacturer);
                
                // Process processor info
                var cpuBrand = GetStringValue(info, "cpu_brand");
                data.Processor.Name = CleanProcessorName(cpuBrand);
                if (!string.IsNullOrEmpty(cpuBrand) && !cpuBrand.Contains("Virtual CPU", StringComparison.OrdinalIgnoreCase))
                {
                    // Extract manufacturer from brand - look for known manufacturers in the string
                    data.Processor.Manufacturer = ExtractProcessorManufacturer(cpuBrand);
                }
                data.Processor.Cores = GetIntValue(info, "cpu_physical_cores");
                data.Processor.LogicalProcessors = GetIntValue(info, "cpu_logical_cores");
                
                // Map CPU subtype to architecture
                var cpuSubtype = GetStringValue(info, "cpu_subtype");
                data.Processor.Architecture = MapCpuArchitecture(cpuSubtype);
                
                // Memory info
                data.Memory.TotalPhysical = GetLongValue(info, "physical_memory");
                
                _logger.LogDebug("Hardware system info extracted - Manufacturer: '{Manufacturer}', Model: '{Model}', CPU: '{CPU}', Memory: {Memory}MB", 
                    data.Manufacturer, data.Model, data.Processor.Name, data.Memory.TotalPhysical / (1024 * 1024));
            }
            
            // Enhanced CPU processing from cpu_info table
            if (osqueryResults.TryGetValue("cpu_info", out var cpuInfo) && cpuInfo.Count > 0)
            {
                var cpu = cpuInfo[0];
                
                // Use cpu_info data if processor name is empty or update with more details
                var cpuModel = CleanProcessorName(GetStringValue(cpu, "model"));
                if (!string.IsNullOrEmpty(cpuModel) && string.IsNullOrEmpty(data.Processor.Name))
                {
                    data.Processor.Name = cpuModel;
                }
                
                var cpuManufacturer = CleanManufacturerName(GetStringValue(cpu, "manufacturer"));
                if (!string.IsNullOrEmpty(cpuManufacturer) && string.IsNullOrEmpty(data.Processor.Manufacturer))
                {
                    data.Processor.Manufacturer = cpuManufacturer;
                }
                
                // cpu_info architecture field not available in this osquery version
                // Architecture will be determined from registry sources instead
                
                // CPU speeds
                var maxSpeed = GetLongValue(cpu, "max_clock_speed");
                var currentSpeed = GetLongValue(cpu, "current_clock_speed");
                
                if (maxSpeed > 0)
                {
                    data.Processor.MaxSpeed = Math.Round(maxSpeed / 1000.0, 2); // Convert MHz to GHz and round to 2 decimal places
                }
                if (currentSpeed > 0)
                {
                    data.Processor.BaseSpeed = Math.Round(currentSpeed / 1000.0, 2); // Convert MHz to GHz and round to 2 decimal places
                }
                
                data.Processor.Socket = GetStringValue(cpu, "socket_designation");
                
                _logger.LogDebug("Enhanced CPU info - Max Speed: {MaxSpeed}GHz, Current Speed: {CurrentSpeed}GHz, Architecture: {Architecture}", 
                    data.Processor.MaxSpeed, data.Processor.BaseSpeed, data.Processor.Architecture);
            }
            
            // Enhanced CPU processing from registry - prefer this over cpu_brand if it's more specific
            if (osqueryResults.TryGetValue("processor_registry", out var processorRegistry) && processorRegistry.Count > 0)
            {
                var procReg = processorRegistry[0];
                var registryName = CleanProcessorName(GetStringValue(procReg, "data"));
                
                if (!string.IsNullOrEmpty(registryName) && 
                    (string.IsNullOrEmpty(data.Processor.Name) || data.Processor.Name.StartsWith("Virtual CPU", StringComparison.OrdinalIgnoreCase)))
                {
                    data.Processor.Name = registryName;
                    _logger.LogDebug("Updated processor name from registry: {ProcessorName}", registryName);
                }
            }
            
            // Get processor vendor/manufacturer from registry
            if (osqueryResults.TryGetValue("processor_vendor_registry", out var vendorRegistry) && vendorRegistry.Count > 0)
            {
                var vendorReg = vendorRegistry[0];
                var vendorData = GetStringValue(vendorReg, "data");
                
                if (!string.IsNullOrEmpty(vendorData) && string.IsNullOrEmpty(data.Processor.Manufacturer))
                {
                    // Map common vendor identifiers
                    data.Processor.Manufacturer = vendorData switch
                    {
                        "GenuineIntel" => "Intel",
                        "AuthenticAMD" => "AMD",
                        "ARM Limited" => "ARM",
                        "Qualcomm Technologies Inc" => "Qualcomm",
                        _ => CleanManufacturerName(vendorData)
                    };
                    _logger.LogDebug("Updated processor manufacturer from registry: {Manufacturer}", data.Processor.Manufacturer);
                }
            }
            
            // Get enhanced processor identifier for architecture
            if (osqueryResults.TryGetValue("processor_identifier_registry", out var identifierRegistry) && identifierRegistry.Count > 0)
            {
                var identifierReg = identifierRegistry[0];
                var identifierData = GetStringValue(identifierReg, "data");
                
                if (!string.IsNullOrEmpty(identifierData) && (string.IsNullOrEmpty(data.Processor.Architecture) || data.Processor.Architecture == "Unknown"))
                {
                    // Extract architecture from identifier string
                    if (identifierData.Contains("ARM64", StringComparison.OrdinalIgnoreCase) || 
                        identifierData.Contains("AArch64", StringComparison.OrdinalIgnoreCase))
                    {
                        data.Processor.Architecture = "ARM64";
                    }
                    else if (identifierData.Contains("x86", StringComparison.OrdinalIgnoreCase))
                    {
                        data.Processor.Architecture = "x86";
                    }
                    else if (identifierData.Contains("x64", StringComparison.OrdinalIgnoreCase) || 
                             identifierData.Contains("AMD64", StringComparison.OrdinalIgnoreCase))
                    {
                        data.Processor.Architecture = "x64";
                    }
                    
                    _logger.LogDebug("Updated processor architecture from identifier: {Architecture} (from {Identifier})", 
                        data.Processor.Architecture, identifierData);
                }
            }
            
            // Get additional architecture info from registry
            if (osqueryResults.TryGetValue("cpu_architecture_registry", out var archRegistry) && archRegistry.Count > 0)
            {
                var archReg = archRegistry[0];
                var archData = GetStringValue(archReg, "data");
                
                if (!string.IsNullOrEmpty(archData) && (string.IsNullOrEmpty(data.Processor.Architecture) || data.Processor.Architecture == "Unknown"))
                {
                    data.Processor.Architecture = MapCpuArchitecture(archData);
                    _logger.LogDebug("Updated processor architecture from registry: {Architecture}", data.Processor.Architecture);
                }
            }
            
            // CPU speed from registry
            if (osqueryResults.TryGetValue("cpu_speed_registry", out var speedRegistry) && speedRegistry.Count > 0)
            {
                var speedReg = speedRegistry[0];
                var speedData = GetStringValue(speedReg, "data");
                
                if (!string.IsNullOrEmpty(speedData) && int.TryParse(speedData, out var mhzSpeed) && data.Processor.BaseSpeed == 0)
                {
                    data.Processor.BaseSpeed = Math.Round(mhzSpeed / 1000.0, 2); // Convert MHz to GHz and round to 2 decimal places
                    _logger.LogDebug("Updated processor speed from registry: {Speed}GHz", data.Processor.BaseSpeed);
                }
            }

            // Check system_info_extended for manufacturer and model if not found in system_info
            if (osqueryResults.TryGetValue("system_info_extended", out var systemInfoExtended) && systemInfoExtended.Count > 0)
            {
                var info = systemInfoExtended[0];
                
                // Extract manufacturer and model from system_info_extended
                if (string.IsNullOrEmpty(data.Manufacturer))
                {
                    data.Manufacturer = GetStringValue(info, "hardware_vendor");
                }
                if (string.IsNullOrEmpty(data.Model))
                {
                    data.Model = CleanModelName(GetStringValue(info, "hardware_model"), data.Manufacturer);
                }
                
                _logger.LogDebug("Hardware system info extended extracted - Manufacturer: '{Manufacturer}', Model: '{Model}'", 
                    data.Manufacturer, data.Model);
            }
            
            // ALWAYS attempt direct osquery fallback for manufacturer and model since modular queries are not working
            if (string.IsNullOrEmpty(data.Manufacturer) || string.IsNullOrEmpty(data.Model))
            {
                _logger.LogInformation("Attempting direct osquery for manufacturer/model (bypassing modular system)...");
                
                try
                {
                    // Try direct osquery first
                    var directResult = await _osQueryService.ExecuteQueryAsync("SELECT hardware_vendor, hardware_model FROM system_info;");
                    if (directResult != null)
                    {
                        var directManufacturer = GetStringValue(directResult, "hardware_vendor");
                        var directModel = GetStringValue(directResult, "hardware_model");
                        
                        if (!string.IsNullOrEmpty(directManufacturer) && string.IsNullOrEmpty(data.Manufacturer))
                        {
                            data.Manufacturer = directManufacturer;
                            _logger.LogInformation("Retrieved manufacturer from direct osquery: {Manufacturer}", directManufacturer);
                        }
                        
                        if (!string.IsNullOrEmpty(directModel) && string.IsNullOrEmpty(data.Model))
                        {
                            // Use current manufacturer (may have just been set above) to clean the model
                            data.Model = CleanModelName(directModel, data.Manufacturer);
                            _logger.LogInformation("Retrieved model from direct osquery: {Model}", data.Model);
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Direct osquery fallback failed for manufacturer/model");
                }
            }
            
            // If still empty after direct osquery, try WMI as final fallback
            if (string.IsNullOrEmpty(data.Manufacturer) || string.IsNullOrEmpty(data.Model))
            {
                _logger.LogInformation("Attempting WMI fallback for manufacturer/model...");
                
                try
                {
                    if (string.IsNullOrEmpty(data.Manufacturer))
                    {
                        var wmiManufacturer = await _wmiHelperService.QueryWmiSingleValueAsync<string>("SELECT Manufacturer FROM Win32_ComputerSystem", "Manufacturer");
                        if (!string.IsNullOrEmpty(wmiManufacturer))
                        {
                            data.Manufacturer = wmiManufacturer;
                            _logger.LogInformation("Retrieved manufacturer from WMI: {Manufacturer}", wmiManufacturer);
                        }
                    }
                    
                    if (string.IsNullOrEmpty(data.Model))
                    {
                        var wmiModel = await _wmiHelperService.QueryWmiSingleValueAsync<string>("SELECT Model FROM Win32_ComputerSystem", "Model");
                        if (!string.IsNullOrEmpty(wmiModel))
                        {
                            // Use current manufacturer to clean the model
                            data.Model = CleanModelName(wmiModel, data.Manufacturer);
                            _logger.LogInformation("Retrieved model from WMI: {Model}", data.Model);
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "WMI fallback failed for manufacturer/model");
                }
            }

            // Process memory devices
            if (osqueryResults.TryGetValue("memory_devices", out var memoryDevices))
            {
                _logger.LogDebug("Processing {Count} memory modules", memoryDevices.Count);
                
                foreach (var memory in memoryDevices)
                {
                    var rawType = GetStringValue(memory, "memory_type");
                    var partNumber = GetStringValue(memory, "part_number");
                    var memoryType = MapMemoryType(rawType);
                    
                    // If memory type is unknown, try to infer from part number
                    if (memoryType == "Unknown" && !string.IsNullOrEmpty(partNumber))
                    {
                        memoryType = InferMemoryTypeFromPartNumber(partNumber);
                        _logger.LogDebug("Inferred memory type from part number: {Type} (part: {PartNumber})", memoryType, partNumber);
                    }
                    
                    var module = new MemoryModule
                    {
                        Location = GetStringValue(memory, "device_locator"),
                        Manufacturer = CleanManufacturerName(GetStringValue(memory, "manufacturer")),
                        Type = memoryType,
                        Capacity = GetLongValue(memory, "size"),
                        Speed = GetIntValue(memory, "configured_clock_speed")
                    };

                    if (module.Capacity > 0) // Only add valid memory modules
                    {
                        data.Memory.Modules.Add(module);
                        _logger.LogDebug("Added memory module - Location: {Location}, Size: {Size}MB, Type: {Type} (raw: {RawType}, part: {PartNumber})", 
                            module.Location, module.Capacity / (1024 * 1024), module.Type, rawType, partNumber);
                    }
                }
            }

            // Enhanced memory type detection from additional sources
            if (osqueryResults.TryGetValue("memory_type_wmi", out var memoryTypeWmi))
            {
                _logger.LogDebug("Processing enhanced memory type information from WMI");
                
                foreach (var memory in memoryTypeWmi)
                {
                    var deviceLocator = GetStringValue(memory, "device_locator");
                    var memoryType = GetStringValue(memory, "memory_type");
                    var mappedType = MapMemoryType(memoryType);
                    
                    // Update existing memory module types if they're unknown
                    foreach (var module in data.Memory.Modules)
                    {
                        if (module.Location == deviceLocator && (module.Type == "Unknown" || string.IsNullOrEmpty(module.Type)))
                        {
                            module.Type = mappedType;
                            _logger.LogDebug("Updated memory type from WMI for {Location}: {Type} (raw: {RawType})", 
                                deviceLocator, mappedType, memoryType);
                            break;
                        }
                    }
                }
            }

            // Check for SMBIOS memory type information
            if (osqueryResults.TryGetValue("memory_type_smbios", out var memoryTypeSmbios))
            {
                _logger.LogDebug("Processing SMBIOS memory type information");
                
                foreach (var memory in memoryTypeSmbios)
                {
                    var deviceLocator = GetStringValue(memory, "device_locator");
                    var memoryType = GetStringValue(memory, "memory_type");
                    var mappedType = MapMemoryType(memoryType);
                    
                    // Update existing memory module types if they're unknown
                    foreach (var module in data.Memory.Modules)
                    {
                        if (module.Location == deviceLocator && (module.Type == "Unknown" || string.IsNullOrEmpty(module.Type)))
                        {
                            module.Type = mappedType;
                            _logger.LogDebug("Updated memory type from SMBIOS for {Location}: {Type} (raw: {RawType})", 
                                deviceLocator, mappedType, memoryType);
                            break;
                        }
                    }
                }
            }

            // WMI fallback for memory type detection if still unknown
            foreach (var module in data.Memory.Modules.Where(m => m.Type == "Unknown" || string.IsNullOrEmpty(m.Type)))
            {
                try
                {
                    // Try SMBIOSMemoryType first - this has better type mappings than MemoryType
                    var smbiosMemoryType = await _wmiHelperService.QueryWmiSingleValueAsync<int>(
                        $"SELECT SMBIOSMemoryType FROM Win32_PhysicalMemory WHERE DeviceLocator = '{module.Location}'", 
                        "SMBIOSMemoryType");
                    
                    if (smbiosMemoryType > 0)
                    {
                        module.Type = MapMemoryType(smbiosMemoryType.ToString());
                        _logger.LogDebug("Updated memory type from SMBIOSMemoryType for {Location}: {Type} (raw: {RawType})", 
                            module.Location, module.Type, smbiosMemoryType);
                    }
                    
                    // If still unknown, try legacy MemoryType field
                    if (module.Type == "Unknown" || string.IsNullOrEmpty(module.Type))
                    {
                        var wmiMemoryType = await _wmiHelperService.QueryWmiSingleValueAsync<string>(
                            $"SELECT MemoryType FROM Win32_PhysicalMemory WHERE DeviceLocator = '{module.Location}'", 
                            "MemoryType");
                        
                        if (!string.IsNullOrEmpty(wmiMemoryType) && wmiMemoryType != "0")
                        {
                            module.Type = MapMemoryType(wmiMemoryType);
                            _logger.LogDebug("Updated memory type from WMI fallback for {Location}: {Type} (raw: {RawType})", 
                                module.Location, module.Type, wmiMemoryType);
                        }
                    }
                    
                    // If still unknown, try to get part number and infer type
                    if (module.Type == "Unknown" || string.IsNullOrEmpty(module.Type))
                    {
                        var partNumber = await _wmiHelperService.QueryWmiSingleValueAsync<string>(
                            $"SELECT PartNumber FROM Win32_PhysicalMemory WHERE DeviceLocator = '{module.Location}'", 
                            "PartNumber");
                        
                        if (!string.IsNullOrEmpty(partNumber))
                        {
                            var inferredType = InferMemoryTypeFromPartNumber(partNumber);
                            if (inferredType != "Unknown")
                            {
                                module.Type = inferredType;
                                _logger.LogDebug("Inferred memory type from part number for {Location}: {Type} (part: {PartNumber})", 
                                    module.Location, module.Type, partNumber);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to query WMI for memory type at location {Location}", module.Location);
                }
            }

            // Registry-based memory type detection fallback
            if (osqueryResults.TryGetValue("memory_type_registry", out var memoryTypeRegistry))
            {
                foreach (var module in data.Memory.Modules.Where(m => m.Type == "Unknown" || string.IsNullOrEmpty(m.Type)))
                {
                    foreach (var regEntry in memoryTypeRegistry)
                    {
                        var regData = GetStringValue(regEntry, "data");
                        if (!string.IsNullOrEmpty(regData))
                        {
                            // Try to infer memory type from registry data
                            if (regData.Contains("DDR5", StringComparison.OrdinalIgnoreCase))
                            {
                                module.Type = "DDR5";
                                _logger.LogDebug("Inferred DDR5 from registry data for {Location}", module.Location);
                                break;
                            }
                            else if (regData.Contains("DDR4", StringComparison.OrdinalIgnoreCase))
                            {
                                module.Type = "DDR4";
                                _logger.LogDebug("Inferred DDR4 from registry data for {Location}", module.Location);
                                break;
                            }
                            else if (regData.Contains("LPDDR5", StringComparison.OrdinalIgnoreCase))
                            {
                                module.Type = "LPDDR5";
                                _logger.LogDebug("Inferred LPDDR5 from registry data for {Location}", module.Location);
                                break;
                            }
                            else if (regData.Contains("LPDDR4", StringComparison.OrdinalIgnoreCase))
                            {
                                module.Type = "LPDDR4";
                                _logger.LogDebug("Inferred LPDDR4 from registry data for {Location}", module.Location);
                                break;
                            }
                        }
                    }
                }
            }
            
            // Speed-based memory type inference fallback for older systems
            // This is a last resort when WMI and registry don't return memory type
            foreach (var module in data.Memory.Modules.Where(m => m.Type == "Unknown" || string.IsNullOrEmpty(m.Type)))
            {
                var speed = module.Speed;
                if (speed > 0)
                {
                    var inferredType = InferMemoryTypeFromSpeed(speed);
                    if (inferredType != "Unknown")
                    {
                        module.Type = inferredType;
                        _logger.LogDebug("Inferred memory type from speed for {Location}: {Type} (speed: {Speed}MHz)", 
                            module.Location, module.Type, speed);
                    }
                }
            }

            // Process disk info from multiple sources - physical disks (disk_info) are the
            // authoritative source so the fleet reports hardware identity (model, serial),
            // not logical volumes
            var processedDisks = new HashSet<string>(); // Track processed disks to avoid duplicates
            var logicalDriveData = new Dictionary<string, long>(); // Store free space data
            var logicalDriveDetails = new List<(string DriveId, long Size, long FreeSpace, string FileSystem)>();

            // Gather logical drive data first (free space only exists at the volume level),
            // but do not emit StorageDevice entries yet - physical disks take precedence below
            if (osqueryResults.TryGetValue("logical_drives_extended", out var logicalDrivesExtended))
            {
                _logger.LogDebug("Processing {Count} logical drives with free space", logicalDrivesExtended.Count);

                foreach (var drive in logicalDrivesExtended)
                {
                    var driveId = GetStringValue(drive, "device_id");
                    var freeSpace = GetLongValue(drive, "free_space");
                    var size = GetLongValue(drive, "size");
                    var fileSystem = GetStringValue(drive, "file_system");

                    if (!string.IsNullOrEmpty(driveId) && size > 0)
                    {
                        logicalDriveData[driveId] = freeSpace;
                        logicalDriveDetails.Add((driveId, size, freeSpace, fileSystem));
                    }
                }
            }

            // Also get logical drive information from the original query as fallback
            if (osqueryResults.TryGetValue("logical_drives", out var logicalDrives))
            {
                foreach (var drive in logicalDrives)
                {
                    var driveId = GetStringValue(drive, "device_id");
                    var freeSpace = GetLongValue(drive, "free_space");
                    if (!string.IsNullOrEmpty(driveId) && freeSpace > 0 && !logicalDriveData.ContainsKey(driveId))
                    {
                        logicalDriveData[driveId] = freeSpace;
                    }
                }
                _logger.LogDebug("Loaded free space data for {Count} logical drives", logicalDriveData.Count);
            }

            // Process physical disk information - authoritative
            if (osqueryResults.TryGetValue("disk_info", out var diskInfo))
            {
                _logger.LogDebug("Processing {Count} storage devices from disk_info", diskInfo.Count);

                // Map drive letters to physical disk numbers so volume free space can be
                // attributed to the disk it lives on (osquery has no partition-to-disk table)
                var driveLetterToDisk = await GetDriveLetterToDiskMapAsync();

                // osquery's disk_info.type reports the WMI InterfaceType, which is "SCSI" for
                // NVMe and for USB mass storage alike - it cannot tell an internal drive from
                // an external one. Get-PhysicalDisk carries the real bus.
                var diskBusTypes = await GetDiskBusTypeMapAsync();

                foreach (var disk in diskInfo)
                {
                    var diskName = GetStringValue(disk, "name");
                    var diskModel = GetStringValue(disk, "hardware_model");
                    var diskKey = $"{diskName}_{diskModel}";

                    if (!processedDisks.Contains(diskKey))
                    {
                        var diskType = GetStringValue(disk, "type"); // Interface type: IDE, SCSI, USB
                        var diskIndex = ParseDiskIndex(disk);
                        diskBusTypes.TryGetValue(diskIndex, out var busType);

                        // Fall back to the interface column only when the bus is unavailable,
                        // so a machine without Get-PhysicalDisk is no worse off than before.
                        var isRemovable = !string.IsNullOrEmpty(busType)
                            ? RemovableBusTypes.Contains(busType)
                            : diskType?.Contains("USB", StringComparison.OrdinalIgnoreCase) == true;

                        var storage = new StorageDevice
                        {
                            Name = !string.IsNullOrEmpty(diskModel) ? diskModel : diskName,
                            Model = diskModel ?? string.Empty,
                            SerialNumber = NormalizeSerial(GetStringValue(disk, "serial")),
                            Type = DetermineStorageType(
                                string.IsNullOrEmpty(busType) ? diskType : busType,
                                diskModel ?? diskName),
                            Capacity = GetLongValue(disk, "disk_size"),
                            Interface = string.IsNullOrEmpty(busType)
                                ? CleanInterfaceName(GetStringValue(disk, "manufacturer"))
                                : busType,
                            IsInternal = !isRemovable,
                            Health = "Unknown" // Will be updated if SMART data is available
                        };

                        // Attribute volume free space to this disk via the partition map
                        if (diskIndex >= 0 && driveLetterToDisk.Count > 0)
                        {
                            foreach (var kvp in logicalDriveData)
                            {
                                var letter = kvp.Key.TrimEnd(':', '\\').ToUpperInvariant();
                                if (driveLetterToDisk.TryGetValue(letter, out var mappedDisk) && mappedDisk == diskIndex)
                                {
                                    storage.FreeSpace += kvp.Value;
                                    storage.VolumeLetters.Add(letter);
                                }
                            }
                        }

                        // Only add storage devices with valid capacity (> 1GB to avoid system artifacts)
                        if (storage.Capacity > 1000000000) // Minimum 1GB to be considered a real storage device
                        {
                            data.Storage.Add(storage);
                            processedDisks.Add(diskKey);
                            _logger.LogDebug("Added physical disk from disk_info - Model: {Model}, Serial: {Serial}, Size: {Size}, Free: {Free}",
                                storage.Model, storage.SerialNumber, FormatStorageSize(storage.Capacity), FormatStorageSize(storage.FreeSpace));
                        }
                        else
                        {
                            _logger.LogDebug("Filtered out storage device with insufficient capacity - Name: {Name}, Capacity: {Capacity}",
                                storage.Name, storage.Capacity);
                        }
                    }
                }

                // Single-disk machines: when the partition map was unavailable, all volume
                // free space necessarily belongs to the one internal disk
                var internalDisks = data.Storage.Where(s => s.IsInternal).ToList();
                if (internalDisks.Count == 1 && internalDisks[0].FreeSpace == 0 && logicalDriveData.Count > 0)
                {
                    internalDisks[0].FreeSpace = logicalDriveData.Values.Sum();
                }
            }

            // Fall back to logical volumes only when no physical disk was usable, so VMs and
            // exotic controllers still report storage
            if (data.Storage.Count == 0)
            {
                foreach (var (driveId, size, freeSpace, fileSystem) in logicalDriveDetails)
                {
                    if (driveId.Length >= 2 && driveId.Contains(":") && !driveId.Contains("\\Device\\") &&
                        size > 1000000000 && freeSpace > 0) // Minimum 1GB and has free space
                    {
                        data.Storage.Add(new StorageDevice
                        {
                            Name = $"Drive {driveId}",
                            Type = DetermineStorageType("", fileSystem),
                            Capacity = size,
                            FreeSpace = freeSpace,
                            Interface = "Logical Drive",
                            Health = freeSpace > 0 ? "Good" : "Unknown",
                            VolumeLetters = { driveId.TrimEnd(':', '\\').ToUpperInvariant() }
                        });

                        _logger.LogDebug("Added storage from logical drives (fallback) - Drive: {Drive}, Size: {Size}, Free: {Free}",
                            driveId, FormatStorageSize(size), FormatStorageSize(freeSpace));
                    }
                }
            }
            
            // Skip physical_disk_performance - it doesn't have capacity data and creates ghost drives with 0 capacity
            // We already have comprehensive storage info from logical_drives_extended and disk_info
            if (osqueryResults.TryGetValue("physical_disk_performance", out var physicalDisks))
            {
                _logger.LogDebug("Skipping {Count} entries from physical_disk_performance (no capacity data - creates ghost drives)", physicalDisks.Count);
            }
            
            // Finally try WMI disk drives as fallback
            if (osqueryResults.TryGetValue("wmi_disk_drives", out var wmiDisks) && data.Storage.Count == 0)
            {
                _logger.LogDebug("Processing {Count} storage devices from WMI (fallback)", wmiDisks.Count);
                
                foreach (var disk in wmiDisks)
                {
                    var storage = new StorageDevice
                    {
                        Name = GetStringValue(disk, "model"),
                        Type = GetStringValue(disk, "media_type"),
                        Capacity = GetLongValue(disk, "size"),
                        Interface = GetStringValue(disk, "interface_type"),
                        Health = "Unknown"
                    };

                    // Only add storage devices with valid capacity (> 1GB)
                    if (storage.Capacity > 1000000000)
                    {
                        data.Storage.Add(storage);
                        _logger.LogDebug("Added storage device from WMI - Name: {Name}, Size: {Size} ({FormattedSize})", 
                            storage.Name, storage.Capacity, FormatStorageSize(storage.Capacity));
                    }
                    else
                    {
                        _logger.LogDebug("Filtered out WMI storage device with insufficient capacity - Name: {Name}, Capacity: {Capacity}", 
                            storage.Name, storage.Capacity);
                    }
                }
            }

            // Process graphics info from multiple sources - prioritize discrete GPUs over integrated
            if (osqueryResults.TryGetValue("video_info", out var videoInfo) && videoInfo.Count > 0)
            {
                // Find the best GPU - prioritize discrete over integrated
                Dictionary<string, object>? selectedGpu = null;
                bool isDiscreteGpu = false;
                
                foreach (var video in videoInfo)
                {
                    var model = GetStringValue(video, "model");
                    var manufacturer = GetStringValue(video, "manufacturer");
                    
                    // Check if this is a discrete GPU (NVIDIA, AMD Radeon, etc.)
                    var isDiscrete = IsDiscreteGpu(model, manufacturer);
                    
                    // Use this GPU if:
                    // 1. We haven't selected one yet, OR
                    // 2. This is discrete and current selection is not
                    if (selectedGpu == null || (isDiscrete && !isDiscreteGpu))
                    {
                        selectedGpu = video;
                        isDiscreteGpu = isDiscrete;
                        _logger.LogDebug("GPU candidate: {Model} (Discrete: {IsDiscrete})", model, isDiscrete);
                    }
                }
                
                if (selectedGpu != null)
                {
                    data.Graphics.Name = CleanProductName(GetStringValue(selectedGpu, "model"));
                    data.Graphics.Manufacturer = CleanManufacturerName(GetStringValue(selectedGpu, "manufacturer"));
                    data.Graphics.MemorySize = 0; // video_info doesn't have memory size in this osquery version
                    data.Graphics.DriverVersion = GetStringValue(selectedGpu, "driver_version");
                    data.Graphics.DriverDate = GetDateTimeValue(selectedGpu, "driver_date");
                    
                    _logger.LogDebug("Selected GPU: {Name}, Manufacturer: {Manufacturer}, Discrete: {IsDiscrete}", 
                        data.Graphics.Name, data.Graphics.Manufacturer, isDiscreteGpu);
                }
            }
            
            // Enhance graphics info from registry if needed - PRIORITIZE discrete GPUs over integrated
            // The registry contains ALL GPUs, while video_info may only return the primary display adapter
            if (osqueryResults.TryGetValue("graphics_registry", out var graphicsRegistry) && graphicsRegistry.Count > 0)
            {
                string? discreteGpuName = null;
                string? discreteGpuPath = null;
                string? firstGpuName = null;
                
                foreach (var gfxReg in graphicsRegistry)
                {
                    var registryDesc = CleanProductName(GetStringValue(gfxReg, "data"));
                    var registryPath = GetStringValue(gfxReg, "path");
                    
                    if (string.IsNullOrEmpty(registryDesc))
                        continue;
                    
                    // Track first valid GPU as fallback
                    if (firstGpuName == null)
                        firstGpuName = registryDesc;
                    
                    // Check if this is a discrete GPU
                    if (IsDiscreteGpu(registryDesc, "") && discreteGpuName == null)
                    {
                        discreteGpuName = registryDesc;
                        discreteGpuPath = registryPath;
                        _logger.LogInformation("Found discrete GPU in registry: {GpuName} at {Path}", registryDesc, registryPath);
                    }
                    else
                    {
                        _logger.LogDebug("Found GPU in registry: {GpuName} at {Path}", registryDesc, registryPath);
                    }
                }
                
                // Use discrete GPU if found, otherwise keep what video_info selected, or use first from registry
                if (!string.IsNullOrEmpty(discreteGpuName))
                {
                    // Discrete GPU found - override whatever video_info selected
                    var wasIntegrated = !IsDiscreteGpu(data.Graphics.Name ?? "", data.Graphics.Manufacturer ?? "");
                    if (wasIntegrated || string.IsNullOrEmpty(data.Graphics.Name))
                    {
                        data.Graphics.Name = discreteGpuName;
                        // Determine manufacturer from name
                        if (discreteGpuName.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase) || 
                            discreteGpuName.Contains("GeForce", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Graphics.Manufacturer = "NVIDIA";
                        }
                        else if (discreteGpuName.Contains("AMD", StringComparison.OrdinalIgnoreCase) || 
                                 discreteGpuName.Contains("Radeon", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Graphics.Manufacturer = "AMD";
                        }
                        _logger.LogInformation("Overriding GPU selection with discrete GPU from registry: {GpuName}", discreteGpuName);
                    }
                }
                else if (string.IsNullOrEmpty(data.Graphics.Name) && !string.IsNullOrEmpty(firstGpuName))
                {
                    data.Graphics.Name = firstGpuName;
                    _logger.LogDebug("Updated graphics name from registry (fallback): {GraphicsName}", firstGpuName);
                }
            }

            // Resolve generic GPU names by querying the actual display driver
            // osquery reports "Radeon Graphics Processor (0xNNNN)" instead of actual model
            await ResolveGpuNameAsync(data);

            // For AMD APUs: if the GPU name is still generic ("Radeon" or "AMD Radeon Graphics"),
            // extract the specific iGPU model from the raw CPU brand string (before it was cleaned).
            // e.g. "AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics" -> GPU = "Radeon 780M"
            var gpuName = data.Graphics.Name ?? "";
            if (gpuName.Equals("Radeon", StringComparison.OrdinalIgnoreCase) ||
                gpuName.Equals("AMD Radeon Graphics", StringComparison.OrdinalIgnoreCase))
            {
                // Read raw CPU brand from osquery system_info (uncleaned)
                string rawCpuBrand = "";
                if (osqueryResults.TryGetValue("system_info", out var sysInfo) && sysInfo.Count > 0)
                    rawCpuBrand = GetStringValue(sysInfo[0], "cpu_brand");
                if (string.IsNullOrEmpty(rawCpuBrand) && osqueryResults.TryGetValue("cpu_info", out var cpuInfoFallback) && cpuInfoFallback.Count > 0)
                    rawCpuBrand = GetStringValue(cpuInfoFallback[0], "model");

                // Match "w/ Radeon 780M Graphics" or "w/ Radeon 8060S" but NOT "with Radeon Graphics" (no model)
                var match = System.Text.RegularExpressions.Regex.Match(
                    rawCpuBrand, @"w(?:ith|/)\s+Radeon\s+(\w+)(?:\s+Graphics)?$",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                if (match.Success)
                {
                    var extracted = match.Groups[1].Value.Trim();
                    if (!string.IsNullOrEmpty(extracted) &&
                        !extracted.Equals("Graphics", StringComparison.OrdinalIgnoreCase))
                    {
                        data.Graphics.Name = $"Radeon {extracted}";
                        _logger.LogInformation("Enriched GPU name from CPU string: {GpuName}", data.Graphics.Name);
                    }
                }
            }
            
            // Get graphics memory from QWORD registry first (64-bit value for GPUs with >4GB VRAM like RTX 3080)
            if (osqueryResults.TryGetValue("graphics_memory_qword_registry", out var graphicsMemoryQwordRegistry) && 
                graphicsMemoryQwordRegistry.Count > 0 && data.Graphics.MemorySize == 0)
            {
                foreach (var memReg in graphicsMemoryQwordRegistry)
                {
                    var memoryData = GetStringValue(memReg, "data");
                    if (!string.IsNullOrEmpty(memoryData) && long.TryParse(memoryData, out var memoryBytes) && memoryBytes > 0)
                    {
                        data.Graphics.MemorySize = ConvertBytesToGB(memoryBytes);
                        _logger.LogDebug("Updated graphics memory from QWORD registry: {Memory}GB (raw: {Raw})", data.Graphics.MemorySize, memoryBytes);
                        break;
                    }
                }
            }
            
            // Get graphics memory from registry if not available (32-bit fallback for older GPUs)
            if (osqueryResults.TryGetValue("graphics_memory_registry", out var graphicsMemoryRegistry) && 
                graphicsMemoryRegistry.Count > 0 && data.Graphics.MemorySize == 0)
            {
                foreach (var memReg in graphicsMemoryRegistry)
                {
                    var memoryData = GetStringValue(memReg, "data");
                    if (!string.IsNullOrEmpty(memoryData) && long.TryParse(memoryData, out var memoryBytes))
                    {
                        data.Graphics.MemorySize = ConvertBytesToGB(memoryBytes);
                        _logger.LogDebug("Updated graphics memory from registry: {Memory}GB (raw: {Raw})", data.Graphics.MemorySize, memoryBytes);
                        break;
                    }
                }
            }

            // Try alternative graphics memory registry paths
            if (data.Graphics.MemorySize == 0)
            {
                if (osqueryResults.TryGetValue("graphics_memory_alternative_registry", out var altMemoryRegistry) && altMemoryRegistry.Count > 0)
                {
                    foreach (var memReg in altMemoryRegistry)
                    {
                        var memoryData = GetStringValue(memReg, "data");
                        if (!string.IsNullOrEmpty(memoryData) && long.TryParse(memoryData, out var memoryBytes))
                        {
                            data.Graphics.MemorySize = ConvertBytesToGB(memoryBytes);
                            _logger.LogDebug("Updated graphics memory from alternative registry: {Memory}GB (raw: {Raw})", data.Graphics.MemorySize, memoryBytes);
                            break;
                        }
                    }
                }
            }

            // Try DWORD graphics memory registry path
            if (data.Graphics.MemorySize == 0)
            {
                if (osqueryResults.TryGetValue("graphics_memory_dword_registry", out var dwordMemoryRegistry) && dwordMemoryRegistry.Count > 0)
                {
                    foreach (var memReg in dwordMemoryRegistry)
                    {
                        var memoryData = GetStringValue(memReg, "data");
                        if (!string.IsNullOrEmpty(memoryData) && long.TryParse(memoryData, out var memoryBytes))
                        {
                            data.Graphics.MemorySize = ConvertBytesToGB(memoryBytes);
                            _logger.LogDebug("Updated graphics memory from DWORD registry: {Memory}GB (raw: {Raw})", data.Graphics.MemorySize, memoryBytes);
                            break;
                        }
                    }
                }
            }

            // Try WMI for graphics memory
            if (data.Graphics.MemorySize == 0)
            {
                if (osqueryResults.TryGetValue("graphics_memory_wmi", out var wmiMemory) && wmiMemory.Count > 0)
                {
                    foreach (var gfx in wmiMemory)
                    {
                        var memoryData = GetStringValue(gfx, "data");
                        if (!string.IsNullOrEmpty(memoryData) && long.TryParse(memoryData, out var memoryBytes))
                        {
                            data.Graphics.MemorySize = ConvertBytesToGB(memoryBytes);
                            _logger.LogDebug("Updated graphics memory from WMI: {Memory}GB (raw: {Raw})", data.Graphics.MemorySize, memoryBytes);
                            break;
                        }
                    }
                }
            }

            // Try dedicated video memory from registry
            if (data.Graphics.MemorySize == 0)
            {
                if (osqueryResults.TryGetValue("graphics_memory_dxdiag", out var dxdiagMemory) && dxdiagMemory.Count > 0)
                {
                    foreach (var gfx in dxdiagMemory)
                    {
                        var memoryData = GetStringValue(gfx, "data");
                        if (!string.IsNullOrEmpty(memoryData) && long.TryParse(memoryData, out var memoryBytes))
                        {
                            data.Graphics.MemorySize = ConvertBytesToGB(memoryBytes);
                            _logger.LogDebug("Updated graphics memory from DxDiag registry: {Memory}GB (raw: {Raw})", data.Graphics.MemorySize, memoryBytes);
                            break;
                        }
                    }
                }
            }

            // WMI fallback for graphics memory if still not found
            if (data.Graphics.MemorySize == 0)
            {
                try
                {
                    var wmiGraphicsMemory = await _wmiHelperService.QueryWmiSingleValueAsync<long>(
                        "SELECT AdapterRAM FROM Win32_VideoController WHERE AdapterRAM IS NOT NULL", 
                        "AdapterRAM");
                    
                    if (wmiGraphicsMemory > 0)
                    {
                        data.Graphics.MemorySize = ConvertBytesToGB(wmiGraphicsMemory);
                        _logger.LogDebug("Updated graphics memory from WMI fallback: {Memory}GB (raw: {Raw})", data.Graphics.MemorySize, wmiGraphicsMemory);
                    }
                    else
                    {
                        // For ARM-based systems like Qualcomm, shared memory may not be reported
                        // Estimate based on system memory for integrated graphics
                        if (data.Graphics.Name?.Contains("Qualcomm", StringComparison.OrdinalIgnoreCase) == true ||
                            data.Graphics.Name?.Contains("Adreno", StringComparison.OrdinalIgnoreCase) == true)
                        {
                            // Estimate 1/8 of system memory as shared graphics memory for ARM systems
                            var estimatedGraphicsMemory = ConvertBytesToGB(data.Memory.TotalPhysical / 8);
                            data.Graphics.MemorySize = estimatedGraphicsMemory;
                            _logger.LogDebug("Estimated graphics memory for ARM system: {Memory}GB", estimatedGraphicsMemory);
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to query WMI for graphics memory");
                    
                    // Fallback estimation for ARM systems
                    if (data.Graphics.Name?.Contains("Qualcomm", StringComparison.OrdinalIgnoreCase) == true ||
                        data.Graphics.Name?.Contains("Adreno", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        var estimatedGraphicsMemory = ConvertBytesToGB(data.Memory.TotalPhysical / 8);
                        data.Graphics.MemorySize = estimatedGraphicsMemory;
                        _logger.LogDebug("Fallback estimated graphics memory for ARM system: {Memory}GB", estimatedGraphicsMemory);
                    }
                }
            }

            // Get graphics driver version from registry if not available
            if (osqueryResults.TryGetValue("graphics_driver_registry", out var driverVersionRegistry) && 
                driverVersionRegistry.Count > 0 && string.IsNullOrEmpty(data.Graphics.DriverVersion))
            {
                foreach (var driverReg in driverVersionRegistry)
                {
                    var driverVersion = GetStringValue(driverReg, "data");
                    if (!string.IsNullOrEmpty(driverVersion))
                    {
                        data.Graphics.DriverVersion = driverVersion;
                        _logger.LogDebug("Updated graphics driver version from registry: {DriverVersion}", driverVersion);
                        break;
                    }
                }
            }

            // Get graphics driver date from registry if not available
            if (osqueryResults.TryGetValue("graphics_driver_date_registry", out var driverDateRegistry) && 
                driverDateRegistry.Count > 0 && !data.Graphics.DriverDate.HasValue)
            {
                foreach (var dateReg in driverDateRegistry)
                {
                    var driverDateStr = GetStringValue(dateReg, "data");
                    if (!string.IsNullOrEmpty(driverDateStr) && DateTime.TryParse(driverDateStr, out var driverDate))
                    {
                        data.Graphics.DriverDate = driverDate;
                        _logger.LogDebug("Updated graphics driver date from registry: {DriverDate}", driverDate);
                        break;
                    }
                }
            }

            // Final GPU name cleanup - remove manufacturer prefix from name
            // e.g., "NVIDIA GeForce RTX 3080" -> "GeForce RTX 3080"
            if (!string.IsNullOrEmpty(data.Graphics.Name))
            {
                data.Graphics.Name = CleanGpuName(data.Graphics.Name, data.Graphics.Manufacturer);
                _logger.LogDebug("Cleaned GPU name: {Name}, Manufacturer: {Manufacturer}", data.Graphics.Name, data.Graphics.Manufacturer);
            }

            // USB devices are not available in this osquery version
            // Skip USB processing
            
            // Process battery info if available (laptops)
            if (osqueryResults.TryGetValue("battery", out var batteryInfo) && batteryInfo.Count > 0)
            {
                var battery = batteryInfo[0];
                
                data.Battery = new BatteryInfo
                {
                    ChargePercent = GetIntValue(battery, "percent_remaining"),
                    IsCharging = GetStringValue(battery, "charging").ToLower() == "charging",
                    CycleCount = GetIntValue(battery, "cycle_count"),
                    Health = "Unknown"
                };
                
                // Calculate estimated runtime and health if available
                var currentCapacity = GetLongValue(battery, "current_capacity");
                var maxCapacity = GetLongValue(battery, "max_capacity");
                var chargePercent = data.Battery.ChargePercent;
                
                if (maxCapacity > 0 && currentCapacity > 0)
                {
                    var healthPercent = (double)currentCapacity / maxCapacity * 100;
                    data.Battery.Health = healthPercent > 80 ? "Good" : healthPercent > 60 ? "Fair" : "Poor";
                    
                    // Estimate runtime based on current charge and typical usage
                    // This is a rough calculation - actual runtime varies greatly based on usage
                    if (chargePercent > 0 && !data.Battery.IsCharging)
                    {
                        // Assume typical laptop power consumption leads to 4-8 hours on full charge
                        // Scale based on current charge percentage and battery health
                        var baseHours = 6.0; // Conservative estimate for average laptop
                        var adjustedHours = baseHours * (chargePercent / 100.0) * (healthPercent / 100.0);
                        
                        if (adjustedHours > 0.1) // Only set if we have a reasonable estimate
                        {
                            data.Battery.EstimatedRuntime = TimeSpan.FromHours(adjustedHours);
                        }
                    }
                }
                
                _logger.LogDebug("Battery info - Charge: {Charge}%, Health: {Health}, EstimatedRuntime: {Runtime}", 
                    data.Battery.ChargePercent, data.Battery.Health, 
                    data.Battery.EstimatedRuntime?.ToString(@"hh\:mm") ?? "Unknown");
            }

            // Process thermal info if available
            if (osqueryResults.TryGetValue("thermal_info", out var thermalInfo) && thermalInfo.Count > 0)
            {
                data.Thermal = new ThermalInfo();
                
                foreach (var sensor in thermalInfo)
                {
                    var sensorName = GetStringValue(sensor, "name").ToLowerInvariant();
                    var temperature = GetDoubleValue(sensor, "celsius");
                    
                    if (temperature > 0)
                    {
                        if (sensorName.Contains("cpu") && data.Thermal.CpuTemperature == 0)
                        {
                            data.Thermal.CpuTemperature = temperature;
                        }
                        else if (sensorName.Contains("gpu") && data.Thermal.GpuTemperature == 0)
                        {
                            data.Thermal.GpuTemperature = temperature;
                        }
                    }
                }
                
                if (data.Thermal.CpuTemperature > 0 || data.Thermal.GpuTemperature > 0)
                {
                    _logger.LogDebug("Thermal info - CPU: {CpuTemp}°C, GPU: {GpuTemp}°C", 
                        data.Thermal.CpuTemperature, data.Thermal.GpuTemperature);
                }
                else
                {
                    data.Thermal = null; // No useful thermal data
                }
            }

            // Calculate available memory if total is known and not already set from WMI
            if (data.Memory.TotalPhysical > 0 && data.Memory.AvailablePhysical == 0)
            {
                // This is a rough estimation - WMI data is preferred
                data.Memory.AvailablePhysical = data.Memory.TotalPhysical / 4; // Conservative estimate
            }
            
            if (data.Memory.TotalPhysical > 0 && data.Memory.TotalVirtual == 0)
            {
                data.Memory.TotalVirtual = data.Memory.TotalPhysical * 2; // Typical virtual memory size
                data.Memory.AvailableVirtual = data.Memory.TotalVirtual / 2;
            }

            // Process NPU information
            await ProcessNpuInformation(osqueryResults, data);

            // Process Wireless adapter information
            await ProcessWirelessInformation(osqueryResults, data);

            // Process Bluetooth adapter information
            await ProcessBluetoothInformation(osqueryResults, data);

            // Process attached display EDID identity
            await ProcessDisplayInformation(data);

            // Process hierarchical directory storage analysis (respects StorageMode: quick/deep/auto)
            ProcessStorageAnalysisWithMode(osqueryResults, data);

            _logger.LogInformation("Hardware processed - Manufacturer: {Manufacturer}, Model: {Model}, CPU: {CPU}, Memory: {Memory}MB, Storage devices: {StorageCount}, Graphics: {Graphics}, NPU: {NPU}, Wireless: {Wireless}, Bluetooth: {Bluetooth}, Displays: {Displays}",
                data.Manufacturer, data.Model, data.Processor.Name, data.Memory.TotalPhysical / (1024 * 1024), data.Storage.Count, data.Graphics.Name, data.Npu?.Name ?? "None", data.Wireless?.Name ?? "Not Present", data.Bluetooth?.Name ?? "Not Present", data.Displays.Count);

            return data;
        }

        public override async Task<bool> ValidateModuleDataAsync(HardwareData data)
        {
            var baseValid = await base.ValidateModuleDataAsync(data);
            
            // Additional validation for hardware module
            var isValid = baseValid &&
                         data.ModuleId == ModuleId &&
                         !string.IsNullOrEmpty(data.Manufacturer) &&
                         !string.IsNullOrEmpty(data.Model) &&
                         data.Memory.TotalPhysical > 0;

            if (!isValid)
            {
                _logger.LogWarning("Hardware module validation failed for device {DeviceId} - Manufacturer: '{Manufacturer}', Model: '{Model}', Memory: {Memory}",
                    data.DeviceId, data.Manufacturer, data.Model, data.Memory.TotalPhysical);
            }

            return isValid;
        }

        /// <summary>
        /// Format storage size to human-readable format (128 GB, 256 GB, 512 GB, 1 TB, etc.)
        /// Rounds to the nearest common storage size
        /// </summary>
        private string FormatStorageSize(long bytes)
        {
            if (bytes <= 0) return "0 GB";

            // Convert to GB
            double gb = bytes / (1024.0 * 1024.0 * 1024.0);

            // Common storage sizes in GB
            var commonSizes = new[] { 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192 };

            // Find the closest common size
            var closestSize = commonSizes.OrderBy(size => Math.Abs(size - gb)).First();

            // Format as TB if 1024 GB or more
            if (closestSize >= 1024)
            {
                double tb = closestSize / 1024.0;
                return tb == 1 ? "1 TB" : $"{tb:0.#} TB";
            }

            return $"{closestSize} GB";
        }
        
        /// <summary>
        /// Format storage size for directories with exact sizes (not rounded to common sizes)
        /// </summary>
        private string FormatDirectorySize(long bytes)
        {
            if (bytes <= 0) return "0 B";

            string[] sizes = { "B", "KB", "MB", "GB", "TB" };
            double len = bytes;
            int order = 0;
            
            while (len >= 1024 && order < sizes.Length - 1)
            {
                order++;
                len = len / 1024;
            }

            // Format with appropriate precision
            return $"{len:0.##} {sizes[order]}";
        }

        /// <summary>
        /// Calculate percentage of drive, clamped to valid range (0-100%)
        /// Returns 0 if capacity is invalid, and caps at 100% to prevent impossible values
        /// caused by measurement errors or double-counting (e.g., junction points)
        /// </summary>
        private double CalculatePercentageOfDrive(long size, long capacity)
        {
            if (capacity <= 0 || size <= 0) return 0;
            
            double percentage = (double)size / capacity * 100;
            
            // Cap at 100% - any value over 100% indicates measurement error
            // (e.g., junction points causing double-counting)
            if (percentage > 100)
            {
                _logger.LogWarning("Calculated percentage {Percentage:F2}% exceeds 100%, capping to 100% (size: {Size}, capacity: {Capacity})", 
                    percentage, size, capacity);
                return 100.0;
            }
            
            return percentage;
        }

        /// <summary>
        /// Clean manufacturer names by removing trademark symbols and standardizing format
        /// </summary>
        private string CleanManufacturerName(string? manufacturer)
        {
            if (string.IsNullOrEmpty(manufacturer))
                return string.Empty;

            var cleaned = manufacturer
                .Replace("(R)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("(TM)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("®", "")
                .Replace("™", "")
                .Trim();

            // Remove common corporate suffixes (case insensitive)
            // Order matters - check longer suffixes first
            string[] suffixes = { " Corporation", " Corp.", " Corp", " Incorporated", " Inc.", " Inc", " Ltd.", " Ltd", " LLC", " Co.", " Co" };
            foreach (var suffix in suffixes)
            {
                if (cleaned.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    cleaned = cleaned.Substring(0, cleaned.Length - suffix.Length);
                    break; // Only remove one suffix
                }
            }
            
            cleaned = cleaned.Trim();

            // Normalize to Title Case (e.g. LENOVO -> Lenovo)
            // We convert to lower case first because ToTitleCase preserves all-caps words (assuming they are acronyms)
            var textInfo = CultureInfo.CurrentCulture.TextInfo;
            cleaned = textInfo.ToTitleCase(cleaned.ToLower());

            // Fix specific known acronyms that shouldn't be title-cased
            if (cleaned.Equals("Hp", StringComparison.OrdinalIgnoreCase)) return "HP";
            if (cleaned.Equals("Ibm", StringComparison.OrdinalIgnoreCase)) return "IBM";
            if (cleaned.Equals("Msi", StringComparison.OrdinalIgnoreCase)) return "MSI";
            if (cleaned.Equals("Amd", StringComparison.OrdinalIgnoreCase)) return "AMD";
            
            return cleaned;
        }

        /// <summary>
        /// Extract processor manufacturer from CPU brand string
        /// Handles patterns like "13th Gen Intel Core i9-13900K" where manufacturer is not the first word
        /// </summary>
        private string ExtractProcessorManufacturer(string cpuBrand)
        {
            if (string.IsNullOrEmpty(cpuBrand))
                return string.Empty;

            var upperBrand = cpuBrand.ToUpperInvariant();
            
            // Check for known processor manufacturers in the string
            if (upperBrand.Contains("INTEL"))
                return "Intel";
            if (upperBrand.Contains("AMD"))
                return "AMD";
            if (upperBrand.Contains("QUALCOMM") || upperBrand.Contains("SNAPDRAGON"))
                return "Qualcomm";
            if (upperBrand.Contains("APPLE"))
                return "Apple";
            if (upperBrand.Contains("ARM"))
                return "ARM";
            if (upperBrand.Contains("NVIDIA"))
                return "NVIDIA";
            if (upperBrand.Contains("MEDIATEK"))
                return "MediaTek";
            if (upperBrand.Contains("SAMSUNG"))
                return "Samsung";
            
            // Fallback: use first word (cleaned)
            return CleanManufacturerName(cpuBrand.Split(' ')[0]);
        }

        /// <summary>
        /// Clean product names by removing trademark symbols and standardizing format
        /// </summary>
        /// <summary>
        /// Resolve generic GPU names by querying Win32_VideoController via PowerShell.
        /// osquery returns generic names like "Radeon Graphics Processor (0x15BF)" or "Adreno"
        /// but the Windows display driver reports the actual model name.
        /// </summary>
        private async Task ResolveGpuNameAsync(HardwareData data)
        {
            // Always query Win32_VideoController for the authoritative GPU name.
            // osquery and registry often return generic names like "Radeon Graphics
            // Processor (0x15BF)", "UHD Graphics Family", or just "Adreno".
            var name = data.Graphics.Name ?? "";
            if (string.IsNullOrEmpty(name)) return;

            try
            {
                var psResult = await _wmiHelperService.ExecutePowerShellCommandAsync(
                    "Get-CimInstance Win32_VideoController | Select-Object Name, AdapterRAM, VideoProcessor | ConvertTo-Json -Compress");
                if (string.IsNullOrWhiteSpace(psResult)) return;

                var json = Newtonsoft.Json.JsonConvert.DeserializeObject(psResult);
                var items = json is Newtonsoft.Json.Linq.JArray arr ? arr : json != null ? new Newtonsoft.Json.Linq.JArray(json) : new Newtonsoft.Json.Linq.JArray();

                // Pick the best GPU -- prefer discrete over integrated
                string? bestName = null;
                long bestRam = 0;
                foreach (var item in items.OfType<Newtonsoft.Json.Linq.JObject>())
                {
                    var gpuName = CleanProductName((string?)item["Name"] ?? "");
                    var ram = (long?)item["AdapterRAM"] ?? 0;

                    if (string.IsNullOrEmpty(gpuName)) continue;

                    var isDiscrete = IsDiscreteGpu(gpuName, "");
                    if (bestName == null || isDiscrete || ram > bestRam)
                    {
                        bestName = gpuName;
                        bestRam = ram;
                        if (ram > 0 && data.Graphics.MemorySize == 0)
                            data.Graphics.MemorySize = (int)(ram / (1024 * 1024));
                    }
                }

                if (!string.IsNullOrEmpty(bestName) && bestName != name)
                {
                    _logger.LogInformation("Resolved GPU name: {OldName} -> {NewName}", name, bestName);
                    data.Graphics.Name = bestName;
                }
            }
            catch (Exception ex) { _logger.LogWarning(ex, "GPU name resolution via PowerShell failed"); }
        }

        private string CleanProductName(string? productName)
        {
            if (string.IsNullOrEmpty(productName))
                return string.Empty;

            var cleaned = productName
                .Replace("(R)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("(TM)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("®", "")
                .Replace("™", "")
                .Trim();

            // Remove " Corporation" or " Corp." from the end (case insensitive)
            if (cleaned.EndsWith(" Corporation", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned.Substring(0, cleaned.Length - 12);
            }
            else if (cleaned.EndsWith(" Corp.", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned.Substring(0, cleaned.Length - 6);
            }
            else if (cleaned.EndsWith(" Corp", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned.Substring(0, cleaned.Length - 5);
            }

            return cleaned.Trim();
        }

        /// <summary>
        /// Clean GPU name by removing manufacturer prefix (e.g., "NVIDIA GeForce RTX 3080" -> "GeForce RTX 3080")
        /// </summary>
        private string CleanGpuName(string? gpuName, string? manufacturer = null)
        {
            if (string.IsNullOrEmpty(gpuName))
                return string.Empty;

            var cleaned = CleanProductName(gpuName);
            
            // Remove manufacturer prefix if present
            if (!string.IsNullOrEmpty(manufacturer))
            {
                var cleanedManufacturer = CleanManufacturerName(manufacturer);
                if (!string.IsNullOrEmpty(cleanedManufacturer) && 
                    cleaned.StartsWith(cleanedManufacturer, StringComparison.OrdinalIgnoreCase))
                {
                    cleaned = cleaned.Substring(cleanedManufacturer.Length).TrimStart();
                }
            }
            
            // Also handle common manufacturer prefixes that may be in the name itself
            string[] prefixes = { "NVIDIA ", "AMD ", "Intel ", "ATI ", "Qualcomm " };
            foreach (var prefix in prefixes)
            {
                if (cleaned.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    cleaned = cleaned.Substring(prefix.Length);
                    break;
                }
            }
            
            // Remove " Graphics" suffix (e.g., "Adreno Graphics" -> "Adreno")
            if (cleaned.EndsWith(" Graphics", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned.Substring(0, cleaned.Length - 9);
            }
            
            return cleaned.Trim();
        }

        /// <summary>
        /// Clean model names by removing trademark symbols, standardizing format, filtering common noise words,
        /// and removing redundant manufacturer prefix if the model starts with it
        /// </summary>
        private string CleanModelName(string? modelName, string? manufacturer = null)
        {
            if (string.IsNullOrEmpty(modelName))
                return string.Empty;

            // First apply standard product name cleaning
            var cleaned = CleanProductName(modelName);
            
            // Remove manufacturer prefix if model starts with it (case-insensitive)
            if (!string.IsNullOrEmpty(manufacturer))
            {
                var cleanedManufacturer = CleanManufacturerName(manufacturer);
                if (!string.IsNullOrEmpty(cleanedManufacturer) && 
                    cleaned.StartsWith(cleanedManufacturer, StringComparison.OrdinalIgnoreCase))
                {
                    cleaned = cleaned.Substring(cleanedManufacturer.Length).TrimStart();
                }
            }
            
            // Remove common noise words from model names
            var noiseWords = new[] { "Workstation", "Desktop", "PC" };
            foreach (var word in noiseWords)
            {
                cleaned = System.Text.RegularExpressions.Regex.Replace(
                    cleaned, 
                    $@"\b{word}\b", 
                    "", 
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            
            // Clean up any double spaces and trim
            cleaned = System.Text.RegularExpressions.Regex.Replace(cleaned, @"\s+", " ").Trim();
            
            return cleaned;
        }

        /// <summary>
        /// Check if a device name represents a valid NPU device (not a false positive like USB devices)
        /// </summary>
        private bool IsValidNpuDevice(string deviceName)
        {
            if (string.IsNullOrEmpty(deviceName))
                return false;

            var upperDeviceName = deviceName.ToUpperInvariant();

            // Exclude false positives - be very strict to avoid reporting fake NPUs
            // Microsoft Passport Container Enumeration Bus contains "AI" but is NOT an NPU
            // Intel Power Engine Plug-in is a power management component, NOT an NPU
            // Airoha is a Bluetooth/wireless chip manufacturer (MediaTek subsidiary), NOT an NPU
            // BTFASTPAIR is Intel Bluetooth Fast Pairing service, NOT an NPU
            if (upperDeviceName.Contains("USB") ||
                upperDeviceName.Contains("INPUT") ||
                upperDeviceName.Contains("HID") ||
                upperDeviceName.Contains("KEYBOARD") ||
                upperDeviceName.Contains("MOUSE") ||
                upperDeviceName.Contains("AUDIO") ||
                upperDeviceName.Contains("PASSPORT") ||
                upperDeviceName.Contains("CONTAINER ENUMERATION") ||
                upperDeviceName.Contains("ENUMERATION BUS") ||
                upperDeviceName.Contains("BLUETOOTH") ||
                upperDeviceName.Contains("BTFASTPAIR") ||          // Intel Bluetooth Fast Pairing
                upperDeviceName.Contains("FASTPAIR") ||            // Fast Pairing services
                upperDeviceName.StartsWith("BT") ||                // Bluetooth device prefixes
                upperDeviceName.Contains("WEBCAM") ||
                upperDeviceName.Contains("CAMERA") ||
                upperDeviceName.Contains("CONFIGURATION DEVICE") ||
                upperDeviceName.Contains("COMPOSITE") ||
                upperDeviceName.Contains("SENSOR") ||
                upperDeviceName.Contains("PLATFORM DEVICE") ||
                upperDeviceName.Contains("PROTECTION DOMAIN") ||
                upperDeviceName.Contains("REGISTRY DEVICE") ||
                upperDeviceName.Contains("SERVICE REGISTRY") ||
                upperDeviceName.Contains("POWER ENGINE") ||
                upperDeviceName.Contains("PLUG-IN") ||
                upperDeviceName.Contains("MANAGEMENT ENGINE") ||
                upperDeviceName.Contains("TRUSTED EXECUTION") ||
                upperDeviceName.Contains("GNA") ||
                upperDeviceName.Contains("AIROHA") ||           // Bluetooth/wireless chip (MediaTek)
                upperDeviceName.Contains("IAP2") ||             // Airoha Integrated Access Point
                upperDeviceName.Contains("WIRELESS") ||         // Wireless network adapters
                upperDeviceName.Contains("WI-FI") ||            // Wi-Fi adapters
                upperDeviceName.Contains("WIFI") ||             // Wi-Fi adapters
                upperDeviceName.Contains("WLAN") ||             // Wireless LAN
                upperDeviceName.Contains("802.11") ||           // Wireless standard
                upperDeviceName.Contains("NETWORK ADAPTER") ||  // Network devices
                upperDeviceName.Contains("ETHERNET") ||         // Ethernet adapters
                upperDeviceName.Contains("AI BOOST") ||         // Intel AI Boost (CPU feature, not NPU)
                upperDeviceName.Contains("HID CUSTOM SENSOR") ||// HID sensors (not NPU)
                upperDeviceName.Contains("CUSTOM SENSOR") ||    // Generic sensors (not NPU)
                upperDeviceName.Contains("SOFTWARE EXTENSION") ||// Software extensions (not hardware)
                upperDeviceName.Contains("PROSET"))             // Intel PROSet software components
            {
                return false;
            }

            // Must contain NPU-related terms to be considered valid
            // Exclude generic "AI" matches unless combined with specific NPU terms
            var hasNpuTerm = upperDeviceName.Contains("NPU") ||
                   upperDeviceName.Contains("NEURAL") ||
                   (upperDeviceName.Contains("HEXAGON") && !upperDeviceName.Contains("INPUT")) ||
                   upperDeviceName.Contains("TENSOR") ||
                   upperDeviceName.Contains("MACHINE LEARNING") ||
                   upperDeviceName.Contains("TOPS");
            
            // "AI" alone is not enough - too many false positives (AI Boost, AI Assistant, etc.)
            // Only accept "AI" if it's part of a more specific NPU-related term
            if (!hasNpuTerm && upperDeviceName.Contains("AI"))
            {
                // Check for specific AI+NPU combinations
                hasNpuTerm = upperDeviceName.Contains("AI ACCELERATOR") ||
                             upperDeviceName.Contains("AI PROCESSOR") ||
                             upperDeviceName.Contains("AI ENGINE") ||
                             upperDeviceName.Contains("AI COPROCESSOR");
            }
            
            return hasNpuTerm;
        }

        /// <summary>
        /// Clean NPU names by removing INF file prefixes and extracting readable names
        /// </summary>
        private static JsonElement[] ParseJsonElementArray(string json)
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind switch
            {
                JsonValueKind.Array => doc.RootElement.EnumerateArray().Select(e => e.Clone()).ToArray(),
                JsonValueKind.Object => new[] { doc.RootElement.Clone() },
                _ => Array.Empty<JsonElement>()
            };
        }

        private string CleanNpuName(string? npuName)
        {
            if (string.IsNullOrEmpty(npuName))
                return string.Empty;

            // Remove INF file prefixes like "@oem204.inf,%nspmcdm.devicedesc.gen4_88%;"
            var cleaned = npuName;
            var infPrefixMatch = System.Text.RegularExpressions.Regex.Match(cleaned, @"^@[^;]+;\s*(.+)$");
            if (infPrefixMatch.Success)
            {
                cleaned = infPrefixMatch.Groups[1].Value;
            }

            // Clean trademark symbols
            cleaned = cleaned
                .Replace("(R)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("(TM)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("®", "")
                .Replace("™", "")
                .Trim();

            // Extract simple NPU names based on manufacturer
            if (cleaned.Contains("Qualcomm", StringComparison.OrdinalIgnoreCase) && 
                cleaned.Contains("Hexagon", StringComparison.OrdinalIgnoreCase))
            {
                return "Qualcomm Hexagon NPU";
            }
            else if (cleaned.Contains("Intel", StringComparison.OrdinalIgnoreCase) && 
                     cleaned.Contains("NPU", StringComparison.OrdinalIgnoreCase))
            {
                return "Intel NPU";
            }
            else if (cleaned.Contains("AMD", StringComparison.OrdinalIgnoreCase) && 
                     cleaned.Contains("NPU", StringComparison.OrdinalIgnoreCase))
            {
                return "AMD NPU";
            }
            else if (cleaned.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase))
            {
                return "NVIDIA Tensor Processing Unit";
            }

            // If we can't simplify it, return the cleaned version
            return cleaned;
        }

        /// <summary>
        /// Clean processor names by removing trademark symbols, core counts, and fixing virtual CPU issues
        /// </summary>
        private string CleanProcessorName(string? processorName)
        {
            if (string.IsNullOrEmpty(processorName))
                return string.Empty;

            var cleaned = processorName
                .Replace("(R)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("(TM)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("®", "")
                .Replace("™", "")
                .Trim();

            // Remove manufacturer prefixes for cleaner display
            // Intel: "Intel Core i9-13900K" → "Core i9-13900K"
            // Intel: "13th Gen Intel Core i9-13900K" → "Core i9-13900K"  
            // AMD: "AMD Ryzen Threadripper PRO 5945WX" → "Ryzen Threadripper PRO 5945WX"
            
            // Remove generation prefix + manufacturer for Intel (e.g., "13th Gen Intel")
            cleaned = System.Text.RegularExpressions.Regex.Replace(
                cleaned,
                @"^\d+(st|nd|rd|th)\s+Gen\s+Intel\s+",
                "",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();
            
            // Remove standalone manufacturer prefixes
            if (cleaned.StartsWith("Intel ", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned.Substring(6).Trim();
            }
            else if (cleaned.StartsWith("AMD ", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned.Substring(4).Trim();
            }

            // Remove core count suffixes like "16-Cores", "8-Core", etc.
            // This is redundant since we have a dedicated cores field
            cleaned = System.Text.RegularExpressions.Regex.Replace(
                cleaned, 
                @"\s+\d+-Cores?\s*$", 
                "", 
                System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();

            // Remove "CPU @ X.XXGHz" suffix - we have a dedicated speed field
            // Matches patterns like "CPU @ 3.70GHz", "CPU @3.7GHz", etc.
            cleaned = System.Text.RegularExpressions.Regex.Replace(
                cleaned,
                @"\s*CPU\s*@\s*[\d.]+\s*GHz\s*$",
                "",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();

            // Remove integrated GPU branding from AMD APU names
            // "Ryzen 7 PRO 7840U w/ Radeon 780M Graphics" -> "Ryzen 7 PRO 7840U"
            // "Ryzen 7 PRO 5750GE with Radeon Graphics" -> "Ryzen 7 PRO 5750GE"
            // "RYZEN AI MAX+ PRO 395 w/ Radeon 8060S" -> "Ryzen AI MAX+ PRO 395"
            cleaned = System.Text.RegularExpressions.Regex.Replace(
                cleaned,
                @"\s+w(?:ith|/)\s+Radeon\s+.*$",
                "",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();

            // Remove standalone "CPU" at the end - redundant for a CPU field
            cleaned = System.Text.RegularExpressions.Regex.Replace(
                cleaned,
                @"\s+CPU\s*$",
                "",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();

            // Remove redundant manufacturer in parentheses at the end
            // Matches patterns like "(Intel)", "(AMD)", "(Qualcomm)", etc.
            // Only remove if the manufacturer name already appears at the start
            cleaned = System.Text.RegularExpressions.Regex.Replace(
                cleaned,
                @"\s*\((Intel|AMD|Qualcomm|Apple|ARM|NVIDIA|MediaTek|Samsung)\)\s*$",
                "",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();

            // Clean up Snapdragon names - we have separate fields for cores and speed
            // "Snapdragon X 12-core X1E80100 @ 3.40 GHz" -> "Snapdragon X Elite"
            // Map known Snapdragon chip IDs to marketing names
            if (cleaned.Contains("X1E80100", StringComparison.OrdinalIgnoreCase) ||
                cleaned.Contains("X1E84100", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = "Snapdragon X Elite";
            }
            else if (cleaned.Contains("X1E78100", StringComparison.OrdinalIgnoreCase) ||
                     cleaned.Contains("X1E68100", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = "Snapdragon X Plus";
            }
            else if (cleaned.StartsWith("Snapdragon", StringComparison.OrdinalIgnoreCase))
            {
                // For other Snapdragon processors, remove core count and speed info
                // "Snapdragon X 12-core ... @ 3.40 GHz" -> "Snapdragon X"
                cleaned = System.Text.RegularExpressions.Regex.Replace(
                    cleaned,
                    @"\s+\d+-core\s+.*$",
                    "",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();
                // Remove @ speed suffix
                cleaned = System.Text.RegularExpressions.Regex.Replace(
                    cleaned,
                    @"\s+@\s*[\d.]+\s*GHz\s*$",
                    "",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();
            }

            // Don't return "Virtual CPU" or "Virtual" - it's not useful (seen on ARM devices)
            // These should be replaced by registry lookup
            if (cleaned.StartsWith("Virtual CPU", StringComparison.OrdinalIgnoreCase) ||
                cleaned.Equals("Virtual", StringComparison.OrdinalIgnoreCase))
            {
                return string.Empty; // Let other queries provide the real name
            }

            return cleaned;
        }

        /// <summary>
        /// Map CPU architecture codes to readable names
        /// </summary>
        private string MapCpuArchitecture(string? cpuSubtype)
        {
            if (string.IsNullOrEmpty(cpuSubtype))
                return "Unknown";

            return cpuSubtype.ToLowerInvariant() switch
            {
                "intel64" or "amd64" or "em64t" or "x86_64" => "x64",
                "i386" or "i486" or "i586" or "i686" or "x86" => "x86",
                "arm64" or "aarch64" => "ARM64",
                "arm" => "ARM",
                "-1" => "Unknown",
                _ => cpuSubtype
            };
        }

        /// <summary>
        /// Map memory type codes to readable names
        /// </summary>
        private string MapMemoryType(string? memoryType)
        {
            if (string.IsNullOrEmpty(memoryType))
                return "Unknown";

            // Handle string-based memory types (common in some systems)
            var typeStr = memoryType.Trim();
            if (typeStr.StartsWith("DDR", StringComparison.OrdinalIgnoreCase))
            {
                return typeStr.ToUpperInvariant(); // Return DDR4, DDR5, etc. as-is
            }
            
            if (typeStr.Equals("LPDDR4", StringComparison.OrdinalIgnoreCase) || 
                typeStr.Equals("LPDDR5", StringComparison.OrdinalIgnoreCase))
            {
                return typeStr.ToUpperInvariant(); // Return LPDDR4, LPDDR5 as-is
            }

            return memoryType.ToLowerInvariant() switch
            {
                "0" or "unknown" => "Unknown",
                "1" => "Other",
                "2" => "DRAM",
                "3" => "Synchronous DRAM",
                "4" => "Cache DRAM",
                "5" => "EDO",
                "6" => "EDRAM",
                "7" => "VRAM",
                "8" => "SRAM",
                "9" => "RAM",
                "10" => "ROM",
                "11" => "Flash",
                "12" => "EEPROM",
                "13" => "FEPROM",
                "14" => "EPROM",
                "15" => "CDRAM",
                "16" => "3DRAM",
                "17" => "SDRAM",
                "18" => "SGRAM",
                "19" => "RDRAM",
                "20" => "DDR",
                "21" => "DDR2",
                "22" => "DDR2 FB-DIMM",
                "24" => "DDR3",
                "26" => "DDR4",
                "34" => "DDR5",
                "30" => "LPDDR4", // Low Power DDR4
                "35" => "LPDDR5", // Low Power DDR5
                "ddr" => "DDR",
                "ddr2" => "DDR2", 
                "ddr3" => "DDR3",
                "ddr4" => "DDR4",
                "ddr5" => "DDR5",
                "lpddr4" => "LPDDR4",
                "lpddr5" => "LPDDR5",
                _ => memoryType
            };
        }

        /// <summary>
        /// Infer memory type from part number patterns
        /// </summary>
        private string InferMemoryTypeFromPartNumber(string? partNumber)
        {
            if (string.IsNullOrEmpty(partNumber))
                return "Unknown";

            var part = partNumber.ToUpperInvariant();
            
            // LPDDR5 patterns
            if (part.Contains("LPDDR5") || 
                (part.Contains("H58G") && part.Contains("BK8")) || // Hynix LPDDR5 pattern
                part.Contains("SERIAL0001") || // Samsung LPDDR5
                part.Contains("MT62F"))  // Micron LPDDR5
            {
                return "LPDDR5";
            }
            
            // LPDDR4 patterns
            if (part.Contains("LPDDR4") || 
                part.Contains("H9HCN") || // Hynix LPDDR4
                part.Contains("K4UBE") || // Samsung LPDDR4
                part.Contains("MT53"))   // Micron LPDDR4
            {
                return "LPDDR4";
            }
            
            // DDR5 patterns
            if (part.Contains("DDR5") || 
                part.Contains("H5AN") || // Hynix DDR5
                part.Contains("K4A8") || // Samsung DDR5
                part.Contains("MTC8"))   // Micron DDR5
            {
                return "DDR5";
            }
            
            // DDR4 patterns
            if (part.Contains("DDR4") || 
                part.Contains("H5AN") || // Hynix DDR4
                part.Contains("K4A4") || // Samsung DDR4
                part.Contains("MTA"))    // Micron DDR4
            {
                return "DDR4";
            }
            
            // DDR3 patterns
            if (part.Contains("DDR3") ||
                part.Contains("H5TQ") || // Hynix DDR3
                part.Contains("K4B")  || // Samsung DDR3
                part.Contains("MT8"))    // Micron DDR3
            {
                return "DDR3";
            }

            return "Unknown";
        }

        /// <summary>
        /// Infer memory type from speed (MHz) as a last-resort fallback
        /// This is useful when WMI SMBIOSMemoryType returns 0 on older systems
        /// </summary>
        private string InferMemoryTypeFromSpeed(int speedMHz)
        {
            // Speed ranges for different memory types:
            // DDR3: 800-2133 MHz (typical: 1333, 1600, 1866, 2133)
            // DDR4: 2133-3600+ MHz (typical: 2133, 2400, 2666, 2933, 3200, 3600)
            // DDR5: 4400-8000+ MHz (typical: 4800, 5200, 5600, 6000, 6400, 7200)
            //       Note: DDR5 starts at 4400 MHz (JEDEC standard DDR5-4400)
            // LPDDR4: 2133-4266 MHz
            // LPDDR5: 5500-8533 MHz
            
            if (speedMHz >= 4400)
            {
                // DDR5 range starts at 4400 MHz (JEDEC DDR5-4400)
                // Could be DDR5 or LPDDR5
                // LPDDR5 typically runs at odd speeds like 5500, 6400, 8448
                // DDR5 typically at 4400, 4800, 5200, 5600, 6000, 6400, 7200
                if (speedMHz >= 8000)
                    return "LPDDR5"; // Very high speeds are typically LPDDR5 (mobile)
                if (speedMHz == 8448 || speedMHz == 7500)
                    return "LPDDR5"; // Common LPDDR5 speeds
                return "DDR5";
            }
            else if (speedMHz >= 3600)
            {
                // High DDR4 or LPDDR4/LPDDR5
                return "DDR4"; // Most common at these speeds
            }
            else if (speedMHz >= 2133)
            {
                // DDR4 range (2133-3600)
                // Common DDR4 speeds: 2133, 2400, 2666, 2933, 3200
                return "DDR4";
            }
            else if (speedMHz >= 800)
            {
                // DDR3 range (800-2133)
                // Common DDR3 speeds: 1066, 1333, 1600, 1866
                return "DDR3";
            }
            else if (speedMHz >= 400)
            {
                // DDR2 range
                return "DDR2";
            }
            
            return "Unknown";
        }

        /// <summary>
        /// Determine storage type based on available information
        /// </summary>
        private string DetermineStorageType(string? osqueryType, string name)
        {
            // Analyze the name for clues first
            var nameLower = name.ToLowerInvariant();
            
            // NVMe detection
            if (nameLower.Contains("nvme") || nameLower.Contains("pcie"))
                return "NVMe";
            
            // SSD detection - look for common SSD identifiers
            if (nameLower.Contains("ssd") || nameLower.Contains("solid") || 
                nameLower.Contains("samsung") && (nameLower.Contains("evo") || nameLower.Contains("pro")) ||
                nameLower.Contains("crucial") || nameLower.Contains("intel") && nameLower.Contains("optane") ||
                nameLower.Contains("kingston") || nameLower.Contains("sandisk") ||
                nameLower.Contains("wd") || nameLower.Contains("western digital") ||
                nameLower.Contains("micron") || nameLower.Contains("sk hynix") ||
                nameLower.Contains("toshiba") && !nameLower.Contains("hdd"))
                return "SSD";
            
            // HDD detection
            if (nameLower.Contains("hdd") || nameLower.Contains("mechanical") ||
                nameLower.Contains("seagate") || nameLower.Contains("barracuda") ||
                nameLower.Contains("western digital") && nameLower.Contains("blue"))
                return "HDD";
            
            // Removable detection
            if (nameLower.Contains("usb") || nameLower.Contains("removable"))
                return "Removable";

            // Use osquery type if it's not SCSI (which is generic)
            if (!string.IsNullOrEmpty(osqueryType) && osqueryType != "SCSI")
            {
                return osqueryType;
            }

            // Default fallback - prefer SSD for modern devices
            return "SSD";
        }

        /// <summary>
        /// Check if a GPU is a discrete (dedicated) GPU rather than integrated
        /// </summary>
        private bool IsDiscreteGpu(string? model, string? manufacturer)
        {
            if (string.IsNullOrEmpty(model) && string.IsNullOrEmpty(manufacturer))
                return false;

            var modelUpper = (model ?? "").ToUpperInvariant();
            var mfgUpper = (manufacturer ?? "").ToUpperInvariant();

            // NVIDIA GPUs are always discrete (except for some rare cases)
            if (modelUpper.Contains("NVIDIA") || modelUpper.Contains("GEFORCE") || 
                modelUpper.Contains("QUADRO") || modelUpper.Contains("RTX") || 
                modelUpper.Contains("GTX") || mfgUpper.Contains("NVIDIA"))
            {
                return true;
            }

            // AMD Radeon discrete GPUs (not integrated APU graphics)
            if (modelUpper.Contains("RADEON") && 
                (modelUpper.Contains("RX") || modelUpper.Contains("PRO") || 
                 modelUpper.Contains("XT") || modelUpper.Contains("VEGA")))
            {
                return true;
            }

            // Integrated graphics indicators (these are NOT discrete)
            if (modelUpper.Contains("INTEL") && 
                (modelUpper.Contains("UHD") || modelUpper.Contains("HD GRAPHICS") || 
                 modelUpper.Contains("IRIS") || modelUpper.Contains("INTEGRATED")))
            {
                return false;
            }

            // AMD integrated graphics (APU)
            if (modelUpper.Contains("RADEON") && 
                (modelUpper.Contains("GRAPHICS") || modelUpper.Contains("VEGA") && modelUpper.Contains("MOBILE")))
            {
                return false;
            }

            // Qualcomm Adreno is integrated (mobile SoC)
            if (modelUpper.Contains("ADRENO") || modelUpper.Contains("QUALCOMM"))
            {
                return false;
            }

            // Microsoft Basic Display is definitely not discrete
            if (modelUpper.Contains("MICROSOFT") && modelUpper.Contains("BASIC"))
            {
                return false;
            }

            // Default: assume discrete if manufacturer is NVIDIA/AMD with Radeon
            return false;
        }

        /// <summary>
        /// Determine storage type based on media type and interface (for WMI data)
        /// </summary>
        private string DetermineStorageTypeFromWmi(string? mediaType, string? interfaceType)
        {
            // Analyze media type first
            if (!string.IsNullOrEmpty(mediaType))
            {
                var mediaLower = mediaType.ToLowerInvariant();
                if (mediaLower.Contains("fixed") || mediaLower.Contains("hard"))
                    return "HDD";
                if (mediaLower.Contains("removable"))
                    return "Removable";
            }

            // Analyze interface type
            if (!string.IsNullOrEmpty(interfaceType))
            {
                var interfaceLower = interfaceType.ToLowerInvariant();
                if (interfaceLower.Contains("nvme") || interfaceLower.Contains("pcie"))
                    return "NVMe";
                if (interfaceLower.Contains("usb"))
                    return "Removable";
                if (interfaceLower.Contains("sata") || interfaceLower.Contains("scsi"))
                    return "SATA";
            }

            return "Unknown";
        }

        /// <summary>
        /// Clean interface names
        /// </summary>
        private string CleanInterfaceName(string? interfaceName)
        {
            if (string.IsNullOrEmpty(interfaceName))
                return "Unknown";

            var cleaned = interfaceName
                .Replace("(", "")
                .Replace(")", "")
                .Replace("Standard disk drives", "SATA/SCSI")
                .Trim();

            return string.IsNullOrEmpty(cleaned) ? "Unknown" : cleaned;
        }

        /// <summary>
        /// Convert bytes to GB for graphics memory
        /// </summary>
        private long ConvertBytesToGB(long bytes)
        {
            if (bytes <= 0) return 0;

            // Convert to GB
            double gb = bytes / (1024.0 * 1024.0 * 1024.0);

            // Common graphics memory sizes in GB
            int[] commonSizes = { 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 32, 48, 64 };

            // Find the closest common size
            var closestSize = commonSizes.OrderBy(size => Math.Abs(size - gb)).First();

            return closestSize;
        }

        /// <summary>
        /// Process NPU (Neural Processing Unit) information from osquery results
        /// </summary>
        private async Task ProcessNpuInformation(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            _logger.LogDebug("Processing NPU information");

            // Initialize NPU data
            data.Npu = new NpuInfo
            {
                Name = string.Empty,
                Manufacturer = string.Empty,
                Architecture = string.Empty,
                ComputeUnits = 0,
                DriverDate = null,
                IsAvailable = false
            };

            // Process NPU registry information
            if (osqueryResults.TryGetValue("npu_registry", out var npuRegistry) && npuRegistry.Count > 0)
            {
                foreach (var npu in npuRegistry)
                {
                    var npuName = GetStringValue(npu, "data");
                    if (!string.IsNullOrEmpty(npuName))
                    {
                        // Filter out false positives - must be a real NPU
                        if (!IsValidNpuDevice(npuName))
                        {
                            _logger.LogDebug("Filtered out false positive NPU from registry: {NPU}", npuName);
                            continue;
                        }
                        
                        data.Npu.Name = CleanNpuName(npuName);
                        data.Npu.IsAvailable = true;
                        
                        // Extract manufacturer from name
                        if (npuName.Contains("Qualcomm", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Manufacturer = "Qualcomm";
                            if (npuName.Contains("Hexagon", StringComparison.OrdinalIgnoreCase))
                            {
                                data.Npu.Architecture = "Hexagon";
                                // Extract TOPS from name if available
                                ExtractTopsFromName(npuName, data.Npu);
                            }
                        }
                        else if (npuName.Contains("Intel", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Manufacturer = "Intel";
                        }
                        else if (npuName.Contains("AMD", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Manufacturer = "AMD";
                        }
                        
                        _logger.LogDebug("Found NPU from registry: {NPU}", npuName);
                        break; // Use first found valid NPU
                    }
                }
            }

            // Process NPU device enumeration
            if (osqueryResults.TryGetValue("npu_device_registry", out var npuDeviceRegistry) && npuDeviceRegistry.Count > 0)
            {
                foreach (var device in npuDeviceRegistry)
                {
                    var deviceName = GetStringValue(device, "data");
                    _logger.LogDebug("Found NPU registry device candidate: {Device}", deviceName);
                    
                    if (!string.IsNullOrEmpty(deviceName) && string.IsNullOrEmpty(data.Npu.Name))
                    {
                        // Filter out false positives like USB devices, generic input devices, etc.
                        if (IsValidNpuDevice(deviceName))
                        {
                            data.Npu.Name = CleanNpuName(deviceName);
                            data.Npu.IsAvailable = true;
                            
                            // Extract manufacturer and specs
                            if (deviceName.Contains("Qualcomm", StringComparison.OrdinalIgnoreCase))
                            {
                                data.Npu.Manufacturer = "Qualcomm";
                                if (deviceName.Contains("Hexagon", StringComparison.OrdinalIgnoreCase))
                                {
                                    data.Npu.Architecture = "Hexagon";
                                    ExtractTopsFromName(deviceName, data.Npu);
                                }
                            }
                            else if (deviceName.Contains("Intel", StringComparison.OrdinalIgnoreCase))
                            {
                                data.Npu.Manufacturer = "Intel";
                            }
                            else if (deviceName.Contains("AMD", StringComparison.OrdinalIgnoreCase))
                            {
                                data.Npu.Manufacturer = "AMD";
                            }
                            
                            _logger.LogDebug("Found NPU from device enumeration: {NPU}", deviceName);
                            break;
                        }
                        else
                        {
                            _logger.LogDebug("Filtered out false positive NPU device: {Device}", deviceName);
                        }
                        break;
                    }
                }
            }

            // Process NPU drivers instead of PCI devices
            if (osqueryResults.TryGetValue("npu_drivers", out var npuDrivers) && npuDrivers.Count > 0)
            {
                foreach (var driver in npuDrivers)
                {
                    var deviceName = GetStringValue(driver, "device_name");
                    var description = GetStringValue(driver, "description");
                    var manufacturer = GetStringValue(driver, "manufacturer");
                    var version = GetStringValue(driver, "version");
                    
                    if (!string.IsNullOrEmpty(deviceName) && string.IsNullOrEmpty(data.Npu.Name))
                    {
                        // Filter out false positives - must be a real NPU
                        if (!IsValidNpuDevice(deviceName) && !IsValidNpuDevice(description))
                        {
                            _logger.LogDebug("Filtered out false positive NPU driver: {Device}", deviceName);
                            continue;
                        }
                        
                        data.Npu.Name = CleanNpuName(deviceName);
                        data.Npu.Manufacturer = CleanManufacturerName(manufacturer);
                        data.Npu.IsAvailable = true;
                        
                        if (description.Contains("Hexagon", StringComparison.OrdinalIgnoreCase) ||
                            deviceName.Contains("Hexagon", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Architecture = "Hexagon";
                            // First try to extract from description/name
                            ExtractTopsFromName(description, data.Npu);
                            ExtractTopsFromName(deviceName, data.Npu);
                            
                            // If still no TOPS and this is a known Snapdragon X Elite chip, set 45 TOPS
                            if (data.Npu.ComputeUnits == 0 && 
                                (deviceName.Contains("X1E80100", StringComparison.OrdinalIgnoreCase) ||
                                 deviceName.Contains("X1E78100", StringComparison.OrdinalIgnoreCase) ||
                                 deviceName.Contains("X1E84100", StringComparison.OrdinalIgnoreCase) ||
                                 deviceName.Contains("X1E68100", StringComparison.OrdinalIgnoreCase) ||
                                 description.Contains("X1E80100", StringComparison.OrdinalIgnoreCase) ||
                                 description.Contains("X1E78100", StringComparison.OrdinalIgnoreCase) ||
                                 description.Contains("X Elite", StringComparison.OrdinalIgnoreCase)))
                            {
                                data.Npu.ComputeUnits = 45;
                                _logger.LogDebug("Set 45 TOPS based on Snapdragon X Elite chip model in NPU device name");
                            }
                        }
                        
                        _logger.LogDebug("Found NPU from drivers: {NPU} (Manufacturer: {Manufacturer})", deviceName, manufacturer);
                        break;
                    }
                }
            }

            // If still no NPU found, check processor features for integrated NPU
            if (!data.Npu.IsAvailable && osqueryResults.TryGetValue("npu_processor_features", out var processorFeatures))
            {
                foreach (var feature in processorFeatures)
                {
                    var featureData = GetStringValue(feature, "data");
                    if (!string.IsNullOrEmpty(featureData) && 
                        (featureData.Contains("Neural", StringComparison.OrdinalIgnoreCase) ||
                         featureData.Contains("AI", StringComparison.OrdinalIgnoreCase) ||
                         featureData.Contains("ML", StringComparison.OrdinalIgnoreCase)))
                    {
                        data.Npu.IsAvailable = true;
                        _logger.LogDebug("NPU capability detected from processor features");
                    }
                }
            }

            // Process NPU hardware IDs and device properties for detailed specs
            ProcessNpuHardwareIds(osqueryResults, data);
            ProcessNpuDeviceProperties(osqueryResults, data);
            ProcessNpuSpecifications(osqueryResults, data);
            ProcessNpuProcessorTops(osqueryResults, data);
            
            // Process additional NPU detection queries
            ProcessNpuTopsRegistry(osqueryResults, data);
            
            // PowerShell-based NPU detection as additional fallback
            if (data.Npu.ComputeUnits == 0 || !data.Npu.IsAvailable)
            {
                await ProcessNpuViaPowerShell(data);
            }

            // Final attempt: check system information and processor name for known NPU specs
            if (data.Npu.ComputeUnits == 0 && data.Npu.IsAvailable)
            {
                ExtractNpuSpecsFromProcessor(data);
            }

            if (data.Npu.IsAvailable)
            {
                _logger.LogInformation("NPU detected - Name: {Name}, Manufacturer: {Manufacturer}, Architecture: {Architecture}, Compute Units: {ComputeUnits} TOPS", 
                    data.Npu.Name, data.Npu.Manufacturer, data.Npu.Architecture, data.Npu.ComputeUnits);
            }
            else
            {
                _logger.LogDebug("No NPU detected on this system");
                data.Npu = null; // Set to null if no NPU found
            }
        }

        /// <summary>
        /// Process NPU hardware IDs from device enumeration
        /// </summary>
        private void ProcessNpuHardwareIds(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            if (osqueryResults.TryGetValue("npu_hardware_ids", out var npuHardwareIds) && npuHardwareIds.Count > 0)
            {
                foreach (var hardwareId in npuHardwareIds)
                {
                    var hardwareIdData = GetStringValue(hardwareId, "data");
                    if (!string.IsNullOrEmpty(hardwareIdData))
                    {
                        _logger.LogDebug("Found NPU hardware ID: {HardwareId}", hardwareIdData);
                        
                        // Extract manufacturer information from hardware ID
                        if (data.Npu != null)
                        {
                            // Detect manufacturer from hardware ID patterns
                            if (hardwareIdData.Contains("QCOM", StringComparison.OrdinalIgnoreCase))
                            {
                                data.Npu.Manufacturer = "Qualcomm";
                                data.Npu.IsAvailable = true;
                            }
                            else if (hardwareIdData.Contains("INTC", StringComparison.OrdinalIgnoreCase) || 
                                    hardwareIdData.Contains("8086", StringComparison.OrdinalIgnoreCase))
                            {
                                data.Npu.Manufacturer = "Intel";
                                data.Npu.IsAvailable = true;
                            }
                            else if (hardwareIdData.Contains("AMD", StringComparison.OrdinalIgnoreCase) || 
                                    hardwareIdData.Contains("1002", StringComparison.OrdinalIgnoreCase) ||
                                    hardwareIdData.Contains("1022", StringComparison.OrdinalIgnoreCase))
                            {
                                data.Npu.Manufacturer = "AMD";
                                data.Npu.IsAvailable = true;
                            }
                            else if (hardwareIdData.Contains("NVDA", StringComparison.OrdinalIgnoreCase) || 
                                    hardwareIdData.Contains("10DE", StringComparison.OrdinalIgnoreCase))
                            {
                                data.Npu.Manufacturer = "NVIDIA";
                                data.Npu.IsAvailable = true;
                            }
                            else
                            {
                                // Generic NPU detected, try to extract manufacturer from other fields
                                data.Npu.IsAvailable = true;
                            }
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Process NPU device properties for performance specifications
        /// </summary>
        private void ProcessNpuDeviceProperties(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            if (osqueryResults.TryGetValue("npu_device_properties", out var npuDeviceProperties) && npuDeviceProperties.Count > 0 && data.Npu != null)
            {
                foreach (var deviceProperty in npuDeviceProperties)
                {
                    var propertyData = GetStringValue(deviceProperty, "data");
                    _logger.LogDebug("Found NPU device property candidate: {Property}", propertyData);
                    
                    if (!string.IsNullOrEmpty(propertyData))
                    {
                        _logger.LogDebug("Found NPU device property: {Property}", propertyData);
                        
                        // Filter out false positives before processing
                        if (!IsValidNpuDevice(propertyData))
                        {
                            _logger.LogDebug("Filtered out false positive NPU property: {Property}", propertyData);
                            continue;
                        }
                        
                        // Detect manufacturer from the device name/description
                        if (propertyData.Contains("Qualcomm", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Manufacturer = "Qualcomm";
                            data.Npu.IsAvailable = true;
                        }
                        else if (propertyData.Contains("Intel", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Manufacturer = "Intel";
                            data.Npu.IsAvailable = true;
                        }
                        else if (propertyData.Contains("AMD", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Manufacturer = "AMD";
                            data.Npu.IsAvailable = true;
                        }
                        else if (propertyData.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Manufacturer = "NVIDIA";
                            data.Npu.IsAvailable = true;
                        }
                        
                        // Extract architecture information from various manufacturers
                        if (propertyData.Contains("Hexagon", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Architecture = "Hexagon";
                            data.Npu.IsAvailable = true;
                        }
                        else if (propertyData.Contains("XNNPACK", StringComparison.OrdinalIgnoreCase) || 
                                propertyData.Contains("Intel NPU", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Architecture = "Intel NPU";
                            data.Npu.IsAvailable = true;
                        }
                        else if (propertyData.Contains("RDNA", StringComparison.OrdinalIgnoreCase) || 
                                propertyData.Contains("AMD NPU", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Architecture = "AMD NPU";
                            data.Npu.IsAvailable = true;
                        }
                        else if (propertyData.Contains("Tensor", StringComparison.OrdinalIgnoreCase))
                        {
                            data.Npu.Architecture = "NVIDIA Tensor";
                            data.Npu.IsAvailable = true;
                        }
                        
                        // Extract TOPS value from the property data
                        ExtractTopsFromName(propertyData, data.Npu);
                        
                        // Update name if we don't have one yet or if this provides a better name
                        if (string.IsNullOrEmpty(data.Npu.Name) || propertyData.Length > data.Npu.Name.Length)
                        {
                            data.Npu.Name = CleanNpuName(propertyData);
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Extract TOPS (Tera Operations Per Second) value from NPU name or description
        /// </summary>
        private void ExtractTopsFromName(string name, NpuInfo npu)
        {
            if (string.IsNullOrEmpty(name) || npu.ComputeUnits > 0)
                return; // Skip if name is empty or we already have a TOPS value

            // Look for patterns like "45 TOPS", "45 TOPs", "45TOPS", "45.5 TOPS"
            var topsMatch = System.Text.RegularExpressions.Regex.Match(name, @"(\d+(?:\.\d+)?)\s*TOPS?", 
                System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            
            if (topsMatch.Success && double.TryParse(topsMatch.Groups[1].Value, out var tops))
            {
                npu.ComputeUnits = tops;
                _logger.LogDebug("Extracted {TOPS} TOPS from NPU description: {Name}", tops, name);
                return;
            }

            // Alternative patterns like "45 Tera Ops", "45 TOps", etc.
            var altTopsMatch = System.Text.RegularExpressions.Regex.Match(name, @"(\d+(?:\.\d+)?)\s*(?:Tera\s*Ops?|TOPs?)", 
                System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            
            if (altTopsMatch.Success && double.TryParse(altTopsMatch.Groups[1].Value, out var altTops))
            {
                npu.ComputeUnits = altTops;
                _logger.LogDebug("Extracted {TOPS} TOPS from alternative pattern in NPU description: {Name}", altTops, name);
                return;
            }

            // Look for patterns like "45 Trillion Operations Per Second" or "45 T ops/s"
            var longFormMatch = System.Text.RegularExpressions.Regex.Match(name, @"(\d+(?:\.\d+)?)\s*(?:Trillion\s*Operations?|T\s*ops?/s|TOPS)", 
                System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            
            if (longFormMatch.Success && double.TryParse(longFormMatch.Groups[1].Value, out var longFormTops))
            {
                npu.ComputeUnits = longFormTops;
                _logger.LogDebug("Extracted {TOPS} TOPS from long form pattern in NPU description: {Name}", longFormTops, name);
                return;
            }

            // Look for numeric values followed by AI/NPU keywords (might indicate TOPS)
            var aiMatch = System.Text.RegularExpressions.Regex.Match(name, @"(\d+(?:\.\d+)?)\s*(?:AI|NPU|Neural|ML)", 
                System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            
            if (aiMatch.Success && double.TryParse(aiMatch.Groups[1].Value, out var aiTops))
            {
                // Only consider this if the number seems reasonable for TOPS (typically 1-100 range)
                if (aiTops >= 1 && aiTops <= 100)
                {
                    npu.ComputeUnits = aiTops;
                    _logger.LogDebug("Extracted potential {TOPS} TOPS from AI/NPU pattern in description: {Name}", aiTops, name);
                }
            }
        }

        /// <summary>
        /// Process NPU specifications from device properties
        /// </summary>
        private void ProcessNpuSpecifications(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            if (osqueryResults.TryGetValue("npu_specifications", out var npuSpecs) && npuSpecs.Count > 0 && data.Npu != null)
            {
                foreach (var spec in npuSpecs)
                {
                    var specData = spec.GetValueOrDefault("data")?.ToString() ?? string.Empty;
                    
                    if (!string.IsNullOrEmpty(specData))
                    {
                        // Try to extract TOPS from specification data
                        ExtractTopsFromName(specData, data.Npu);
                        
                        _logger.LogDebug("Processing NPU specification: {Data}", specData);
                    }
                }
            }
        }

        /// <summary>
        /// Process processor-level NPU TOPS information
        /// </summary>
        private void ProcessNpuProcessorTops(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            if (osqueryResults.TryGetValue("npu_processor_tops", out var processorTops) && processorTops.Count > 0 && data.Npu != null)
            {
                foreach (var tops in processorTops)
                {
                    var topsData = tops.GetValueOrDefault("data")?.ToString() ?? string.Empty;
                    
                    if (!string.IsNullOrEmpty(topsData))
                    {
                        // Try to extract TOPS value directly or from description
                        if (double.TryParse(topsData, out var directTops))
                        {
                            data.Npu.ComputeUnits = directTops;
                            _logger.LogDebug("Found direct TOPS value: {TOPS}", directTops);
                        }
                        else
                        {
                            ExtractTopsFromName(topsData, data.Npu);
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Extract NPU specifications based on processor model as a last resort
        /// This method looks for well-known processor/NPU combinations to get TOPS values
        /// </summary>
        private void ExtractNpuSpecsFromProcessor(HardwareData data)
        {
            if (data.Processor == null || string.IsNullOrEmpty(data.Processor.Name) || data.Npu == null)
                return;

            var processorName = data.Processor.Name.ToUpperInvariant();

            // Snapdragon X Elite processors (45 TOPS NPU)
            if (processorName.Contains("X1E80100") || processorName.Contains("X1E78100") || 
                processorName.Contains("X1E84100") || processorName.Contains("X1E68100"))
            {
                data.Npu.ComputeUnits = 45;
                data.Npu.IsAvailable = true;
                if (string.IsNullOrEmpty(data.Npu.Manufacturer))
                    data.Npu.Manufacturer = "Qualcomm";
                if (string.IsNullOrEmpty(data.Npu.Architecture))
                    data.Npu.Architecture = "Hexagon";
                _logger.LogDebug("Set 45 TOPS based on known Snapdragon X Elite processor model: {ProcessorName}", data.Processor.Name);
            }
            // Intel Core Ultra processors with NPU
            else if (processorName.Contains("INTEL") && 
                    (processorName.Contains("CORE ULTRA") || processorName.Contains("METEOR LAKE") || processorName.Contains("ARROW LAKE")))
            {
                // Intel Meteor Lake processors typically have 10-11 TOPS NPU
                data.Npu.ComputeUnits = 10;
                data.Npu.IsAvailable = true;
                if (string.IsNullOrEmpty(data.Npu.Manufacturer))
                    data.Npu.Manufacturer = "Intel";
                _logger.LogDebug("Set 10 TOPS based on Intel Core Ultra processor with NPU: {ProcessorName}", data.Processor.Name);
            }
            // AMD Ryzen AI processors
            else if (processorName.Contains("AMD") && processorName.Contains("RYZEN") && processorName.Contains("AI"))
            {
                // AMD Ryzen AI processors typically have 10-16 TOPS NPU
                data.Npu.ComputeUnits = 16;
                data.Npu.IsAvailable = true;
                if (string.IsNullOrEmpty(data.Npu.Manufacturer))
                    data.Npu.Manufacturer = "AMD";
                _logger.LogDebug("Set 16 TOPS based on AMD Ryzen AI processor: {ProcessorName}", data.Processor.Name);
            }
            // Generic Intel NPU detection
            else if (processorName.Contains("INTEL") && processorName.Contains("NPU"))
            {
                // For Intel processors with NPU in the name, try to extract from name
                ExtractTopsFromName(processorName, data.Npu);
                if (data.Npu.ComputeUnits == 0)
                {
                    data.Npu.ComputeUnits = 10; // Default Intel NPU TOPS
                    _logger.LogDebug("Set default 10 TOPS for Intel processor with NPU mention");
                }
            }
            // Generic AMD NPU detection
            else if (processorName.Contains("AMD") && processorName.Contains("NPU"))
            {
                // For AMD processors with NPU in the name, try to extract from name
                ExtractTopsFromName(processorName, data.Npu);
                if (data.Npu.ComputeUnits == 0)
                {
                    data.Npu.ComputeUnits = 16; // Default AMD NPU TOPS
                    _logger.LogDebug("Set default 16 TOPS for AMD processor with NPU mention");
                }
            }
            // Qualcomm Snapdragon processors
            else if (processorName.Contains("SNAPDRAGON") || processorName.Contains("QUALCOMM"))
            {
                ExtractTopsFromName(processorName, data.Npu);
                if (data.Npu.ComputeUnits == 0)
                {
                    data.Npu.ComputeUnits = 45; // Default Qualcomm Snapdragon TOPS
                    _logger.LogDebug("Set default 45 TOPS for Qualcomm Snapdragon processor");
                }
            }
        }

        /// <summary>
        /// Process registry entries specifically containing TOPS specifications
        /// </summary>
        private void ProcessNpuTopsRegistry(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            if (osqueryResults.TryGetValue("npu_tops_registry", out var npuTopsRegistry) && npuTopsRegistry.Count > 0 && data.Npu != null)
            {
                foreach (var registryEntry in npuTopsRegistry)
                {
                    var path = GetStringValue(registryEntry, "path");
                    var name = GetStringValue(registryEntry, "name");
                    var registryData = GetStringValue(registryEntry, "data");
                    
                    if (!string.IsNullOrEmpty(registryData))
                    {
                        _logger.LogDebug("Processing TOPS registry entry - Path: {Path}, Name: {Name}, Data: {Data}", 
                            path, name, registryData);
                        
                        // Try to extract TOPS value from registry data
                        ExtractTopsFromName(registryData, data.Npu);
                        
                        // If no TOPS found yet but this looks like an NPU entry, mark as available
                        if (!data.Npu.IsAvailable && 
                            (registryData.Contains("NPU", StringComparison.OrdinalIgnoreCase) ||
                             registryData.Contains("Neural", StringComparison.OrdinalIgnoreCase) ||
                             registryData.Contains("AI", StringComparison.OrdinalIgnoreCase)))
                        {
                            data.Npu.IsAvailable = true;
                            
                            if (string.IsNullOrEmpty(data.Npu.Name))
                            {
                                data.Npu.Name = CleanNpuName(registryData);
                            }
                        }
                        
                        // If we found a TOPS value, we can break early
                        if (data.Npu.ComputeUnits > 0)
                        {
                            _logger.LogDebug("Found TOPS value {TOPS} from registry entry", data.Npu.ComputeUnits);
                            break;
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Use PowerShell to detect NPU information as a fallback method
        /// </summary>
        private async Task ProcessNpuViaPowerShell(HardwareData data)
        {
            try
            {
                // PowerShell script to detect NPU devices and TOPS
                var script = @"
                    try {
                        $npuDevices = @()
                        
                        # Check Device Manager for NPU devices
                        $deviceManager = Get-WmiObject -Class Win32_PnPEntity | Where-Object { 
                            $_.Name -match 'NPU|Neural|Hexagon|AI.*Processing|Tensor|TOPS' -and 
                            $_.Name -notmatch 'Audio|USB|HID|Input|Keyboard|Mouse|Camera'
                        }
                        
                        foreach ($device in $deviceManager) {
                            $npuDevices += [PSCustomObject]@{
                                Name = $device.Name
                                Manufacturer = $device.Manufacturer
                                DeviceID = $device.DeviceID
                                Status = $device.Status
                                Source = 'DeviceManager'
                            }
                        }
                        
                        # Check processor information for integrated NPU
                        $processor = Get-WmiObject -Class Win32_Processor | Select-Object -First 1
                        if ($processor.Name -match 'Snapdragon|X1E|Intel.*NPU|AMD.*AI|Ryzen.*AI') {
                            $npuDevices += [PSCustomObject]@{
                                Name = $processor.Name + ' (Integrated NPU)'
                                Manufacturer = $processor.Manufacturer
                                DeviceID = 'CPU_INTEGRATED'
                                Status = 'OK'
                                Source = 'ProcessorIntegrated'
                            }
                        }
                        
                        # Check registry for NPU information
                        try {
                            $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Enum\*\*\*'
                            $regDevices = Get-ItemProperty -Path $regPath -Name 'FriendlyName' -ErrorAction SilentlyContinue | 
                                Where-Object { $_.FriendlyName -match 'NPU|Neural|Hexagon|TOPS|AI.*Processing' }
                            
                            foreach ($regDevice in $regDevices) {
                                $npuDevices += [PSCustomObject]@{
                                    Name = $regDevice.FriendlyName
                                    Manufacturer = 'Unknown'
                                    DeviceID = $regDevice.PSPath
                                    Status = 'Registry'
                                    Source = 'Registry'
                                }
                            }
                        } catch {
                            # Registry access might fail
                        }
                        
                        if ($npuDevices.Count -gt 0) {
                            $npuDevices | ConvertTo-Json -Depth 2
                        } else {
                            '[]'
                        }
                    } catch {
                        Write-Output ""Error: $($_.Exception.Message)""
                        '[]'
                    }";

                var result = await ExecutePowerShellScriptAsync(script);
                
                if (!string.IsNullOrEmpty(result) && result.Trim() != "[]" && !result.Contains("Error:"))
                {
                    try
                    {
                        var npuDevices = ParseJsonElementArray(result);
                        
                        if (npuDevices != null && npuDevices.Length > 0)
                        {
                            var firstDevice = npuDevices[0];
                            
                            if (firstDevice.TryGetProperty("Name", out var nameElement))
                            {
                                var deviceName = nameElement.GetString() ?? "";
                                
                                if (data.Npu == null)
                                {
                                    data.Npu = new NpuInfo();
                                }
                                
                                if (string.IsNullOrEmpty(data.Npu.Name))
                                {
                                    data.Npu.Name = CleanNpuName(deviceName);
                                }
                                
                                data.Npu.IsAvailable = true;
                                
                                // Extract manufacturer
                                if (firstDevice.TryGetProperty("Manufacturer", out var manufacturerElement))
                                {
                                    var manufacturer = manufacturerElement.GetString();
                                    if (!string.IsNullOrEmpty(manufacturer) && manufacturer != "Unknown" && string.IsNullOrEmpty(data.Npu.Manufacturer))
                                    {
                                        data.Npu.Manufacturer = CleanManufacturerName(manufacturer);
                                    }
                                }
                                
                                // Try to extract TOPS from device name
                                ExtractTopsFromName(deviceName, data.Npu);
                                
                                _logger.LogDebug("PowerShell NPU detection found: {DeviceName}", deviceName);
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug("Failed to parse PowerShell NPU detection results: {Error}", ex.Message);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug("PowerShell NPU detection failed: {Error}", ex.Message);
            }
        }

        /// <summary>
        /// Process Wireless adapter information from osquery results
        /// </summary>
        private async Task ProcessWirelessInformation(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            _logger.LogDebug("Processing Wireless adapter information");

            // Initialize Wireless data
            data.Wireless = new WirelessInfo
            {
                Name = string.Empty,
                Manufacturer = string.Empty,
                MacAddress = string.Empty,
                DriverVersion = string.Empty,
                DriverDate = null,
                Status = "Not Present",
                Protocol = string.Empty,
                IsAvailable = false
            };

            // Process wireless drivers (primary source) - prioritize real hardware over virtual adapters
            if (osqueryResults.TryGetValue("wireless_drivers", out var wirelessDrivers) && wirelessDrivers.Count > 0)
            {
                // Find the best wireless adapter - skip virtual/Microsoft adapters
                Dictionary<string, object>? selectedDriver = null;
                
                foreach (var driver in wirelessDrivers)
                {
                    var deviceName = GetStringValue(driver, "device_name");
                    var description = GetStringValue(driver, "description");
                    var manufacturer = GetStringValue(driver, "manufacturer");
                    
                    // Skip virtual adapters and non-hardware devices
                    if (IsVirtualWirelessAdapter(deviceName, description, manufacturer))
                    {
                        _logger.LogDebug("Skipping virtual wireless adapter: {Name}", deviceName);
                        continue;
                    }
                    
                    selectedDriver = driver;
                    break; // Use first real hardware adapter found
                }
                
                if (selectedDriver != null)
                {
                    var deviceName = GetStringValue(selectedDriver, "device_name");
                    var description = GetStringValue(selectedDriver, "description");
                    var manufacturer = GetStringValue(selectedDriver, "manufacturer");
                    var version = GetStringValue(selectedDriver, "version");
                    var dateStr = GetStringValue(selectedDriver, "date");
                    
                    data.Wireless.Name = CleanProductName(!string.IsNullOrEmpty(deviceName) ? deviceName : description);
                    data.Wireless.Manufacturer = CleanManufacturerName(manufacturer);
                    data.Wireless.DriverVersion = version;
                    data.Wireless.Status = "Enabled";
                    data.Wireless.IsAvailable = true;
                    
                    if (!string.IsNullOrEmpty(dateStr) && DateTime.TryParse(dateStr, out var driverDate))
                    {
                        data.Wireless.DriverDate = driverDate;
                    }
                    
                    // Extract protocol from name (Wi-Fi 6, 802.11ax, etc.)
                    data.Wireless.Protocol = ExtractWirelessProtocol(data.Wireless.Name);
                    var (wifiGen, wifiVer) = ExtractWifiGenerationAndVersion(data.Wireless.Name);
                    data.Wireless.WifiGeneration = wifiGen;
                    data.Wireless.WifiVersion = wifiVer;
                    
                    _logger.LogDebug("Found Wireless adapter from drivers: {Name} (Manufacturer: {Manufacturer}, Protocol: {Protocol})", 
                        data.Wireless.Name, data.Wireless.Manufacturer, data.Wireless.Protocol);
                }
            }

            // Process wireless interface details (for MAC address)
            if (osqueryResults.TryGetValue("wireless_adapters", out var wirelessAdapters) && wirelessAdapters.Count > 0)
            {
                var adapter = wirelessAdapters[0];
                
                var macAddress = GetStringValue(adapter, "mac");
                var enabled = GetStringValue(adapter, "enabled");
                
                if (!string.IsNullOrEmpty(macAddress))
                {
                    data.Wireless.MacAddress = macAddress.ToUpper();
                    data.Wireless.IsAvailable = true;
                }
                
                if (enabled == "1" || enabled.Equals("true", StringComparison.OrdinalIgnoreCase))
                {
                    data.Wireless.Status = "Enabled";
                }
                else if (enabled == "0" || enabled.Equals("false", StringComparison.OrdinalIgnoreCase))
                {
                    data.Wireless.Status = "Disabled";
                }
                
                _logger.LogDebug("Wireless adapter interface details - MAC: {MAC}, Status: {Status}", 
                    data.Wireless.MacAddress, data.Wireless.Status);
            }

            // Process wireless registry for additional info
            if (osqueryResults.TryGetValue("wireless_registry", out var wirelessRegistry) && wirelessRegistry.Count > 0)
            {
                foreach (var reg in wirelessRegistry)
                {
                    var regData = GetStringValue(reg, "data");
                    if (!string.IsNullOrEmpty(regData) && string.IsNullOrEmpty(data.Wireless.Name))
                    {
                        // Skip virtual/management adapters from registry too
                        if (IsVirtualWirelessAdapter(regData, null, null))
                        {
                            _logger.LogDebug("Skipping virtual wireless adapter from registry: {Name}", regData);
                            continue;
                        }
                        
                        data.Wireless.Name = CleanProductName(regData);
                        data.Wireless.IsAvailable = true;
                        data.Wireless.Status = "Enabled";
                        
                        // Extract protocol from name
                        data.Wireless.Protocol = ExtractWirelessProtocol(data.Wireless.Name);
                        var (wifiGen2, wifiVer2) = ExtractWifiGenerationAndVersion(data.Wireless.Name);
                        data.Wireless.WifiGeneration = wifiGen2;
                        data.Wireless.WifiVersion = wifiVer2;
                        
                        _logger.LogDebug("Found Wireless adapter from registry: {Name}", regData);
                        break;
                    }
                }
            }

            // PowerShell fallback if no wireless adapter found
            if (!data.Wireless.IsAvailable)
            {
                await ProcessWirelessViaPowerShell(data);
            }

            if (data.Wireless.IsAvailable)
            {
                _logger.LogInformation("Wireless adapter detected - Name: {Name}, Manufacturer: {Manufacturer}, Status: {Status}, Protocol: {Protocol}", 
                    data.Wireless.Name, data.Wireless.Manufacturer, data.Wireless.Status, data.Wireless.Protocol);
            }
            else
            {
                _logger.LogDebug("No Wireless adapter detected on this system");
                data.Wireless = null; // Set to null if no wireless adapter found
            }
        }

        /// <summary>
        /// Extract wireless protocol from adapter name
        /// </summary>
        private string ExtractWirelessProtocol(string name)
        {
            if (string.IsNullOrEmpty(name)) return string.Empty;
            
            var lowerName = name.ToLowerInvariant();
            
            // Wi-Fi 7 / 802.11be
            if (lowerName.Contains("wi-fi 7") || lowerName.Contains("wifi 7") || lowerName.Contains("802.11be"))
                return "Wi-Fi 7 (802.11be)";
            
            // Wi-Fi 6E / 802.11ax 6GHz
            if (lowerName.Contains("wi-fi 6e") || lowerName.Contains("wifi 6e") || lowerName.Contains("6e"))
                return "Wi-Fi 6E (802.11ax)";
            
            // Wi-Fi 6 / 802.11ax
            if (lowerName.Contains("wi-fi 6") || lowerName.Contains("wifi 6") || lowerName.Contains("802.11ax") || lowerName.Contains("ax"))
                return "Wi-Fi 6 (802.11ax)";
            
            // Wi-Fi 5 / 802.11ac
            if (lowerName.Contains("wi-fi 5") || lowerName.Contains("wifi 5") || lowerName.Contains("802.11ac") || lowerName.Contains("ac"))
                return "Wi-Fi 5 (802.11ac)";
            
            // Wi-Fi 4 / 802.11n
            if (lowerName.Contains("wi-fi 4") || lowerName.Contains("wifi 4") || lowerName.Contains("802.11n"))
                return "Wi-Fi 4 (802.11n)";
            
            // Older standards
            if (lowerName.Contains("802.11g"))
                return "802.11g";
            if (lowerName.Contains("802.11b"))
                return "802.11b";
            if (lowerName.Contains("802.11a"))
                return "802.11a";
            
            return string.Empty;
        }

        /// <summary>
        /// Extract WiFi generation (e.g., "Wi-Fi 6E") and version (e.g., "802.11ax") from adapter name
        /// </summary>
        private (string generation, string version) ExtractWifiGenerationAndVersion(string name)
        {
            if (string.IsNullOrEmpty(name)) return (string.Empty, string.Empty);
            
            var lowerName = name.ToLowerInvariant();
            
            // Wi-Fi 7 / 802.11be
            if (lowerName.Contains("wi-fi 7") || lowerName.Contains("wifi 7") || lowerName.Contains("802.11be"))
                return ("Wi-Fi 7", "802.11be");
            
            // Wi-Fi 6E / 802.11ax 6GHz
            if (lowerName.Contains("wi-fi 6e") || lowerName.Contains("wifi 6e") || lowerName.Contains("6e"))
                return ("Wi-Fi 6E", "802.11ax");
            
            // Wi-Fi 6 / 802.11ax
            if (lowerName.Contains("wi-fi 6") || lowerName.Contains("wifi 6") || lowerName.Contains("802.11ax") || lowerName.Contains("ax211") || lowerName.Contains("ax201") || lowerName.Contains("ax200"))
                return ("Wi-Fi 6", "802.11ax");
            
            // Wi-Fi 5 / 802.11ac
            if (lowerName.Contains("wi-fi 5") || lowerName.Contains("wifi 5") || lowerName.Contains("802.11ac") || lowerName.Contains("ac"))
                return ("Wi-Fi 5", "802.11ac");
            
            // Wi-Fi 4 / 802.11n
            if (lowerName.Contains("wi-fi 4") || lowerName.Contains("wifi 4") || lowerName.Contains("802.11n"))
                return ("Wi-Fi 4", "802.11n");
            
            // Older standards
            if (lowerName.Contains("802.11g"))
                return (string.Empty, "802.11g");
            if (lowerName.Contains("802.11b"))
                return (string.Empty, "802.11b");
            if (lowerName.Contains("802.11a"))
                return (string.Empty, "802.11a");
            
            return (string.Empty, string.Empty);
        }

        /// <summary>
        /// Check if a wireless adapter is virtual/software-based rather than real hardware
        /// </summary>
        private bool IsVirtualWirelessAdapter(string? deviceName, string? description, string? manufacturer)
        {
            var nameUpper = (deviceName ?? "").ToUpperInvariant();
            var descUpper = (description ?? "").ToUpperInvariant();
            var mfgUpper = (manufacturer ?? "").ToUpperInvariant();
            
            // Known real wireless hardware - always accept these (but not Bluetooth variants)
            if ((nameUpper.Contains("FASTCONNECT") || descUpper.Contains("FASTCONNECT")) &&
                !nameUpper.Contains("BLUETOOTH") && !descUpper.Contains("BLUETOOTH"))
                return false; // FastConnect is Qualcomm's real Wi-Fi chipset (but dual Bluetooth variant is BT)
            
            // Virtual adapter indicators
            if (nameUpper.Contains("VIRTUAL") || descUpper.Contains("VIRTUAL"))
                return true;
            
            // Wi-Fi Direct is a virtual adapter (peer-to-peer connection feature)
            if (nameUpper.Contains("WI-FI DIRECT") || nameUpper.Contains("WIFI DIRECT"))
                return true;
            
            // Microsoft's Wi-Fi adapters are typically virtual (Direct, Hosted Network, etc.)
            if (mfgUpper.Contains("MICROSOFT") && 
                (nameUpper.Contains("WI-FI") || nameUpper.Contains("WIFI") || nameUpper.Contains("WIRELESS")))
                return true;
            
            // Hyper-V virtual adapters
            if (nameUpper.Contains("HYPER-V") || descUpper.Contains("HYPER-V"))
                return true;
            
            // VPN adapters
            if (nameUpper.Contains("VPN") || descUpper.Contains("VPN"))
                return true;
            
            // Hosted Network Virtual Adapter
            if (nameUpper.Contains("HOSTED NETWORK") || descUpper.Contains("HOSTED NETWORK"))
                return true;
            
            // Policy/Limits devices (Qualcomm)
            if (nameUpper.Contains("LIMITS POLICY") || descUpper.Contains("LIMITS POLICY"))
                return true;
            
            // Management interfaces (Intel Wireless Manageability, etc.)
            if (nameUpper.Contains("MANAGEABILITY") || descUpper.Contains("MANAGEABILITY"))
                return true;
            
            // WMI Provider adapters
            if (nameUpper.Contains("WMI PROVIDER") || descUpper.Contains("WMI PROVIDER"))
                return true;
            
            // Intel management components
            if (mfgUpper.Contains("INTEL") && 
                (nameUpper.Contains("MANAGEMENT") || descUpper.Contains("MANAGEMENT")))
                return true;
            
            // Intel PROSet/Wireless WiFi Software extension (software, not hardware)
            if (nameUpper.Contains("PROSET") || nameUpper.Contains("SOFTWARE EXTENSION"))
                return true;
            
            // Software extensions are not real adapters
            if (nameUpper.Contains("EXTENSION") && nameUpper.Contains("SOFTWARE"))
                return true;
            
            return false;
        }

        /// <summary>
        /// PowerShell fallback for wireless adapter detection
        /// </summary>
        private async Task ProcessWirelessViaPowerShell(HardwareData data)
        {
            try
            {
                _logger.LogDebug("Attempting PowerShell fallback for wireless adapter detection...");
                
                // Improved PowerShell script that filters out virtual adapters
                var powershellScript = @"
try {
    # Get real Wi-Fi adapters (exclude virtual, Wi-Fi Direct, etc.)
    # Include FastConnect for Qualcomm devices
    $adapter = Get-NetAdapter | Where-Object { 
        (($_.InterfaceDescription -like '*Wi*' -or $_.InterfaceDescription -like '*Wireless*' -or $_.InterfaceDescription -like '*WLAN*' -or $_.InterfaceDescription -like '*FastConnect*') -and
        $_.InterfaceDescription -notlike '*Virtual*' -and
        $_.InterfaceDescription -notlike '*Wi-Fi Direct*' -and
        $_.InterfaceDescription -notlike '*Hosted Network*' -and
        $_.InterfaceDescription -notlike '*Bluetooth*') -or
        ($_.PhysicalMediaType -eq 'Native 802.11')
    } | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
    
    if (!$adapter) {
        # Fallback: get any physical wireless adapter even if not connected
        $adapter = Get-NetAdapter | Where-Object { 
            (($_.InterfaceDescription -like '*Wi*' -or $_.InterfaceDescription -like '*Wireless*' -or $_.InterfaceDescription -like '*WLAN*' -or $_.InterfaceDescription -like '*FastConnect*') -and
            $_.InterfaceDescription -notlike '*Virtual*' -and
            $_.InterfaceDescription -notlike '*Wi-Fi Direct*' -and
            $_.InterfaceDescription -notlike '*Bluetooth*') -or
            ($_.PhysicalMediaType -eq 'Native 802.11')
        } | Select-Object -First 1
    }
    
    if ($adapter) {
        $driver = Get-WmiObject Win32_PnPSignedDriver | Where-Object { $_.DeviceName -eq $adapter.InterfaceDescription } | Select-Object -First 1
        ""$($adapter.InterfaceDescription)|$($adapter.MacAddress)|$($adapter.Status)|$($driver.Manufacturer)|$($driver.DriverVersion)|$($driver.DriverDate)""
    } else {
        'NOT_FOUND'
    }
} catch {
    'ERROR'
}";

                var result = await ExecutePowerShellScriptAsync(powershellScript);
                
                if (!string.IsNullOrWhiteSpace(result) && result != "NOT_FOUND" && result != "ERROR")
                {
                    var parts = result.Trim().Split('|');
                    if (parts.Length >= 3 && data.Wireless != null)
                    {
                        data.Wireless.Name = CleanProductName(parts[0]);
                        data.Wireless.MacAddress = parts[1].Replace("-", ":").ToUpper();
                        data.Wireless.Status = parts[2] == "Up" ? "Enabled" : "Disabled";
                        data.Wireless.IsAvailable = true;
                        
                        if (parts.Length >= 4) data.Wireless.Manufacturer = CleanManufacturerName(parts[3]);
                        if (parts.Length >= 5) data.Wireless.DriverVersion = parts[4];
                        if (parts.Length >= 6 && DateTime.TryParse(parts[5], out var driverDate))
                        {
                            data.Wireless.DriverDate = driverDate;
                        }
                        
                        data.Wireless.Protocol = ExtractWirelessProtocol(data.Wireless.Name);
                        var (wifiGen3, wifiVer3) = ExtractWifiGenerationAndVersion(data.Wireless.Name);
                        data.Wireless.WifiGeneration = wifiGen3;
                        data.Wireless.WifiVersion = wifiVer3;
                        
                        _logger.LogDebug("Wireless adapter detected via PowerShell: {Name}", data.Wireless.Name);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug("PowerShell wireless detection failed: {Error}", ex.Message);
            }
        }

        /// <summary>
        /// Process Bluetooth adapter information from osquery results
        /// </summary>
        private async Task ProcessBluetoothInformation(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            _logger.LogDebug("Processing Bluetooth adapter information");

            // Initialize Bluetooth data
            data.Bluetooth = new BluetoothInfo
            {
                Name = string.Empty,
                Manufacturer = string.Empty,
                MacAddress = string.Empty,
                DriverVersion = string.Empty,
                DriverDate = null,
                Status = "Not Present",
                BluetoothVersion = string.Empty,
                IsAvailable = false
            };

            // Process Bluetooth drivers (primary source)
            if (osqueryResults.TryGetValue("bluetooth_adapters", out var bluetoothDrivers) && bluetoothDrivers.Count > 0)
            {
                var driver = bluetoothDrivers[0]; // Use the first Bluetooth adapter found
                
                var deviceName = GetStringValue(driver, "device_name");
                var description = GetStringValue(driver, "description");
                var manufacturer = GetStringValue(driver, "manufacturer");
                var version = GetStringValue(driver, "version");
                var dateStr = GetStringValue(driver, "date");
                
                if (!string.IsNullOrEmpty(deviceName) || !string.IsNullOrEmpty(description))
                {
                    data.Bluetooth.Name = CleanProductName(!string.IsNullOrEmpty(deviceName) ? deviceName : description);
                    data.Bluetooth.Manufacturer = CleanManufacturerName(manufacturer);
                    data.Bluetooth.DriverVersion = version;
                    data.Bluetooth.Status = "Enabled";
                    data.Bluetooth.IsAvailable = true;
                    
                    if (!string.IsNullOrEmpty(dateStr) && DateTime.TryParse(dateStr, out var driverDate))
                    {
                        data.Bluetooth.DriverDate = driverDate;
                    }
                    
                    // Extract Bluetooth version from name
                    data.Bluetooth.BluetoothVersion = ExtractBluetoothVersion(data.Bluetooth.Name);
                    
                    _logger.LogDebug("Found Bluetooth adapter from drivers: {Name} (Manufacturer: {Manufacturer}, Version: {Version})", 
                        data.Bluetooth.Name, data.Bluetooth.Manufacturer, data.Bluetooth.BluetoothVersion);
                }
            }

            // Process Bluetooth registry for additional info
            if (osqueryResults.TryGetValue("bluetooth_registry", out var bluetoothRegistry) && bluetoothRegistry.Count > 0)
            {
                foreach (var reg in bluetoothRegistry)
                {
                    var regData = GetStringValue(reg, "data");
                    if (!string.IsNullOrEmpty(regData) && string.IsNullOrEmpty(data.Bluetooth.Name))
                    {
                        data.Bluetooth.Name = CleanProductName(regData);
                        data.Bluetooth.IsAvailable = true;
                        data.Bluetooth.Status = "Enabled";
                        
                        // Extract Bluetooth version from name
                        data.Bluetooth.BluetoothVersion = ExtractBluetoothVersion(data.Bluetooth.Name);
                        
                        _logger.LogDebug("Found Bluetooth adapter from registry: {Name}", regData);
                        break;
                    }
                }
            }

            // Process Bluetooth radio registry for driver info
            if (osqueryResults.TryGetValue("bluetooth_radio_registry", out var bluetoothRadioRegistry) && bluetoothRadioRegistry.Count > 0)
            {
                foreach (var reg in bluetoothRadioRegistry)
                {
                    var path = GetStringValue(reg, "path");
                    var regData = GetStringValue(reg, "data");
                    
                    if (!string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(regData))
                    {
                        if (path.Contains("DriverDesc", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(data.Bluetooth.Name))
                        {
                            data.Bluetooth.Name = CleanProductName(regData);
                            data.Bluetooth.IsAvailable = true;
                            data.Bluetooth.Status = "Enabled";
                        }
                        else if (path.Contains("ProviderName", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(data.Bluetooth.Manufacturer))
                        {
                            data.Bluetooth.Manufacturer = CleanManufacturerName(regData);
                        }
                    }
                }
            }

            // PowerShell fallback if no Bluetooth adapter found
            if (!data.Bluetooth.IsAvailable)
            {
                await ProcessBluetoothViaPowerShell(data);
            }

            if (data.Bluetooth.IsAvailable)
            {
                _logger.LogInformation("Bluetooth adapter detected - Name: {Name}, Manufacturer: {Manufacturer}, Status: {Status}, Version: {Version}", 
                    data.Bluetooth.Name, data.Bluetooth.Manufacturer, data.Bluetooth.Status, data.Bluetooth.BluetoothVersion);
            }
            else
            {
                _logger.LogDebug("No Bluetooth adapter detected on this system");
                data.Bluetooth = null; // Set to null if no Bluetooth adapter found
            }
        }

        /// <summary>
        /// Extract Bluetooth version from adapter name or description
        /// </summary>
        private string ExtractBluetoothVersion(string name)
        {
            if (string.IsNullOrEmpty(name)) return string.Empty;
            
            var lowerName = name.ToLowerInvariant();
            
            // Check for explicit version numbers
            if (lowerName.Contains("5.4") || lowerName.Contains("bluetooth 5.4"))
                return "5.4";
            if (lowerName.Contains("5.3") || lowerName.Contains("bluetooth 5.3"))
                return "5.3";
            if (lowerName.Contains("5.2") || lowerName.Contains("bluetooth 5.2"))
                return "5.2";
            if (lowerName.Contains("5.1") || lowerName.Contains("bluetooth 5.1"))
                return "5.1";
            if (lowerName.Contains("5.0") || lowerName.Contains("bluetooth 5.0") || lowerName.Contains("bluetooth 5"))
                return "5.0";
            if (lowerName.Contains("4.2") || lowerName.Contains("bluetooth 4.2"))
                return "4.2";
            if (lowerName.Contains("4.1") || lowerName.Contains("bluetooth 4.1"))
                return "4.1";
            if (lowerName.Contains("4.0") || lowerName.Contains("bluetooth 4.0") || lowerName.Contains("bluetooth 4") || lowerName.Contains("bluetooth le"))
                return "4.0";
            
            return string.Empty;
        }

        /// <summary>
        /// PowerShell fallback for Bluetooth adapter detection
        /// </summary>
        private async Task ProcessBluetoothViaPowerShell(HardwareData data)
        {
            try
            {
                _logger.LogDebug("Attempting PowerShell fallback for Bluetooth adapter detection...");
                
                var powershellScript = @"
try {
    $btRadio = Get-PnpDevice | Where-Object { $_.Class -eq 'Bluetooth' -and $_.FriendlyName -like '*Bluetooth*' } | Select-Object -First 1
    if ($btRadio) {
        $driver = Get-WmiObject Win32_PnPSignedDriver | Where-Object { $_.DeviceClass -eq 'Bluetooth' -or $_.DeviceName -like '*Bluetooth*' } | Select-Object -First 1
        ""$($btRadio.FriendlyName)|$($btRadio.Status)|$($driver.Manufacturer)|$($driver.DriverVersion)|$($driver.DriverDate)""
    } else {
        'NOT_FOUND'
    }
} catch {
    'ERROR'
}";

                var result = await ExecutePowerShellScriptAsync(powershellScript);
                
                if (!string.IsNullOrWhiteSpace(result) && result != "NOT_FOUND" && result != "ERROR")
                {
                    var parts = result.Trim().Split('|');
                    if (parts.Length >= 2 && data.Bluetooth != null)
                    {
                        data.Bluetooth.Name = CleanProductName(parts[0]);
                        data.Bluetooth.Status = parts[1] == "OK" ? "Enabled" : "Disabled";
                        data.Bluetooth.IsAvailable = true;
                        
                        if (parts.Length >= 3) data.Bluetooth.Manufacturer = CleanManufacturerName(parts[2]);
                        if (parts.Length >= 4) data.Bluetooth.DriverVersion = parts[3];
                        if (parts.Length >= 5 && DateTime.TryParse(parts[4], out var driverDate))
                        {
                            data.Bluetooth.DriverDate = driverDate;
                        }
                        
                        data.Bluetooth.BluetoothVersion = ExtractBluetoothVersion(data.Bluetooth.Name);
                        
                        _logger.LogDebug("Bluetooth adapter detected via PowerShell: {Name}", data.Bluetooth.Name);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug("PowerShell Bluetooth detection failed: {Error}", ex.Message);
            }
        }

        #region Storage Analysis Mode and Caching

        /// <summary>
        /// Check if cached storage analysis exists and is still valid (less than 24 hours old)
        /// </summary>
        private bool IsCacheValid()
        {
            try
            {
                if (!File.Exists(_storageAnalysisCachePath))
                {
                    _logger.LogDebug("Storage analysis cache not found");
                    return false;
                }

                var fileInfo = new FileInfo(_storageAnalysisCachePath);
                var age = DateTime.UtcNow - fileInfo.LastWriteTimeUtc;
                var isValid = age.TotalSeconds < CacheValiditySeconds;
                
                _logger.LogDebug("Storage analysis cache age: {AgeHours:F1} hours, valid: {IsValid}", 
                    age.TotalHours, isValid);
                
                return isValid;
            }
            catch (Exception ex)
            {
                _logger.LogDebug("Error checking cache validity: {Error}", ex.Message);
                return false;
            }
        }

        /// <summary>
        /// Delete the cache of earlier versions, which can hold fixed or estimated sizes.
        /// </summary>
        private void RemoveLegacyStorageCache()
        {
            try
            {
                File.Delete(StorageQueryPolicy.LegacyCachePath);
            }
            catch (Exception ex)
            {
                _logger.LogDebug("Could not remove the old storage analysis cache: {Error}", ex.Message);
            }
        }

        /// <summary>
        /// Load cached storage analysis results
        /// </summary>
        private List<DirectoryInformation>? LoadCachedStorageAnalysis()
        {
            try
            {
                if (!File.Exists(_storageAnalysisCachePath))
                    return null;

                // The installer resets permissions under the data folder.
                StorageQueryPolicy.RestrictToAdministrators(_storageAnalysisCachePath);
                var json = File.ReadAllText(_storageAnalysisCachePath);
                var cached = JsonSerializer.Deserialize(json, ReportMateJsonContext.Default.ListDirectoryInformation);
                
                if (cached != null)
                {
                    _logger.LogInformation("Loaded {Count} items from storage analysis cache", cached.Count);
                }
                
                return cached;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Error loading storage analysis cache: {Error}", ex.Message);
                return null;
            }
        }

        /// <summary>
        /// Save storage analysis results to cache
        /// </summary>
        private void SaveStorageAnalysisCache(List<DirectoryInformation> analysis)
        {
            try
            {
                var cacheDir = Path.GetDirectoryName(_storageAnalysisCachePath);
                if (!string.IsNullOrEmpty(cacheDir) && !Directory.Exists(cacheDir))
                {
                    Directory.CreateDirectory(cacheDir);
                }

                // Reflection-based serialization is disabled in this build, so the cache
                // goes through the source-generated context or it never gets written.
                var json = JsonSerializer.Serialize(analysis, ReportMateJsonContext.Default.ListDirectoryInformation);
                StorageQueryPolicy.WriteCache(_storageAnalysisCachePath, json);
                
                _logger.LogInformation("Saved storage analysis cache with {Count} items", analysis.Count);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Error saving storage analysis cache: {Error}", ex.Message);
            }
        }

        /// <summary>
        /// Determine if deep storage analysis should run based on storage mode and cache
        /// </summary>
        private bool ShouldRunDeepAnalysis()
        {
            switch (StorageMode)
            {
                case StorageAnalysisMode.Quick:
                    _logger.LogInformation("Storage mode: quick - skipping deep analysis");
                    return false;
                    
                case StorageAnalysisMode.Deep:
                    _logger.LogInformation("Storage mode: deep - forcing deep analysis");
                    return true;
                    
                case StorageAnalysisMode.Auto:
                default:
                    var cacheValid = IsCacheValid();
                    if (cacheValid)
                    {
                        _logger.LogInformation("Storage mode: auto - cache valid, skipping deep analysis");
                    }
                    else
                    {
                        _logger.LogInformation("Storage mode: auto - cache expired/missing, running deep analysis");
                    }
                    return !cacheValid;
            }
        }

        #region Displays

        // EDID identity for attached monitors. osquery cannot supply this: the display
        // data lives under HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY, and osquery's
        // registry table returns zero rows for that subtree when running as SYSTEM,
        // which is how this module ran for 390 devices without ever reporting a monitor.
        // root\wmi answers correctly as SYSTEM and carries the decoded EDID directly.

        private async Task ProcessDisplayInformation(HardwareData data)
        {
            _logger.LogDebug("Processing display EDID information");

            try
            {
                var monitors = await _monitorEdidReader.ReadAsync();

                if (monitors.Count == 0)
                {
                    _logger.LogInformation("No monitors reported - no attached displays, or the display driver does not publish EDID");
                    return;
                }

                foreach (var monitor in monitors)
                {
                    var display = new DisplayDeviceInfo
                    {
                        Name = monitor.Name,
                        SerialNumber = monitor.Serial,
                        ProductId = monitor.ProductCode.ToLowerInvariant(),
                        Online = monitor.Active,
                        Resolution = monitor.Resolution,
                        DiagonalInches = monitor.DiagonalInches,
                        // The agent runs as SYSTEM in session 0, where the desktop APIs that
                        // name the primary monitor see nothing. A single attached panel is
                        // unambiguously the main one; beyond that we cannot tell, and say so
                        // by leaving it false rather than picking one.
                        IsMainDisplay = monitors.Count == 1,
                    };

                    var pnpCode = monitor.PnpCode;
                    if (!string.IsNullOrEmpty(pnpCode))
                    {
                        display.VendorId = MonitorEdidReader.PackEdidVendorId(pnpCode);
                        // Resolve to a real name when we know the code, so the dashboard
                        // shows "Dell" rather than "DEL"; the reconciliation resolves
                        // either form, and prefers the vendor id over both.
                        display.Manufacturer = MonitorEdidReader.ResolveVendorName(pnpCode);
                    }

                    // The friendly name is the panel's own model string ("U2421E"); EDID
                    // carries no separate model field, so mirror it rather than leave a
                    // hole the frontend has to special-case.
                    display.Model = display.Name;

                    var year = monitor.Year;
                    var week = monitor.Week;
                    if (year is >= 1990 && year <= DateTime.UtcNow.Year)
                    {
                        display.ManufactureYear = year;
                        if (week is >= 1 and <= 53)
                        {
                            display.ManufactureWeek = week;
                        }
                    }

                    if (monitor.VideoOutputTechnology is { } technology)
                    {
                        display.ConnectionType = MonitorEdidReader.VideoOutputTechnologyName(technology);
                        display.Type = MonitorEdidReader.IsInternalVideoOutput(technology) ? "internal" : "external";
                    }
                    else
                    {
                        // Without a connection technology we cannot tell a laptop panel from
                        // an attached monitor. Say nothing rather than guess: the server-side
                        // reconciliation cross-checks a display against the host model, and a
                        // wrong "external" there creates a phantom asset.
                        _logger.LogDebug("No connection parameters for monitor {Instance} - leaving type unset", monitor.InstanceName);
                    }

                    data.Displays.Add(display);

                    _logger.LogDebug(
                        "Display: {Name} (serial {Serial}, vendor {Vendor}/{VendorId}, {Type}, {Connection}, {Resolution})",
                        display.Name, display.SerialNumber, display.Manufacturer, display.VendorId,
                        string.IsNullOrEmpty(display.Type) ? "type unknown" : display.Type,
                        display.ConnectionType, display.Resolution);
                }

                _logger.LogInformation(
                    "Displays processed - {Total} attached, {External} external, {WithSerial} carrying a serial",
                    data.Displays.Count,
                    data.Displays.Count(d => d.Type == "external"),
                    data.Displays.Count(d => !string.IsNullOrEmpty(d.SerialNumber)));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to collect display EDID information");
            }
        }

        #endregion

        /// <summary>
        /// Find the storage device that hosts the system volume, which is the disk the
        /// directory analysis describes.
        ///
        /// This cannot match on Name: physical disks are the authoritative source, so Name
        /// carries the hardware model ("SSDPEMKF010T8 NVMe INTEL 1024GB") and Interface the
        /// bus type ("NVMe"). The old predicate looked for "C:" in the name and an interface
        /// of "Logical Drive" - values only the count == 0 fallback branch ever produces - so
        /// it returned null on every machine with a real disk and the whole analysis was
        /// skipped fleet-wide.
        ///
        /// The partition map gives the real answer. Machines where it was unavailable fall
        /// back to the sole internal disk, which by definition holds the system volume.
        /// </summary>
        private StorageDevice? FindSystemVolumeStorage(HardwareData data)
        {
            var systemLetter = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))
                ?.TrimEnd(':', '\\')
                .ToUpperInvariant();

            if (!string.IsNullOrEmpty(systemLetter))
            {
                var hosting = data.Storage.FirstOrDefault(s => s.VolumeLetters.Contains(systemLetter));
                if (hosting != null)
                {
                    _logger.LogDebug("Directory analysis target: {Name} (hosts {Letter}:)", hosting.Name, systemLetter);
                    return hosting;
                }
            }

            var internalDisks = data.Storage.Where(s => s.IsInternal && s.Capacity > 0).ToList();
            if (internalDisks.Count > 0)
            {
                var fallback = internalDisks.Count == 1
                    ? internalDisks[0]
                    : internalDisks.OrderByDescending(s => s.Capacity).First();
                _logger.LogDebug(
                    "Partition map did not attribute {Letter}: to a disk - analysing {Name} as the system disk",
                    systemLetter, fallback.Name);
                return fallback;
            }

            return null;
        }

        /// <summary>
        /// Process storage analysis with mode support (quick/deep/auto)
        /// </summary>
        private void ProcessStorageAnalysisWithMode(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, HardwareData data)
        {
            var primaryStorage = FindSystemVolumeStorage(data);
            if (primaryStorage == null)
            {
                _logger.LogWarning("No primary storage device found for directory analysis");
                return;
            }

            if (ShouldRunDeepAnalysis())
            {
                ProcessStorageAnalysis(osqueryResults, primaryStorage);
                
                // Cache the results
                if (primaryStorage.RootDirectories.Count > 0)
                {
                    SaveStorageAnalysisCache(primaryStorage.RootDirectories);
                }
            }
            else
            {
                // Load from cache if available
                var cached = LoadCachedStorageAnalysis();
                if (cached != null && cached.Count > 0)
                {
                    primaryStorage.RootDirectories = cached;
                    primaryStorage.LastAnalyzed = new FileInfo(_storageAnalysisCachePath).LastWriteTimeUtc;
                    _logger.LogInformation("Using cached storage analysis with {Count} root directories", cached.Count);
                }
                else
                {
                    _logger.LogInformation("No cached storage analysis available, storage details will be limited");
                    primaryStorage.StorageAnalysisEnabled = false;
                }
            }
        }

        #endregion

        /// <summary>
        /// Measure the root folders of the system volume and attach the large files.
        /// </summary>
        private void ProcessStorageAnalysis(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, StorageDevice storage)
        {
            var volumeRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
            _logger.LogInformation("Measuring the root folders of {Root}", volumeRoot);

            storage.RootDirectories = StorageScanner.Scan(
                volumeRoot, storage.Capacity, FormatDirectorySize, StorageScanner.ScanBudget);

            if (storage.RootDirectories.Count == 0)
            {
                _logger.LogWarning("Could not list {Root}; no directory analysis", volumeRoot);
                storage.StorageAnalysisEnabled = false;
                return;
            }

            ProcessLargeFiles(osqueryResults, storage);
            storage.LastAnalyzed = DateTime.UtcNow;

            var incomplete = storage.RootDirectories.Count(d => d.MeasurementStatus != StorageScanner.Complete);
            _logger.LogInformation("Measured {Count} root entries, {Incomplete} of them not in full",
                storage.RootDirectories.Count, incomplete);
        }

        /// <summary>
        /// Process large files from storage analysis
        /// </summary>
        private void ProcessLargeFiles(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, StorageDevice storage)
        {
            if (!osqueryResults.TryGetValue("storage_large_files", out var largeFiles) || largeFiles.Count == 0)
            {
                return;
            }

            _logger.LogDebug("Processing {Count} large files", largeFiles.Count);

            var largeFilesList = new List<FileInformation>();

            foreach (var file in largeFiles)
            {
                var fileInfo = new FileInformation
                {
                    Path = GetStringValue(file, "path") ?? "",
                    Name = GetStringValue(file, "filename") ?? "",
                    Size = GetLongValue(file, "size"),
                    LastModified = GetDateTimeValue(file, "last_modified") ?? DateTime.MinValue,
                    Extension = Path.GetExtension(GetStringValue(file, "filename") ?? ""),
                    FormattedSize = FormatStorageSize(GetLongValue(file, "size"))
                };

                if (!string.IsNullOrEmpty(fileInfo.Path) && fileInfo.Size > 0)
                {
                    largeFilesList.Add(fileInfo);
                }
            }

            // Add large files to appropriate directories
            foreach (var rootDir in storage.RootDirectories)
            {
                // A volume-root group that names no folder exists only to say what was not read.
                if (rootDir.Subdirectories.Count == 0 && rootDir.Path == Path.GetPathRoot(rootDir.Path)) continue;

                var relevantFiles = largeFilesList.Where(f => f.Path.StartsWith(rootDir.Path, StringComparison.OrdinalIgnoreCase)).ToList();
                rootDir.LargeFiles.AddRange(relevantFiles);
            }

            _logger.LogDebug("Added {Count} large files to directory analysis", largeFilesList.Count);
        }

        /// <summary>
        /// Execute a PowerShell script and return the result
        /// </summary>
        /// <summary>
        /// Map drive letters to physical disk numbers via Get-Partition, so logical volume
        /// free space can be attributed to the physical disk it lives on
        /// </summary>
        private async Task<Dictionary<string, int>> GetDriveLetterToDiskMapAsync()
        {
            var map = new Dictionary<string, int>();
            try
            {
                // Coerce to plain string/int properties - Get-Partition's DriveLetter is a char,
                // which older PowerShell serializes to JSON as a character code
                var output = await ExecutePowerShellScriptAsync(
                    "Get-Partition | Where-Object DriveLetter | ForEach-Object { [PSCustomObject]@{ Letter = [string]$_.DriveLetter; Disk = [int]$_.DiskNumber } } | ConvertTo-Json -Compress");

                if (string.IsNullOrWhiteSpace(output))
                {
                    return map;
                }

                var trimmed = output.Trim();
                if (!trimmed.StartsWith("["))
                {
                    trimmed = $"[{trimmed}]"; // Single partition serializes as a bare object
                }

                using var doc = System.Text.Json.JsonDocument.Parse(trimmed);
                foreach (var element in doc.RootElement.EnumerateArray())
                {
                    if (element.TryGetProperty("Letter", out var letterProp) &&
                        element.TryGetProperty("Disk", out var diskProp) &&
                        letterProp.ValueKind == System.Text.Json.JsonValueKind.String &&
                        diskProp.TryGetInt32(out var diskNumber))
                    {
                        var letter = letterProp.GetString();
                        if (!string.IsNullOrEmpty(letter))
                        {
                            map[letter.ToUpperInvariant()] = diskNumber;
                        }
                    }
                }

                _logger.LogDebug("Mapped {Count} drive letters to physical disks", map.Count);
            }
            catch (Exception ex)
            {
                _logger.LogDebug("Drive letter to disk mapping failed: {Error}", ex.Message);
            }

            return map;
        }

        /// <summary>
        /// Bus types that mean the drive is attached rather than built in. Everything else
        /// (NVMe, SATA, RAID, SAS, ...) is treated as internal.
        /// </summary>
        private static readonly HashSet<string> RemovableBusTypes = new(StringComparer.OrdinalIgnoreCase)
        {
            "USB", "1394", "SD", "MMC", "Fibre Channel", "iSCSI"
        };

        /// <summary>
        /// Map physical disk numbers to their bus type via Get-PhysicalDisk. osquery's
        /// disk_info.type is the WMI InterfaceType, which reports "SCSI" for both an internal
        /// NVMe drive and a USB-attached SSD, so it cannot be used to tell them apart.
        /// </summary>
        private async Task<Dictionary<int, string>> GetDiskBusTypeMapAsync()
        {
            var map = new Dictionary<int, string>();
            try
            {
                var output = await ExecutePowerShellScriptAsync(
                    "Get-PhysicalDisk | ForEach-Object { [PSCustomObject]@{ Disk = [int]$_.DeviceId; Bus = [string]$_.BusType } } | ConvertTo-Json -Compress");

                if (string.IsNullOrWhiteSpace(output))
                {
                    return map;
                }

                var trimmed = output.Trim();
                if (!trimmed.StartsWith("["))
                {
                    trimmed = $"[{trimmed}]"; // A single disk serializes as a bare object
                }

                using var doc = System.Text.Json.JsonDocument.Parse(trimmed);
                foreach (var element in doc.RootElement.EnumerateArray())
                {
                    if (element.TryGetProperty("Disk", out var diskProp) &&
                        element.TryGetProperty("Bus", out var busProp) &&
                        diskProp.TryGetInt32(out var diskNumber) &&
                        busProp.ValueKind == System.Text.Json.JsonValueKind.String)
                    {
                        var bus = busProp.GetString();
                        if (!string.IsNullOrEmpty(bus))
                        {
                            map[diskNumber] = bus;
                        }
                    }
                }

                _logger.LogDebug("Mapped bus types for {Count} physical disks", map.Count);
            }
            catch (Exception ex)
            {
                _logger.LogDebug("Physical disk bus type mapping failed: {Error}", ex.Message);
            }

            return map;
        }

        /// <summary>
        /// Clean a WMI disk serial. WMI pads NVMe serials into underscore-grouped hex and
        /// appends a trailing period, neither of which appears on the drive's own label.
        /// </summary>
        private static string NormalizeSerial(string? serial)
        {
            if (string.IsNullOrWhiteSpace(serial))
            {
                return string.Empty;
            }

            return serial.Trim().TrimEnd('.').Trim();
        }

        /// <summary>
        /// Resolve the physical disk number for a disk_info row, from the disk_index column
        /// or the device path (\\.\PHYSICALDRIVE0)
        /// </summary>
        private static int ParseDiskIndex(Dictionary<string, object> disk)
        {
            var indexValue = GetStringValue(disk, "disk_index");
            if (int.TryParse(indexValue, out var index))
            {
                return index;
            }

            var name = GetStringValue(disk, "name") ?? string.Empty;
            const string marker = "PHYSICALDRIVE";
            var pos = name.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (pos >= 0 && int.TryParse(name.Substring(pos + marker.Length), out var parsed))
            {
                return parsed;
            }

            return -1;
        }

        /// <summary>
        /// Run a PowerShell script and return its standard output.
        ///
        /// The storage scripts walk whole directory trees, so a run that never returns is a
        /// realistic outcome rather than a theoretical one: without a deadline a single wedged
        /// child holds up the whole hardware module on every collection. Both pipes are drained
        /// concurrently because reading one to completion first deadlocks as soon as the child
        /// fills the pipe nobody is reading.
        /// </summary>
        private async Task<string> ExecutePowerShellScriptAsync(string script, int timeoutMs = DefaultScriptTimeoutMs)
        {
            try
            {
                using var process = new System.Diagnostics.Process();
                process.StartInfo.FileName = "powershell.exe";
                process.StartInfo.Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{BoundedProcess.WithSilentProgress(script).Replace("\"", "\\\"")}\"";
                process.StartInfo.UseShellExecute = false;
                process.StartInfo.RedirectStandardOutput = true;
                process.StartInfo.RedirectStandardError = true;
                process.StartInfo.CreateNoWindow = true;

                process.Start();

                var outputTask = process.StandardOutput.ReadToEndAsync();
                var errorTask = process.StandardError.ReadToEndAsync();

                using var timeout = new CancellationTokenSource(timeoutMs);
                try
                {
                    await process.WaitForExitAsync(timeout.Token);
                }
                catch (OperationCanceledException)
                {
                    _logger.LogWarning("PowerShell script exceeded {TimeoutMs}ms - terminating", timeoutMs);
                    try { process.Kill(entireProcessTree: true); } catch { }

                    // Keep whatever the script already emitted: these scripts write one record
                    // per directory, so a truncated run still carries usable rows.
                    var partial = await outputTask;
                    return partial.Trim();
                }

                var output = await outputTask;
                var error = await errorTask;

                if (!string.IsNullOrEmpty(error))
                {
                    _logger.LogDebug("PowerShell script error: {Error}", error);
                }
                
                return output.Trim();
            }
            catch (Exception ex)
            {
                _logger.LogDebug("Failed to execute PowerShell script: {Error}", ex.Message);
                return string.Empty;
            }
        }
    }
}
