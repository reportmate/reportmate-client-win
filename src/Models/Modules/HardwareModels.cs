#nullable enable
using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;
using ReportMate.WindowsClient.Models.Modules;

namespace ReportMate.WindowsClient.Models.Modules
{
    /// <summary>
    /// Hardware module data - Physical device information
    /// </summary>
    public class HardwareData : BaseModuleData
    {
        public string Manufacturer { get; set; } = string.Empty;
        public string Model { get; set; } = string.Empty;
        public ProcessorInfo Processor { get; set; } = new();
        public MemoryInfo Memory { get; set; } = new();
        public List<StorageDevice> Storage { get; set; } = new();
        public GraphicsInfo Graphics { get; set; } = new();
        public List<DisplayDeviceInfo> Displays { get; set; } = new();
        public List<UsbDevice> UsbDevices { get; set; } = new();
        public BatteryInfo? Battery { get; set; }
        public ThermalInfo? Thermal { get; set; }
        public NpuInfo? Npu { get; set; }
        public WirelessInfo? Wireless { get; set; }
        public BluetoothInfo? Bluetooth { get; set; }
        public PowerPlanInfo? PowerPlan { get; set; }
    }

    public class ProcessorInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
        public int Cores { get; set; }
        public int LogicalProcessors { get; set; }
        public string Architecture { get; set; } = string.Empty;
        public double BaseSpeed { get; set; } // GHz
        public double MaxSpeed { get; set; } // GHz
        public string Socket { get; set; } = string.Empty;
    }

    public class MemoryInfo
    {
        public long TotalPhysical { get; set; } // bytes
        public long AvailablePhysical { get; set; } // bytes
        public long TotalVirtual { get; set; } // bytes
        public long AvailableVirtual { get; set; } // bytes
        public List<MemoryModule> Modules { get; set; } = new();
    }

    public class MemoryModule
    {
        public string Manufacturer { get; set; } = string.Empty;
        public long Capacity { get; set; } // bytes
        public string Type { get; set; } = string.Empty; // DDR4, DDR5, etc.
        public int Speed { get; set; } // MHz
        public string Location { get; set; } = string.Empty;
    }

    public class StorageDevice
    {
        public string Name { get; set; } = string.Empty;
        public string Model { get; set; } = string.Empty; // Hardware model, e.g. "Samsung SSD 980 1TB"
        public string SerialNumber { get; set; } = string.Empty; // Physical disk serial for hardware identification
        public string Type { get; set; } = string.Empty; // SSD, HDD, NVMe
        public long Capacity { get; set; } // bytes
        public long FreeSpace { get; set; } // bytes
        public string Interface { get; set; } = string.Empty; // SATA, PCIe, etc.
        public string Health { get; set; } = string.Empty;
        public bool IsInternal { get; set; } = true; // Internal vs external/removable drive

        /// <summary>
        /// Drive letters of the volumes carved out of this physical disk ("C", "D"),
        /// from the partition map. Finds the disk that hosts the system volume - the
        /// reported Name is a hardware model and cannot identify it - and lets reports
        /// label which disk is C:. Windows only; other platforms leave it empty.
        /// </summary>
        public List<string> VolumeLetters { get; set; } = new();

        // Storage Management - Directory-level analysis
        public List<DirectoryInformation> RootDirectories { get; set; } = new();
        public DateTime? LastAnalyzed { get; set; }
        public bool StorageAnalysisEnabled { get; set; } = true;
    }

    public class DirectoryInformation
    {
        public string Path { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public long Size { get; set; } // bytes
        public long FileCount { get; set; }
        public long SubdirectoryCount { get; set; }
        public int Depth { get; set; }
        public DateTime LastModified { get; set; }
        public List<DirectoryInformation> Subdirectories { get; set; } = new();
        public List<FileInformation> LargeFiles { get; set; } = new(); // Files > 100MB
        public string DriveRoot { get; set; } = string.Empty; // C:, D:, etc.
        
        // Summary statistics
        public double PercentageOfDrive { get; set; }
        public string FormattedSize { get; set; } = string.Empty;
        public DirectoryCategory Category { get; set; } = DirectoryCategory.Other;

        /// <summary>"complete", "partial" (Size is a lower bound) or "unknown".</summary>
        public string? MeasurementStatus { get; set; }
    }

    public class FileInformation
    {
        public string Path { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public long Size { get; set; } // bytes
        public string Extension { get; set; } = string.Empty;
        public DateTime LastModified { get; set; }
        public string FormattedSize { get; set; } = string.Empty;
    }

    public enum DirectoryCategory
    {
        System,          // Windows, System32, etc.
        ProgramFiles,    // Program Files, Program Files (x86)
        ProgramData,     // ProgramData
        Users,           // Users folder and subdirectories
        Applications,    // Installed applications
        Cache,           // Temporary files, cache directories
        Documents,       // User documents, downloads, etc.
        Media,           // Pictures, Videos, Music
        Other            // Everything else
    }

    public class GraphicsInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
        public long MemorySize { get; set; } // bytes
        public string DriverVersion { get; set; } = string.Empty;
        public DateTime? DriverDate { get; set; }
    }

    /// <summary>
    /// A monitor attached to this machine, identified from its EDID.
    /// Property names serialize to the same camelCase keys the macOS client emits,
    /// so the API stores one display shape for both platforms.
    /// </summary>
    public class DisplayDeviceInfo
    {
        public string Name { get; set; } = string.Empty;
        public string SerialNumber { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
        public string Model { get; set; } = string.Empty;
        public string Type { get; set; } = string.Empty; // internal | external

        /// <summary>
        /// EDID manufacturer id as lowercase hex - the three-letter PNP code packed
        /// five bits per letter ("DEL" -> 10ac). Asset inventory keys on this rather
        /// than the manufacturer string, which differs between the two clients.
        /// </summary>
        public string VendorId { get; set; } = string.Empty;
        public string ProductId { get; set; } = string.Empty;

        /// <summary>Year and week pair from the EDID; week alone is meaningless and
        /// year alone collapses every panel to 1 January, so both or neither.</summary>
        public int? ManufactureYear { get; set; }
        public int? ManufactureWeek { get; set; }

        /// <summary>Native resolution from the panel's preferred EDID source mode.</summary>
        public string Resolution { get; set; } = string.Empty;
        public string ConnectionType { get; set; } = string.Empty;

        /// <summary>Panel diagonal in inches, derived from the EDID physical dimensions.</summary>
        public double? DiagonalInches { get; set; }

        public bool IsMainDisplay { get; set; }
        public bool Online { get; set; } = true;
    }

    public class UsbDevice
    {
        public string Name { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
        public string VendorId { get; set; } = string.Empty;
        public string ProductId { get; set; } = string.Empty;
        public string SerialNumber { get; set; } = string.Empty;
    }

    public class BatteryInfo
    {
        public int ChargePercent { get; set; }
        public bool IsCharging { get; set; }
        public TimeSpan? EstimatedRuntime { get; set; }
        public int CycleCount { get; set; }
        public string Health { get; set; } = string.Empty;
    }

    public class ThermalInfo
    {
        public double CpuTemperature { get; set; }
        public double GpuTemperature { get; set; }
        public List<FanInfo> Fans { get; set; } = new();
    }

    public class FanInfo
    {
        public string Name { get; set; } = string.Empty;
        public int Speed { get; set; } // RPM
        public int MaxSpeed { get; set; } // RPM
    }

    public class NpuInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
        public string Architecture { get; set; } = string.Empty;
        public double ComputeUnits { get; set; } // TOPS (Tera Operations Per Second)
        public DateTime? DriverDate { get; set; }
        public bool IsAvailable { get; set; }
    }

    /// <summary>
    /// Wireless network adapter information
    /// </summary>
    public class WirelessInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
        public string MacAddress { get; set; } = string.Empty;
        public string DriverVersion { get; set; } = string.Empty;
        public DateTime? DriverDate { get; set; }
        public string Status { get; set; } = string.Empty; // Enabled, Disabled, Not Present
        public string Protocol { get; set; } = string.Empty; // 802.11ax, 802.11ac, etc.
        public string WifiGeneration { get; set; } = string.Empty; // Wi-Fi 6E, Wi-Fi 6, Wi-Fi 5, etc.
        public string WifiVersion { get; set; } = string.Empty; // 802.11ax, 802.11ac, etc.
        public bool IsAvailable { get; set; }
    }

    /// <summary>
    /// Bluetooth adapter information
    /// </summary>
    public class BluetoothInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
        public string MacAddress { get; set; } = string.Empty;
        public string DriverVersion { get; set; } = string.Empty;
        public DateTime? DriverDate { get; set; }
        public string Status { get; set; } = string.Empty; // Enabled, Disabled, Not Present
        public string BluetoothVersion { get; set; } = string.Empty; // 5.0, 5.2, 5.3, etc.
        public bool IsAvailable { get; set; }
    }

    /// <summary>
    /// Power plan information - Active power plan configuration
    /// </summary>
    public class PowerPlanInfo
    {
        /// <summary>
        /// Active power plan name (e.g., "Balanced", "High performance", "Lenovo Default")
        /// </summary>
        public string Name { get; set; } = string.Empty;
        
        /// <summary>
        /// Active power plan GUID
        /// </summary>
        public string Guid { get; set; } = string.Empty;
        
        /// <summary>
        /// True when the active plan is one of the built-in Windows plans (Balanced, High performance, Power saver)
        /// False for vendor-defined plans like "Lenovo Default"
        /// </summary>
        public bool IsStandard { get; set; }
    }
}
