#nullable enable
using System;
using System.Collections.Generic;

namespace ReportMate.WindowsClient.DataProcessing
{
    /// <summary>
    /// Simplified data structure for processed device information
    /// This replaces the complex processing done in Azure Functions
    /// </summary>
    public class ProcessedDeviceData
    {
        public string DeviceId { get; set; } = string.Empty;
        public BasicDeviceInfo BasicInfo { get; set; } = new();
        public OperatingSystemInfo OperatingSystem { get; set; } = new();
        public HardwareInfo Hardware { get; set; } = new();
        public NetworkInfo Network { get; set; } = new();
        public SecurityInfo Security { get; set; } = new();
        public ManagementInfo Management { get; set; } = new();
        public List<ApplicationInfo> Applications { get; set; } = new();
        public DateTime LastUpdated { get; set; } = DateTime.UtcNow;
        public string ClientVersion { get; set; } = string.Empty;
        public string Platform { get; set; } = "Windows";
    }

    public class BasicDeviceInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Model { get; set; } = string.Empty;
        public string SerialNumber { get; set; } = string.Empty;
        public string AssetTag { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
    }

    public class OperatingSystemInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Version { get; set; } = string.Empty;
        public string Build { get; set; } = string.Empty;
        public string Architecture { get; set; } = string.Empty;
        public DateTime? InstallDate { get; set; }
        public TimeSpan? Uptime { get; set; }
    }

    public class HardwareInfo
    {
        public string Processor { get; set; } = string.Empty;
        public int Cores { get; set; }
        public string Architecture { get; set; } = string.Empty;
        public string Memory { get; set; } = string.Empty;
        public string Storage { get; set; } = string.Empty;
        public string Graphics { get; set; } = string.Empty;
        public string Model { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
    }

    public class NetworkInfo
    {
        public string IpAddress { get; set; } = string.Empty;
        public string MacAddress { get; set; } = string.Empty;
        public string Hostname { get; set; } = string.Empty;
        public string ConnectionType { get; set; } = string.Empty;
    }

    public class SecurityInfo
    {
        public Dictionary<string, object> Features { get; set; } = new();
    }

    public class ManagementInfo
    {
        public bool Enrolled { get; set; }
        public string Vendor { get; set; } = string.Empty;
        public string ServerUrl { get; set; } = string.Empty;
    }

    public class ApplicationInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Version { get; set; } = string.Empty;
        public string Publisher { get; set; } = string.Empty;
        public DateTime? InstallDate { get; set; }
    }
}
