#nullable enable
using System.Collections.Generic;
using System.Text.Json.Serialization;
using ReportMate.WindowsClient.Models;
using ReportMate.WindowsClient.Models.Modules;
using ReportMate.WindowsClient.Services;
using ReportMate.WindowsClient.Services.Modules;
using ReportMate.WindowsClient.DataProcessing;

namespace ReportMate.WindowsClient.Models;

/// <summary>
/// JSON serialization context for NativeAOT compatibility
/// This enables source-generated JSON serialization instead of reflection
/// Only includes types that are actually serialized by the application
/// </summary>
[JsonSerializable(typeof(Dictionary<string, object>))]
[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(Dictionary<string, List<Dictionary<string, object>>>))]
[JsonSerializable(typeof(List<Dictionary<string, object>>))]
[JsonSerializable(typeof(List<object>))]
[JsonSerializable(typeof(object))]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(int))]
[JsonSerializable(typeof(long))]
[JsonSerializable(typeof(double))]
[JsonSerializable(typeof(float))]
[JsonSerializable(typeof(decimal))]
[JsonSerializable(typeof(bool))]
[JsonSerializable(typeof(object[]))]
[JsonSerializable(typeof(System.Text.Json.JsonElement))]
[JsonSerializable(typeof(System.Text.Json.JsonDocument))]
// Note: DeviceInfo is from Services namespace (legacy compatibility)
[JsonSerializable(typeof(Services.DeviceInfo))]
// Data processing types (legacy)
[JsonSerializable(typeof(DataProcessing.ProcessedDeviceData))]
[JsonSerializable(typeof(DataProcessing.BasicDeviceInfo))]
[JsonSerializable(typeof(DataProcessing.OperatingSystemInfo), TypeInfoPropertyName = "LegacyOperatingSystemInfo")]
[JsonSerializable(typeof(DataProcessing.HardwareInfo), TypeInfoPropertyName = "LegacyHardwareInfo")]
[JsonSerializable(typeof(DataProcessing.NetworkInfo), TypeInfoPropertyName = "LegacyNetworkInfo")]
[JsonSerializable(typeof(DataProcessing.SecurityInfo))]
[JsonSerializable(typeof(DataProcessing.ManagementInfo))]
[JsonSerializable(typeof(DataProcessing.ApplicationInfo), TypeInfoPropertyName = "LegacyApplicationInfo")]
[JsonSerializable(typeof(List<DataProcessing.ApplicationInfo>), TypeInfoPropertyName = "LegacyApplicationInfoList")]
// Modular data types (new architecture)
// Module data classes
[JsonSerializable(typeof(BaseModuleData))]
[JsonSerializable(typeof(EventMetadata))]
[JsonSerializable(typeof(UnifiedDevicePayload))]
[JsonSerializable(typeof(ApplicationsData))]
[JsonSerializable(typeof(ApplicationUsageSnapshot))]
[JsonSerializable(typeof(ApplicationUsageSummary))]
[JsonSerializable(typeof(ApplicationUsageSession))]
[JsonSerializable(typeof(List<ApplicationUsageSummary>), TypeInfoPropertyName = "ApplicationUsageSummaryList")]
[JsonSerializable(typeof(List<ApplicationUsageSession>), TypeInfoPropertyName = "ApplicationUsageSessionList")]
[JsonSerializable(typeof(DailyUsageSummary))]
[JsonSerializable(typeof(List<DailyUsageSummary>), TypeInfoPropertyName = "DailyUsageSummaryList")]
[JsonSerializable(typeof(HardwareData), TypeInfoPropertyName = "ModularHardwareData")]
[JsonSerializable(typeof(InventoryData))]
[JsonSerializable(typeof(InstallsData))]
[JsonSerializable(typeof(CimianReportFileInfo))]
// Cimian Technical Specification v1.0 models
[JsonSerializable(typeof(Modules.CimianSessionData))]
[JsonSerializable(typeof(Modules.CimianPackageItem))]
[JsonSerializable(typeof(Modules.CimianEventData))]
[JsonSerializable(typeof(List<Modules.CimianPackageItem>))]
[JsonSerializable(typeof(List<Modules.CimianEventData>))]
// CimianInfo and nested types for proper Items serialization
[JsonSerializable(typeof(Modules.CimianInfo))]
[JsonSerializable(typeof(Modules.CimianItem))]
[JsonSerializable(typeof(Modules.CimianSession))]
[JsonSerializable(typeof(Modules.CimianEvent))]
[JsonSerializable(typeof(Modules.CimianLoopDetails))]
[JsonSerializable(typeof(Modules.CimianPackageAttempt))]
[JsonSerializable(typeof(Modules.CimianSystemRequirements))]
[JsonSerializable(typeof(List<Modules.CimianItem>))]
[JsonSerializable(typeof(List<Modules.CimianSession>))]
[JsonSerializable(typeof(List<Modules.CimianEvent>))]
[JsonSerializable(typeof(ManagementData), TypeInfoPropertyName = "ModularManagementData")]
[JsonSerializable(typeof(NetworkData), TypeInfoPropertyName = "ModularNetworkData")]
[JsonSerializable(typeof(NetworkQualityState))]
[JsonSerializable(typeof(PeripheralsModuleData))]
[JsonSerializable(typeof(PrinterData))]
[JsonSerializable(typeof(ProfilesData))]
[JsonSerializable(typeof(SecurityData), TypeInfoPropertyName = "ModularSecurityData")]
[JsonSerializable(typeof(SystemData))]
// Identity module types
[JsonSerializable(typeof(IdentityData))]
[JsonSerializable(typeof(Modules.UserAccount))]
[JsonSerializable(typeof(Modules.GroupInfo))]
[JsonSerializable(typeof(Modules.LoggedInUser))]
[JsonSerializable(typeof(Modules.LoginHistoryEntry))]
[JsonSerializable(typeof(Modules.DirectoryServicesInfo))]
[JsonSerializable(typeof(Modules.ActiveDirectoryInfo))]
[JsonSerializable(typeof(Modules.EntraIdInfo))]
[JsonSerializable(typeof(Modules.IdentitySummary))]
[JsonSerializable(typeof(List<Modules.UserAccount>))]
[JsonSerializable(typeof(List<Modules.GroupInfo>))]
[JsonSerializable(typeof(List<Modules.LoggedInUser>))]
[JsonSerializable(typeof(List<Modules.LoginHistoryEntry>))]
// Identity module Windows Hello types (migrated from Security)
[JsonSerializable(typeof(Modules.WindowsHelloInfo))]
[JsonSerializable(typeof(Modules.CredentialProviderInfo))]
[JsonSerializable(typeof(Modules.CredentialProvider))]
[JsonSerializable(typeof(Modules.BiometricServiceInfo))]
[JsonSerializable(typeof(Modules.BiometricDevice))]
[JsonSerializable(typeof(Modules.WindowsHelloPolicyInfo))]
[JsonSerializable(typeof(Modules.WindowsHelloPolicySetting))]
[JsonSerializable(typeof(Modules.NgcKeyStorageInfo))]
[JsonSerializable(typeof(Modules.KeyStorageProvider))]
[JsonSerializable(typeof(Modules.CredentialGuardInfo))]
[JsonSerializable(typeof(Modules.CredentialGuardSetting))]
[JsonSerializable(typeof(Modules.WindowsHelloEvent))]
[JsonSerializable(typeof(Modules.WebAuthNInfo))]
[JsonSerializable(typeof(Modules.WebAuthNSetting))]
[JsonSerializable(typeof(List<Modules.CredentialProvider>))]
[JsonSerializable(typeof(List<Modules.BiometricDevice>))]
[JsonSerializable(typeof(List<Modules.WindowsHelloPolicySetting>))]
[JsonSerializable(typeof(List<Modules.KeyStorageProvider>))]
[JsonSerializable(typeof(List<Modules.CredentialGuardSetting>))]
[JsonSerializable(typeof(List<Modules.WindowsHelloEvent>))]
[JsonSerializable(typeof(List<Modules.WebAuthNSetting>))]
// Security module certificate types
[JsonSerializable(typeof(Modules.CertificateInfo))]
[JsonSerializable(typeof(List<Modules.CertificateInfo>))]
// Security module SecureBoot/UEFI types
[JsonSerializable(typeof(Modules.SecureBootInfo))]
[JsonSerializable(typeof(Modules.UefiCertificateInfo))]
[JsonSerializable(typeof(List<Modules.UefiCertificateInfo>))]
[JsonSerializable(typeof(Modules.FirmwarePasswordInfo))]
// Individual modular model types (to resolve conflicts)
[JsonSerializable(typeof(Modules.ProcessorInfo), TypeInfoPropertyName = "ModularProcessorInfo")]
[JsonSerializable(typeof(Modules.MemoryInfo), TypeInfoPropertyName = "ModularMemoryInfo")]
[JsonSerializable(typeof(Modules.OperatingSystemInfo), TypeInfoPropertyName = "ModularOperatingSystemInfo")]
[JsonSerializable(typeof(Modules.InstalledApplication), TypeInfoPropertyName = "ModularInstalledApplication")]
[JsonSerializable(typeof(Modules.NetworkInterface), TypeInfoPropertyName = "ModularNetworkInterface")]
[JsonSerializable(typeof(Modules.WifiNetwork), TypeInfoPropertyName = "ModularWifiNetwork")]
[JsonSerializable(typeof(Modules.ActiveConnectionInfo), TypeInfoPropertyName = "ModularActiveConnectionInfo")]

[JsonSerializable(typeof(Modules.BitLockerInfo), TypeInfoPropertyName = "ModularBitLockerInfo")]
[JsonSerializable(typeof(List<Modules.InstalledApplication>), TypeInfoPropertyName = "ModularInstalledApplicationList")]
[JsonSerializable(typeof(List<Modules.NetworkInterface>), TypeInfoPropertyName = "ModularNetworkInterfaceList")]
[JsonSerializable(typeof(List<Modules.WifiNetwork>), TypeInfoPropertyName = "ModularWifiNetworkList")]
// Modular osquery types
[JsonSerializable(typeof(Services.EnabledModulesConfig))]
[JsonSerializable(typeof(Services.OsQueryModule))]
// Profile module policy collection result
[JsonSerializable(typeof(Modules.PolicyCollectionResult[]), TypeInfoPropertyName = "PolicyCollectionResultArray")]
// Analytics types for performance data
[JsonSerializable(typeof(Modules.PerformanceAnalytics))]
[JsonSerializable(typeof(Modules.BatchOperationsAnalytics))]
[JsonSerializable(typeof(Modules.BlockingApplicationInfo))]
[JsonSerializable(typeof(Modules.PerformanceTrends))]
[JsonSerializable(typeof(Modules.EventAnalytics))]
[JsonSerializable(typeof(Modules.PackageAnalytics))]
[JsonSerializable(typeof(Modules.CacheStatusAnalytics))]
[JsonSerializable(typeof(Dictionary<string, Modules.BlockingApplicationInfo>))]
[JsonSerializable(typeof(Dictionary<string, Modules.PackageAnalytics>))]
[JsonSerializable(typeof(Dictionary<string, int>))]
// Storage Management types for hardware module
[JsonSerializable(typeof(Modules.StorageDevice))]
[JsonSerializable(typeof(Modules.DirectoryInformation))]
[JsonSerializable(typeof(Modules.FileInformation))]
[JsonSerializable(typeof(List<Modules.StorageDevice>))]
[JsonSerializable(typeof(List<Modules.DirectoryInformation>))]
[JsonSerializable(typeof(List<Modules.FileInformation>))]
[JsonSerializable(typeof(Modules.DirectoryCategory))]
// Anonymous types used in data transmission
[JsonSerializable(typeof(Dictionary<string, object>))]
[JsonSerializable(typeof(object))]
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    AllowTrailingCommas = true,
    // Enable reflection-based fallback for anonymous types while maintaining AOT compatibility
    UseStringEnumConverter = true
)]
public partial class ReportMateJsonContext : JsonSerializerContext
{
}
