#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace ReportMate.WindowsClient.Services.Modules
{
    /// <summary>
    /// Limits the recursive storage scans to the runs that use them. The hardware module
    /// reuses its storage analysis for a day, so scanning on every collection only costs
    /// disk time and can exceed the normal query timeout on large drives.
    /// </summary>
    public static class StorageQueryPolicy
    {
        public static readonly TimeSpan AnalysisValidity = TimeSpan.FromHours(24);
        public static readonly TimeSpan DeepQueryTimeout = TimeSpan.FromMinutes(10);

        private static readonly HashSet<string> DeepQueries = new(StringComparer.OrdinalIgnoreCase)
        {
            "storage_large_files",
        };

        public static bool IsDeepQuery(string queryName) => DeepQueries.Contains(queryName);

        public static bool ShouldRunDeepQueries(string? storageMode, DateTime? lastAnalysisUtc, DateTime nowUtc) =>
            storageMode?.ToLowerInvariant() switch
            {
                "quick" => false,
                "deep" => true,
                _ => lastAnalysisUtc is null || nowUtc - lastAnalysisUtc.Value >= AnalysisValidity,
            };

        // Versioned, so a cache written by an earlier version is never read back.
        public static string CachePath => CacheFile("storage_analysis_v2.json");

        public static string LegacyCachePath => CacheFile("storage_analysis.json");

        public static DateTime? LastAnalysisTime() =>
            File.Exists(CachePath) ? File.GetLastWriteTimeUtc(CachePath) : null;

        /// <summary>Writes the cache so that only SYSTEM and Administrators can read it.</summary>
        public static void WriteCache(string path, string json)
        {
            // A new file takes its permissions as it is created, so it is never readable by others.
            File.Delete(path);
            using var stream = new FileInfo(path).Create(
                FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, AdministratorsOnly());
            stream.Write(Encoding.UTF8.GetBytes(json));
        }

        public static void RestrictToAdministrators(string path) =>
            new FileInfo(path).SetAccessControl(AdministratorsOnly());

        private static FileSecurity AdministratorsOnly()
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(sid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            }
            return security;
        }

        private static string CacheFile(string name) => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ManagedReports", "cache", name);
    }
}
