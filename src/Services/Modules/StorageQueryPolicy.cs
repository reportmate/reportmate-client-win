#nullable enable
using System;
using System.Collections.Generic;
using System.IO;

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

        private static string CacheFile(string name) => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ManagedReports", "cache", name);
    }
}
