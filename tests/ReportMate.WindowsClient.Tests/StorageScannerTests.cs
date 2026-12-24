#nullable enable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using ReportMate.WindowsClient.Models;
using ReportMate.WindowsClient.Models.Modules;
using ReportMate.WindowsClient.Services.Modules;
using Xunit;

namespace ReportMate.WindowsClient.Tests
{
    public class StorageScannerTests : IDisposable
    {
        private const int MB = 1024 * 1024;
        private readonly string _root = Path.Combine(Path.GetTempPath(), "rm-scan-" + Guid.NewGuid().ToString("N"));

        public StorageScannerTests() => Directory.CreateDirectory(_root);

        public void Dispose()
        {
            // Junctions go first so that deleting the tree cannot reach through them.
            foreach (var link in Directory.GetDirectories(_root, "link*", SearchOption.AllDirectories))
                Directory.Delete(link);
            Directory.Delete(_root, true);
        }

        private string Write(string relative, int bytes)
        {
            var path = Path.Combine(_root, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            using var stream = File.Create(path);
            stream.SetLength(bytes);
            return path;
        }

        private List<DirectoryInformation> Scan(TimeSpan? budget = null) =>
            StorageScanner.Scan(_root + "\\", 1000L * MB, b => $"{b} B", budget ?? TimeSpan.FromMinutes(1));

        private static DirectoryInformation Other(List<DirectoryInformation> roots, string name) =>
            roots.Single(r => r.Name == "Other Directories").Subdirectories.Single(d => d.Name == name);

        [Fact]
        public void SizesAreWhatIsOnDisk()
        {
            Write(@"Tools\a.bin", 11 * MB);
            Write(@"Tools\deep\er\b.bin", 2 * MB);
            File.SetAttributes(Write(@"Tools\hidden.bin", 1 * MB), FileAttributes.Hidden | FileAttributes.System);
            Write(@"Users\sam\Documents\c.bin", 3 * MB);
            Write("rootfile.bin", 50 * MB);

            var roots = Scan();

            var tools = Other(roots, "Tools");
            Assert.Equal(14 * MB, tools.Size);
            Assert.Equal(3, tools.FileCount);
            Assert.Equal(1, tools.SubdirectoryCount);
            Assert.Equal(StorageScanner.Complete, tools.MeasurementStatus);

            var profile = roots.Single(r => r.Name == "Users").Subdirectories.Single();
            Assert.Equal("sam", profile.Name);
            Assert.Equal(3 * MB, profile.Subdirectories.Single(d => d.Name == "Documents").Size);
            Assert.DoesNotContain(roots.SelectMany(r => r.Subdirectories), d => d.Name == "Autodesk");
        }

        [Fact]
        public void JunctionsAreNotFollowed()
        {
            Write(@"Real\a.bin", 11 * MB);
            Write(@"Tools\b.bin", 12 * MB);
            foreach (var link in new[] { @"Tools\link-inside", "link-at-root" })
            {
                using var mklink = Process.Start(new ProcessStartInfo("cmd.exe",
                    $"/d /c mklink /J \"{Path.Combine(_root, link)}\" \"{Path.Combine(_root, "Real")}\"")
                { CreateNoWindow = true, RedirectStandardOutput = true })!;
                mklink.WaitForExit();
                Assert.Equal(0, mklink.ExitCode);
            }

            var roots = Scan();

            Assert.Equal(23 * MB, roots.Single().Size);
            Assert.Equal(12 * MB, Other(roots, "Tools").Size);
        }

        [Fact]
        public void ContentThatIsNotStoredLocallyIsNotCounted()
        {
            Write(@"Tools\local.bin", 11 * MB);
            File.SetAttributes(Write(@"Tools\online.bin", 40 * MB), FileAttributes.Offline);

            Assert.Equal(11 * MB, Other(Scan(), "Tools").Size);
        }

        // The listing is injected: a test account holding the backup privilege reads through a deny rule.
        private List<DirectoryInformation> ScanDenying(params string[] denied) =>
            StorageScanner.Scan(_root + "\\", 1000L * MB, b => $"{b} B", TimeSpan.FromMinutes(1),
                list: d => denied.Contains(d.Name)
                    ? throw new UnauthorizedAccessException()
                    : d.EnumerateFileSystemInfos());

        [Fact]
        public void WhatCannotBeReadIsSaidSoRatherThanCountedAsEmpty()
        {
            Write(@"Locked\a.bin", 11 * MB);
            Write(@"Tools\b.bin", 12 * MB);
            Write(@"Tools\private\c.bin", 5 * MB);
            Write(@"Users\sam\a.bin", 1);

            var roots = ScanDenying("Locked", "private", "sam");

            var tools = Other(roots, "Tools");
            Assert.Equal(StorageScanner.Partial, tools.MeasurementStatus);
            Assert.Equal(12 * MB, tools.Size);
            Assert.Equal($"At least {12 * MB} B", tools.FormattedSize);

            var group = roots.Single(r => r.Name == "Other Directories");
            Assert.Equal(StorageScanner.Partial, group.MeasurementStatus);
            Assert.DoesNotContain(group.Subdirectories, d => d.Name == "Locked");

            var profile = roots.Single(r => r.Name == "Users").Subdirectories.Single();
            Assert.Equal(StorageScanner.Unknown, profile.MeasurementStatus);
            Assert.Equal("Unknown", profile.FormattedSize);
            Assert.Empty(profile.Subdirectories);
        }

        [Fact]
        public void OnlyWellKnownFoldersAreNamedInsideAProfile()
        {
            Write(@"Users\sam\Documents\a.bin", 3 * MB);
            Write(@"Users\sam\OneDrive - Contoso\b.bin", 2 * MB);
            Write(@"Users\sam\OneDrive\c.bin", 2 * MB);
            Write(@"Users\sam\Dropbox (Fabrikam)\d.bin", 4 * MB);
            Write(@"Users\sam\Tax Returns\e.bin", 20 * MB);
            Write(@"Users\sam\OneDriveBackupOfKim\f.bin", 1 * MB);
            Write(@"Users\sam\.npm\g.bin", 1 * MB);
            Write(@"Users\sam\loose.bin", 1 * MB);
            Write(@"Users\sam\Medical\h.bin", 1 * MB);
            Write(@"Users\Public\Wedding\i.bin", 2 * MB);
            Write(@"Users\Default\j.bin", 1 * MB);
            Write(@"Users\.someone\k.bin", 1 * MB);
            Write(@"ProgramData\Small\l.bin", 1 * MB);
            Write(@"Personal Stuff\m.bin", 1 * MB);

            var roots = ScanDenying("Medical");

            var users = roots.Single(r => r.Name == "Users");
            var sam = users.Subdirectories.Single(d => d.Name == "sam");
            Assert.Equal(new[] { "Documents", "Dropbox", "OneDrive", "Other" },
                sam.Subdirectories.Select(d => d.Name).OrderBy(n => n, StringComparer.Ordinal));
            Assert.Equal(4 * MB, sam.Subdirectories.Single(d => d.Name == "OneDrive").Size);

            var rest = sam.Subdirectories.Single(d => d.Name == "Other");
            Assert.Equal(23 * MB, rest.Size);
            Assert.Equal(4, rest.FileCount);
            Assert.Equal(StorageScanner.Partial, rest.MeasurementStatus);
            Assert.Equal(sam.Size, sam.Subdirectories.Sum(d => d.Size));
            Assert.Equal(users.Size, users.Subdirectories.Sum(d => d.Size));

            var sent = JsonSerializer.Serialize(roots, ReportMateJsonContext.Default.ListDirectoryInformation);
            foreach (var secret in new[] { "Contoso", "Fabrikam", "Tax Returns", "BackupOfKim", "npm", "loose",
                "Medical", "Wedding", "Default", ".someone", "Small", "Personal Stuff" })
            {
                Assert.DoesNotContain(secret, sent);
            }
        }

        [Fact]
        public void TheCacheIsReadableOnlyBySystemAndAdministrators()
        {
            var path = Path.Combine(_root, "cache.json");
            File.WriteAllText(path, "old");

            StorageQueryPolicy.WriteCache(path, "new");

            Assert.Equal("new", File.ReadAllText(path));
            var security = new FileInfo(path).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);
            Assert.Equal(new[] { "S-1-5-18", "S-1-5-32-544" },
                security.GetAccessRules(true, true, typeof(SecurityIdentifier))
                    .Cast<FileSystemAccessRule>()
                    .Select(r => r.IdentityReference.Value)
                    .OrderBy(v => v, StringComparer.Ordinal));
        }

        [Fact]
        public void TheScanStopsAtItsBudgetAndSaysWhatItDidNotMeasure()
        {
            Write(@"Tools\a.bin", 11 * MB);

            var group = Scan(TimeSpan.Zero).Single();

            Assert.Equal(StorageScanner.Unknown, group.MeasurementStatus);
            Assert.Equal(0, group.Size);
        }

        [Fact]
        public void EntriesWithoutAMeasurementAreDroppedFromACachedPayload()
        {
            var device = new StorageDevice
            {
                LastAnalyzed = DateTime.UtcNow,
                RootDirectories = { new DirectoryInformation { Name = "Autodesk", Size = 12540000000 } }
            };

            StorageScanner.RemoveUnmeasured(new[] { device });

            Assert.Empty(device.RootDirectories);
            Assert.Null(device.LastAnalyzed);
            Assert.False(device.StorageAnalysisEnabled);
        }
    }
}
