#nullable enable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using ReportMate.WindowsClient.Models.Modules;

namespace ReportMate.WindowsClient.Services.Modules
{
    /// <summary>
    /// Measures the folders at the root of the system volume. Links and junctions are not
    /// followed, online-only cloud content is neither opened nor counted, and the whole
    /// scan stops at a time budget. A folder that could not be read in full says so in
    /// <see cref="DirectoryInformation.MeasurementStatus"/>.
    ///
    /// Inside a user profile only well-known folders are named. Everything else there
    /// is added up into one "Other" entry, so personal folder names never leave the computer.
    /// </summary>
    public static class StorageScanner
    {
        /// <summary>Everything under the folder was read; the size is the measured size.</summary>
        public const string Complete = "complete";
        /// <summary>Part of the folder was not read; the size is a lower bound.</summary>
        public const string Partial = "partial";
        /// <summary>The folder could not be listed at all; the size says nothing.</summary>
        public const string Unknown = "unknown";

        public static readonly TimeSpan ScanBudget = TimeSpan.FromMinutes(10);

        private const long ListThreshold = 10L * 1024 * 1024;
        private const long ProfileFolderThreshold = 1024 * 1024;
        private const long ProfileCacheThreshold = 100L * 1024 * 1024;
        private const int MaxListedSubfolders = 50;
        private const string Rest = "Other";

        private static readonly string[] ProfileFolders =
        {
            "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "AppData",
            "OneDrive", "Dropbox", "Favorites", "Saved Games", ".nuget", ".vscode"
        };

        private static readonly string[] ProfileCaches = { ".cache", ".npm", ".cargo", ".gradle", ".m2", ".docker", ".local" };

        private const FileAttributes RecallOnOpen = (FileAttributes)0x00040000;
        private const FileAttributes RecallOnDataAccess = (FileAttributes)0x00400000;
        private const FileAttributes NotStoredLocally = FileAttributes.Offline | RecallOnOpen | RecallOnDataAccess;

        // The big trees go last, so they inherit the time the small ones did not use.
        private static readonly string[] MainFolders = { "ProgramData", "Program Files (x86)", "Program Files", "Windows", "Users" };

        /// <returns>The root entries, or an empty list when the volume root cannot be listed.</returns>
        public static List<DirectoryInformation> Scan(
            string volumeRoot,
            long capacity,
            Func<long, string> formatSize,
            TimeSpan budget,
            Func<TimeSpan>? elapsed = null,
            Func<DirectoryInfo, IEnumerable<FileSystemInfo>>? list = null)
        {
            list ??= directory => directory.EnumerateFileSystemInfos("*", ListEverything());
            var clock = Stopwatch.StartNew();
            elapsed ??= () => clock.Elapsed;
            ExposeCloudPlaceholders();

            List<DirectoryInfo> folders;
            try
            {
                folders = new DirectoryInfo(volumeRoot).EnumerateDirectories("*", ListEverything())
                    .Where(d => !IsLink(d))
                    .OrderBy(d => Array.FindIndex(MainFolders, m => m.Equals(d.Name, StringComparison.OrdinalIgnoreCase)))
                    .ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }
            catch (Exception ex) when (IsUnreadable(ex))
            {
                return new List<DirectoryInformation>();
            }

            var driveRoot = volumeRoot.TrimEnd('\\');
            var roots = new List<DirectoryInformation>();
            var others = new List<DirectoryInformation>();
            var allOthers = new List<DirectoryInformation>();

            for (var i = 0; i < folders.Count; i++)
            {
                var folder = folders[i];
                var isMain = MainFolders.Contains(folder.Name, StringComparer.OrdinalIgnoreCase);
                var isUsers = folder.Name.Equals("Users", StringComparison.OrdinalIgnoreCase);

                var now = elapsed();
                var share = TimeSpan.FromTicks(Math.Max(0, (budget - now).Ticks) / (folders.Count - i));
                var entry = Measure(folder, isUsers ? 2 : isMain ? 1 : 0, now + share, elapsed, list);

                if (isUsers) HidePersonalNames(entry);
                else if (isMain) ListLargeSubfolders(entry);

                Describe(entry, isMain ? CategoryOf(folder.Name) : DirectoryCategory.Other, isMain ? 2 : 1,
                    driveRoot, capacity, formatSize, isUsers);

                if (isMain) roots.Add(entry);
                else
                {
                    allOthers.Add(entry);
                    // Small folders and these two count in the total without being named.
                    if (entry.Size > ListThreshold && folder.Name is not ("$Recycle.Bin" or "System Volume Information"))
                        others.Add(entry);
                }
            }

            if (others.Count > 0 || allOthers.Any(d => d.MeasurementStatus != Complete))
            {
                var group = Sum("Other Directories", volumeRoot, allOthers);
                group.Depth = 1;
                group.DriveRoot = driveRoot;
                group.Category = DirectoryCategory.Other;
                group.SubdirectoryCount = others.Count;
                if (group.MeasurementStatus == Unknown && allOthers.Any(d => d.MeasurementStatus != Unknown))
                    group.MeasurementStatus = Partial;
                group.Subdirectories = others.OrderByDescending(d => d.Size).ToList();
                Label(group, capacity, formatSize);
                roots.Add(group);
            }

            return roots.OrderByDescending(d => d.Size).ToList();
        }

        /// <summary>
        /// Drops directory entries that carry no measurement status. Earlier versions wrote
        /// those, some with fixed or estimated sizes, and cached payloads can still hold them.
        /// </summary>
        public static void RemoveUnmeasured(IEnumerable<StorageDevice> devices)
        {
            foreach (var device in devices)
            {
                if (device.RootDirectories.RemoveAll(d => d.MeasurementStatus == null) > 0 && device.RootDirectories.Count == 0)
                {
                    device.LastAnalyzed = null;
                    device.StorageAnalysisEnabled = false;
                }
            }
        }

        private static void ListLargeSubfolders(DirectoryInformation folder) =>
            folder.Subdirectories = folder.Subdirectories
                .Where(d => d.Size > ListThreshold)
                .OrderByDescending(d => d.Size)
                .Take(MaxListedSubfolders)
                .ToList();

        private static void HidePersonalNames(DirectoryInformation users)
        {
            var unnamed = new List<DirectoryInformation>();
            var profiles = new List<DirectoryInformation>();

            foreach (var profile in users.Subdirectories)
            {
                if (profile.Name.StartsWith('.') || profile.Name.Equals("Default", StringComparison.OrdinalIgnoreCase))
                {
                    unnamed.Add(profile);
                    continue;
                }

                NameKnownFolders(profile, named: !profile.Name.Equals("Public", StringComparison.OrdinalIgnoreCase));
                profiles.Add(profile);
            }

            if (unnamed.Count > 0) profiles.Add(Sum(Rest, Path.Combine(users.Path, Rest), unnamed));
            users.Subdirectories = profiles;
        }

        /// <summary>Keeps the well-known folders of a profile and adds up everything else.</summary>
        private static void NameKnownFolders(DirectoryInformation profile, bool named)
        {
            var children = profile.Subdirectories;
            profile.Subdirectories = new List<DirectoryInformation>();
            if (profile.MeasurementStatus == Unknown) return;

            var known = new List<DirectoryInformation>();
            var unnamed = new List<DirectoryInformation>();

            foreach (var group in children.GroupBy(d => named ? KnownName(d.Name) : null))
            {
                if (group.Key == null)
                {
                    unnamed.AddRange(group);
                    continue;
                }

                var isCache = ProfileCaches.Contains(group.Key);
                // The path is rebuilt from the known name: a synced folder's own name
                // carries the organization or person it belongs to.
                var entry = Sum(
                    isCache ? group.Key.TrimStart('.') + " (cache)" : group.Key,
                    Path.Combine(profile.Path, group.Key),
                    group.ToList());

                if (entry.Size > (isCache ? ProfileCacheThreshold : ProfileFolderThreshold)) known.Add(entry);
                else unnamed.AddRange(group);
            }

            // What the folders do not account for is the loose files in the profile.
            var rest = Sum(Rest, Path.Combine(profile.Path, Rest), unnamed);
            rest.Size = profile.Size - known.Sum(d => d.Size);
            rest.FileCount = profile.FileCount - known.Sum(d => d.FileCount);
            var incomplete = unnamed.Any(d => d.MeasurementStatus != Complete)
                || (profile.MeasurementStatus != Complete && known.All(d => d.MeasurementStatus == Complete));
            rest.MeasurementStatus = !incomplete ? Complete : rest.Size > 0 || rest.FileCount > 0 ? Partial : Unknown;

            if (rest.Size > 0 || rest.FileCount > 0 || incomplete) known.Add(rest);
            profile.Subdirectories = known;
        }

        private static string? KnownName(string folder)
        {
            if (folder.StartsWith("OneDrive - ", StringComparison.OrdinalIgnoreCase)) return "OneDrive";
            if (folder.StartsWith("Dropbox (", StringComparison.OrdinalIgnoreCase)) return "Dropbox";
            return ProfileFolders.Concat(ProfileCaches)
                .FirstOrDefault(k => k.Equals(folder, StringComparison.OrdinalIgnoreCase));
        }

        private static DirectoryInformation Sum(string name, string path, List<DirectoryInformation> parts)
        {
            var sum = new DirectoryInformation
            {
                Name = name,
                Path = path,
                Size = parts.Sum(d => d.Size),
                FileCount = parts.Sum(d => d.FileCount),
                SubdirectoryCount = parts.Sum(d => d.SubdirectoryCount),
                LastModified = parts.Count > 0 ? parts.Max(d => d.LastModified) : default
            };
            sum.MeasurementStatus =
                parts.All(d => d.MeasurementStatus == Complete) ? Complete :
                sum.Size > 0 || sum.FileCount > 0 ? Partial : Unknown;
            return sum;
        }

        private sealed class Node
        {
            public required DirectoryInformation Entry;
            public Node? Parent;
            public bool Listed;
            public bool Incomplete;

            public void MarkIncomplete()
            {
                for (var n = this; n != null; n = n.Parent) n.Incomplete = true;
            }
        }

        /// <param name="levels">How many levels below the folder get entries of their own.</param>
        private static DirectoryInformation Measure(
            DirectoryInfo root, int levels, TimeSpan deadline, Func<TimeSpan> elapsed,
            Func<DirectoryInfo, IEnumerable<FileSystemInfo>> list)
        {
            var nodes = new List<Node>();
            Node NewNode(DirectoryInfo directory, Node? parent)
            {
                var node = new Node { Entry = NewEntry(directory), Parent = parent };
                nodes.Add(node);
                parent?.Entry.Subdirectories.Add(node.Entry);
                return node;
            }

            var top = NewNode(root, null);
            var pending = new Stack<(DirectoryInfo Directory, Node Node, int Level)>();
            if (IsOnlineOnly(root)) top.MarkIncomplete();
            else pending.Push((root, top, 0));

            while (pending.Count > 0)
            {
                var (directory, node, level) = pending.Pop();
                var ownsNode = node.Entry.Path == directory.FullName;
                if (elapsed() >= deadline)
                {
                    node.MarkIncomplete();
                    continue;
                }

                try
                {
                    foreach (var item in list(directory))
                    {
                        if (elapsed() >= deadline)
                        {
                            node.MarkIncomplete();
                            break;
                        }

                        if (item is FileInfo file)
                        {
                            if ((file.Attributes & NotStoredLocally) != 0) continue;
                            for (var n = node; n != null; n = n.Parent)
                            {
                                n.Entry.Size += file.Length;
                                n.Entry.FileCount++;
                            }
                        }
                        else if (item is DirectoryInfo child)
                        {
                            if (IsLink(child)) continue;
                            if (ownsNode) node.Entry.SubdirectoryCount++;

                            var childNode = level < levels ? NewNode(child, node) : node;
                            // Listing an online-only folder would download its contents list,
                            // and any other reparse point may lead somewhere else.
                            if (IsOnlineOnly(child) || IsUnfollowedReparsePoint(child)) childNode.MarkIncomplete();
                            else pending.Push((child, childNode, level + 1));
                        }
                    }

                    if (ownsNode) node.Listed = true;
                }
                catch (Exception ex) when (IsUnreadable(ex))
                {
                    node.MarkIncomplete();
                }
            }

            foreach (var node in nodes)
            {
                node.Entry.MeasurementStatus =
                    !node.Incomplete ? Complete :
                    node.Listed || node.Entry.FileCount > 0 ? Partial : Unknown;
            }

            return top.Entry;
        }

        private static DirectoryInformation NewEntry(DirectoryInfo directory)
        {
            var entry = new DirectoryInformation { Name = directory.Name, Path = directory.FullName };
            try { entry.LastModified = directory.LastWriteTimeUtc; }
            catch (Exception ex) when (IsUnreadable(ex)) { }
            return entry;
        }

        private static void Describe(
            DirectoryInformation entry, DirectoryCategory category, int depth, string driveRoot,
            long capacity, Func<long, string> formatSize, bool childrenAreProfiles, bool isProfile = false)
        {
            entry.Category = category;
            entry.Depth = depth;
            entry.DriveRoot = driveRoot;
            Label(entry, capacity, formatSize);

            entry.Subdirectories = entry.Subdirectories.OrderByDescending(d => d.Size).ToList();
            foreach (var child in entry.Subdirectories)
            {
                Describe(child, isProfile ? CategoryOfProfileFolder(Path.GetFileName(child.Path)) : category, depth + 1,
                    driveRoot, capacity, formatSize, false, childrenAreProfiles);
            }
        }

        private static void Label(DirectoryInformation entry, long capacity, Func<long, string> formatSize)
        {
            entry.FormattedSize = entry.MeasurementStatus switch
            {
                Unknown => "Unknown",
                Partial => "At least " + formatSize(entry.Size),
                _ => formatSize(entry.Size)
            };
            entry.PercentageOfDrive = capacity > 0 ? Math.Round(entry.Size * 100.0 / capacity, 2) : 0;
        }

        private static DirectoryCategory CategoryOf(string name) => name.ToLowerInvariant() switch
        {
            "program files" or "program files (x86)" => DirectoryCategory.ProgramFiles,
            "programdata" => DirectoryCategory.ProgramData,
            "users" => DirectoryCategory.Users,
            "windows" => DirectoryCategory.System,
            _ => DirectoryCategory.Other
        };

        private static DirectoryCategory CategoryOfProfileFolder(string name) => name.ToLowerInvariant() switch
        {
            "desktop" or "documents" or "downloads" or "favorites" => DirectoryCategory.Documents,
            "onedrive" or "dropbox" => DirectoryCategory.Documents,
            "pictures" or "videos" or "music" => DirectoryCategory.Media,
            "appdata" or ".cache" or ".npm" or ".cargo" or ".nuget" or ".gradle" or ".m2" or ".docker" or ".local" => DirectoryCategory.Cache,
            _ => DirectoryCategory.Users
        };

        private static EnumerationOptions ListEverything() => new()
        {
            AttributesToSkip = 0,
            IgnoreInaccessible = false
        };

        private static bool IsUnreadable(Exception ex) =>
            ex is IOException or UnauthorizedAccessException or SecurityException;

        private static bool IsOnlineOnly(DirectoryInfo directory) => (directory.Attributes & NotStoredLocally) != 0;

        /// <summary>A junction, symbolic link or mount point: its target is measured elsewhere.</summary>
        private static bool IsLink(DirectoryInfo directory) =>
            (directory.Attributes & FileAttributes.ReparsePoint) != 0 && (ReparseTag(directory.FullName) & 0x20000000) != 0;

        /// <summary>A reparse point that is not a cloud folder, such as a virtualized tree.</summary>
        private static bool IsUnfollowedReparsePoint(DirectoryInfo directory) =>
            (directory.Attributes & FileAttributes.ReparsePoint) != 0 && (ReparseTag(directory.FullName) & 0xFFFF0FFF) != 0x9000001A;

        private static uint ReparseTag(string path)
        {
            var handle = FindFirstFileW(path, out var data);
            if (handle == new IntPtr(-1)) return 0;
            FindClose(handle);
            return data.Reserved0;
        }

        // Windows can hide placeholder attributes from a process; ask to see them.
        private static void ExposeCloudPlaceholders()
        {
            try { RtlSetProcessPlaceholderCompatibilityMode(2); }
            catch (EntryPointNotFoundException) { }
        }

        [DllImport("ntdll.dll")]
        private static extern sbyte RtlSetProcessPlaceholderCompatibilityMode(sbyte mode);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FindData
        {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint Reserved0;
            public uint Reserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string FileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string AlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string fileName, out FindData data);

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr handle);
    }
}
