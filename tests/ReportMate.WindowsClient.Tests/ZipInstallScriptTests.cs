#nullable enable
using System.IO;
using System.Text.RegularExpressions;
using Xunit;

namespace ReportMate.WindowsClient.Tests
{
    /// <summary>
    /// build.ps1 writes install.bat into the release ZIP, whose payload sits at its root
    /// with the ProgramData files under data\.
    /// </summary>
    public class ZipInstallScriptTests
    {
        private static string InstallScript()
        {
            var dir = new DirectoryInfo(System.AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "build.ps1")))
                dir = dir.Parent;
            Assert.NotNull(dir);
            var build = File.ReadAllText(Path.Combine(dir!.FullName, "build.ps1"));
            var match = Regex.Match(build, "\\$deployScript = @\"\\r?\\n(.*?)\\r?\\n\"@", RegexOptions.Singleline);
            Assert.True(match.Success);
            return match.Groups[1].Value;
        }

        [Fact]
        public void CopiesFromTheFoldersTheZipHas()
        {
            var script = InstallScript();

            Assert.Contains("robocopy \"%~dp0.\" \"C:\\Program Files\\ReportMate\"", script);
            Assert.Contains("robocopy \"%~dp0data\" \"C:\\ProgramData\\ManagedReports\"", script);
        }

        [Fact]
        public void PassesTheApiUrlThatInstallRequires()
        {
            Assert.Contains("managedreportsrunner.exe\" install --api-url \"%~1\"", InstallScript());
        }
    }
}
