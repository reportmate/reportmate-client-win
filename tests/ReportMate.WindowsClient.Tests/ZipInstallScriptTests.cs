#nullable enable
using System.Diagnostics;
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
        private static string RepositoryRoot()
        {
            var dir = new DirectoryInfo(System.AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "build.ps1")))
                dir = dir.Parent;
            Assert.NotNull(dir);
            return dir!.FullName;
        }

        private static string BuildScript() => File.ReadAllText(Path.Combine(RepositoryRoot(), "build.ps1"));

        private static string InstallScript()
        {
            var match = Regex.Match(BuildScript(), "\\$deployScript = @\"\\r?\\n(.*?)\\r?\\n\"@", RegexOptions.Singleline);
            Assert.True(match.Success);
            return match.Groups[1].Value;
        }

        /// <summary>
        /// Runs install.bat from a scratch folder with its two install locations moved
        /// there too, and with the installer scripts and the client replaced by stubs
        /// that record that they ran. Nothing outside the folder is touched.
        /// </summary>
        private static (int ExitCode, string[] Calls) RunInstallScript(int postinstallExitCode)
        {
            var root = Directory.CreateTempSubdirectory("reportmate zip ").FullName;
            try
            {
                var zip = Directory.CreateDirectory(Path.Combine(root, "zip")).FullName;
                var programFiles = Path.Combine(root, "program files");
                var programData = Path.Combine(root, "program data");
                var log = Path.Combine(root, "calls.log");
                Directory.CreateDirectory(Path.Combine(zip, "data"));
                Directory.CreateDirectory(Path.Combine(zip, "scripts"));
                File.WriteAllText(Path.Combine(zip, "managedreportsrunner.exe"), "");
                File.WriteAllText(Path.Combine(zip, "client.cmd"), $"@echo configure>>\"{log}\"\r\n@exit /b 0\r\n");
                File.WriteAllText(Path.Combine(zip, "scripts", "preinstall.ps1"),
                    $"Add-Content -LiteralPath '{log}' -Value preinstall\r\nexit 0\r\n");
                File.WriteAllText(Path.Combine(zip, "scripts", "postinstall.ps1"),
                    $"Add-Content -LiteralPath '{log}' -Value postinstall\r\nexit {postinstallExitCode}\r\n");

                var script = InstallScript()
                    .Replace("C:\\Program Files\\ReportMate", programFiles)
                    .Replace("C:\\ProgramData\\ManagedReports", programData);
                script = script.Replace($"\"{programFiles}\\managedreportsrunner.exe\" install",
                    $"call \"{programFiles}\\client.cmd\" install");
                Assert.DoesNotContain("C:\\Program", script);
                var bat = Path.Combine(zip, "install.bat");
                File.WriteAllText(bat, script.ReplaceLineEndings("\r\n"));

                var start = new ProcessStartInfo("cmd.exe", $"/c \"\"{bat}\" https://example.invalid\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                using var process = Process.Start(start)!;
                Assert.True(process.WaitForExit(60_000));
                Assert.False(Directory.Exists(Path.Combine(programFiles, "scripts")));
                return (process.ExitCode, File.Exists(log) ? File.ReadAllLines(log) : []);
            }
            finally
            {
                Directory.Delete(root, recursive: true);
            }
        }

        [Fact]
        public void RunsTheInstallerScriptsAroundTheCopy()
        {
            var (exitCode, calls) = RunInstallScript(postinstallExitCode: 0);

            Assert.Equal(0, exitCode);
            Assert.Equal(["preinstall", "postinstall", "configure"], calls);
        }

        [Fact]
        public void FailsWhenThePostinstallFails()
        {
            var (exitCode, calls) = RunInstallScript(postinstallExitCode: 1);

            Assert.Equal(1, exitCode);
            Assert.DoesNotContain("configure", calls);
        }

        [Fact]
        public void ShipsTheMsiInstallerScriptsAndTheFilesTheyRequire()
        {
            var build = BuildScript();

            foreach (var file in new[] { "preinstall.ps1", "postinstall.ps1" })
                Assert.Contains($"Copy-Item (Join-Path $PkgDir \"scripts\\{file}\") $zipScriptsDir", build);
            foreach (var name in new[] { "appsettings.yaml", "appsettings.template.yaml" })
                Assert.Contains($"Copy-Item (Join-Path $SrcDir \"appsettings.yaml\") (Join-Path $tempZipDir \"{name}\")", build);
        }

        [Theory]
        [InlineData("preinstall.ps1")]
        [InlineData("postinstall.ps1")]
        public void InstallerScriptsParseInWindowsPowerShell(string file)
        {
            var path = Path.Combine(RepositoryRoot(), "build", "pkg", "scripts", file);
            var command = "$errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                + $"'{path}', [ref]$null, [ref]$errors); $errors | ForEach-Object {{ $_.ToString() }}; exit $errors.Count";
            var start = new ProcessStartInfo("powershell.exe")
            {
                ArgumentList = { "-NoProfile", "-NonInteractive", "-Command", command },
                UseShellExecute = false,
                RedirectStandardOutput = true,
            };

            using var process = Process.Start(start)!;
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            Assert.True(process.ExitCode == 0, output);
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
