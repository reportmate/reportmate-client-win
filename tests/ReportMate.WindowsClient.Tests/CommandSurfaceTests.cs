#nullable enable
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging.Abstractions;
using ReportMate.Shared;
using ReportMate.WindowsClient.Services;
using Xunit;

namespace ReportMate.WindowsClient.Tests
{
    /// <summary>
    /// What the installers register, and what messages and release notes tell an
    /// administrator to type, has to match the client.
    /// </summary>
    public class CommandSurfaceTests
    {
        private static string Read(params string[] parts)
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "build.ps1")))
                dir = dir.Parent;
            Assert.NotNull(dir);
            return File.ReadAllText(Path.Combine([dir!.FullName, .. parts]));
        }

        private static string Block(string script, string pattern)
        {
            var match = Regex.Match(script, pattern, RegexOptions.Singleline);
            Assert.True(match.Success, pattern);
            return match.Value;
        }

        /// <summary>
        /// Runs a script's all-modules registration with the scheduler cmdlets replaced,
        /// and checks the arguments the task would be registered with.
        /// </summary>
        [Theory]
        [InlineData("resources", "install-tasks.ps1")]
        [InlineData("pkg", "scripts/postinstall.ps1")]
        public void AllModulesTaskRunsEveryModule(string folder, string file)
        {
            var script = Read("build", folder, file);
            var argumentFunction = Regex.Match(script, @"function Get-ReportMateTaskArgument.*?return[^\n]*\n\s*\}", RegexOptions.Singleline).Value;
            var block = Block(script, @"if \(\$scheduleConfig\.schedules\.all\) \{.*?(?=# ═+\r?\n\s*# USER SESSION TRACKER)");
            var schedules = Read("build", "resources", "module-schedules.json");

            var probe = $$"""
                function New-ScheduledTaskAction { param($Execute, $Argument, $WorkingDirectory) [pscustomobject]@{ Argument = $Argument } }
                function New-ScheduledTaskTrigger { }
                function New-ScheduledTaskSettingsSet { }
                function Register-ScheduledTask { param($TaskName, $Action) Write-Output "ARGUMENT=$($Action.Argument)" }
                $InstallPath = 'C:\nowhere'
                $runnerExe = 'C:\nowhere\managedreportsrunner.exe'
                $scheduleConfig = @'
                {{schedules}}
                '@ | ConvertFrom-Json
                {{argumentFunction}}
                {{block}}
                """;
            var path = Path.Combine(Path.GetTempPath(), $"reportmate-tasks-{Guid.NewGuid():N}.ps1");
            File.WriteAllText(path, probe, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            try
            {
                var start = new ProcessStartInfo("powershell.exe")
                {
                    ArgumentList = { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path },
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                };
                using var process = Process.Start(start)!;
                var output = process.StandardOutput.ReadToEnd();
                process.WaitForExit();

                var argument = output.Split('\n').Single(line => line.StartsWith("ARGUMENT=")).Trim()["ARGUMENT=".Length..];
                Assert.Equal("--storage-mode quick", argument);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Theory]
        [InlineData("nupkg", "postinstall.clean.ps1")]
        [InlineData("nupkg", "postinstall.ps1")]
        [InlineData("pkg", "postinstall.ps1")]
        public void PostinstallSuggestsOnlyRealCommands(string folder, string file)
        {
            var commands = Regex.Matches(Read("src", "Program.cs"), "new Command\\(\"([a-z-]+)\"")
                .Select(m => m.Groups[1].Value).ToArray();
            var suggested = Regex.Matches(Read("build", folder, "scripts", file), @"managedreportsrunner\.exe' ([a-z][a-z-]*)")
                .Select(m => m.Groups[1].Value).ToArray();

            Assert.All(suggested, command => Assert.Contains(command, commands));
        }

        // Only ModuleId is read here, so the processors need no dependencies.
        private sealed class Uninitialized : IServiceProvider
        {
            public object GetService(Type serviceType) => RuntimeHelpers.GetUninitializedObject(serviceType);
        }

        [Fact]
        public void AvailableModulesListsTheRegisteredModules()
        {
            var factory = new ModuleProcessorFactory(new Uninitialized(), NullLogger<ModuleProcessorFactory>.Instance);

            var registered = factory.GetAllProcessors().Select(p => p.ModuleId).OrderBy(id => id);
            var listed = ModuleProcessorFactory.AvailableModules.Split(", ").OrderBy(id => id);

            Assert.Equal(registered, listed);
        }

        [Fact]
        public void ReleaseNotesNameThePolicyValuesTheClientReads()
        {
            var notes = Block(Read("build.ps1"), "\\$releaseNotes = @\".*?\\r?\\n\"@");
            var values = Regex.Matches(notes, @"HKLM\\([A-Za-z\\]+)\\([A-Za-z]+)");

            Assert.NotEmpty(values);
            Assert.All(values, value =>
            {
                Assert.Equal(ReportMateSettingsKeys.PolicyRegistryPath, value.Groups[1].Value);
                Assert.Contains(value.Groups[2].Value, new[] { "ApiUrl", "Passphrase", "CollectionIntervalSeconds" });
            });
        }
    }
}
