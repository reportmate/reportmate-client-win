#nullable enable
using System;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace ReportMate.WindowsClient.Services;

/// <summary>
/// Lightweight PowerShell command executor with no WMI/System.Management dependency.
/// Replaces IWmiHelperService.ExecutePowerShellCommandAsync for modules that only need
/// PowerShell execution without WMI query capabilities.
/// </summary>
public static class PowerShellRunner
{
    public static async Task<string?> ExecuteAsync(string command, ILogger logger, TimeSpan? timeout = null)
    {
        try
        {
            logger.LogDebug("Executing PowerShell command: {Command}", command);

            var run = await BoundedProcess.RunPowerShellAsync(command, timeout ?? BoundedProcess.DefaultTimeout);

            if (run.TimedOut)
            {
                logger.LogWarning("PowerShell command did not finish within {Seconds:N0}s and was stopped: {Command}",
                    (timeout ?? BoundedProcess.DefaultTimeout).TotalSeconds, Summarize(command));
                return null;
            }

            if (run.ExitCode == 0)
            {
                var result = run.Output.Trim();
                return string.IsNullOrEmpty(result) ? null : result;
            }

            if (string.IsNullOrWhiteSpace(run.Error))
            {
                // powershell -Command exits 1 when its last command raised any error, even one
                // silenced with -ErrorAction SilentlyContinue. With nothing on stderr the script
                // did not fail; keep what it printed.
                logger.LogDebug("PowerShell command exited {ExitCode} with no error output (command: {Command})", run.ExitCode, Summarize(command));
                var output = run.Output.Trim();
                return string.IsNullOrEmpty(output) ? null : output;
            }

            logger.LogWarning("PowerShell command failed with exit code {ExitCode}: {Error} (command: {Command})",
                run.ExitCode, run.Error.Trim(), Summarize(command));
            return null;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Error executing PowerShell command: {Command}", command);
            return null;
        }
    }

    /// <summary>The first line of a script, enough to tell which call timed out.</summary>
    internal static string Summarize(string command)
    {
        var lines = command.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0)
            .ToList();
        // Skip scaffolding such as "try {" or preference assignments so the line names the work.
        var line = lines.FirstOrDefault(l => !IsScaffolding(l)) ?? lines.FirstOrDefault() ?? string.Empty;
        return line.Length > 120 ? line[..120] + "..." : line;
    }

    private static bool IsScaffolding(string line) =>
        line is "{" or "}" or "try {" or "try" or "} catch {" or "param(" ||
        line.StartsWith("$ErrorActionPreference", StringComparison.OrdinalIgnoreCase) ||
        line.StartsWith("$ProgressPreference", StringComparison.OrdinalIgnoreCase) ||
        line.StartsWith("#", StringComparison.Ordinal);
}
