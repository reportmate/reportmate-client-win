#nullable enable
using System;
using System.Text.Json;
using ReportMate.WindowsClient.Services.Modules;
using Xunit;

namespace ReportMate.WindowsClient.Tests;

public class InstallDateTests
{
    private const long InstalledAt = 1787688437; // 2026-08-25T20:07:17Z

    [Fact]
    public void InstallDate_IsTheComputersLocalTime()
    {
        var date = SystemModuleProcessor.InstallDateFromUnix(InstalledAt);

        Assert.Equal(DateTimeKind.Local, date.Kind);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(InstalledAt).UtcDateTime, date.ToUniversalTime());
    }

    [Fact]
    public void InstallDate_SerializesWithItsUtcOffset()
    {
        var json = JsonSerializer.Serialize(SystemModuleProcessor.InstallDateFromUnix(InstalledAt)).Trim('"');

        Assert.Matches(@"[+-]\d{2}:\d{2}$", json);
        Assert.Equal(InstalledAt, DateTimeOffset.Parse(json).ToUnixTimeSeconds());
    }
}
