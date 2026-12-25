#nullable enable
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ReportMate.WindowsClient.Models;
using ReportMate.WindowsClient.Models.Modules;
using ReportMate.WindowsClient.Services.Modules;
using Xunit;

namespace ReportMate.WindowsClient.Tests;

/// <summary>
/// items.json in the shape Cimian's DataExporter writes it: snake_case ItemRecord rows.
/// Names, paths and versions are made up.
/// </summary>
public class CimianItemsReportTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("rm-items-").FullName;
    private readonly InstallsModuleProcessor _processor = new(NullLogger<InstallsModuleProcessor>.Instance);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private const string Looping = """
        {
          "id": "example-editor", "item_name": "ExampleEditor", "display_name": "Example Editor",
          "item_type": "managed_installs", "current_status": "Warning",
          "latest_version": "4.2.1", "installed_version": "4.2.1",
          "last_seen_in_session": "", "warning_count": 1,
          "warning_messages": ["Looping install detected", "File check failed"],
          "install_loop_detected": true, "type": "cimian",
          "last_error": "", "last_warning": "Looping install detected; File check failed",
          "recent_attempts": [
            { "session_id": "2026-01-05-0900", "timestamp": "2026-01-05T09:00:00Z", "action": "install", "status": "completed", "version": "4.2.1" }
          ],
          "status_reason": "Install suppressed after repeated reinstalls",
          "status_reason_code": "loop_suppressed",
          "detection_method": "file"
        }
        """;

    private const string Pending = """
        {
          "id": "example-viewer", "item_name": "ExampleViewer", "display_name": "Example Viewer",
          "item_type": "managed_installs", "current_status": "Pending",
          "latest_version": "2.0", "installed_version": null,
          "type": "cimian", "last_error": "", "recent_attempts": []
        }
        """;

    private InstallsData Process(params string[] rows)
    {
        var path = Path.Combine(_dir, "items.json");
        File.WriteAllText(path, "[" + string.Join(",", rows) + "]");
        var data = new InstallsData { Cimian = new CimianInfo() };
        _processor.ProcessManagedItemsFromReport(_processor.ReadCimianItemsReport(path), data);
        return data;
    }

    [Fact]
    public void WarningMessagesAsAStringArrayKeepsEveryItem()
    {
        var items = Process(Looping, Pending).Cimian!.Items;

        Assert.Equal(new[] { "ExampleEditor", "ExampleViewer" }, items.Select(i => i.ItemName));
        Assert.Equal("Looping install detected; File check failed", items[0].LastWarning);
    }

    [Fact]
    public void AnItemThatCannotBeReadDoesNotDropTheOthers()
    {
        // A lone surrogate parses as JSON but cannot be turned into a string.
        const string unreadable = """{ "item_name": "ExampleBroken", "display_name": "\uD800" }""";

        var items = Process(Looping, unreadable, Pending).Cimian!.Items;

        Assert.Equal(new[] { "ExampleEditor", "ExampleViewer" }, items.Select(i => i.ItemName));
    }

    [Fact]
    public void CurrentStatusWinsOverTheAttemptHistory()
    {
        const string row = """
            {
              "item_name": "ExampleViewer", "current_status": "Pending",
              "latest_version": "2.0", "installed_version": null,
              "recent_attempts": [ { "action": "install", "status": "success", "version": "1.0" } ]
            }
            """;

        Assert.Equal("Pending", Process(row).Cimian!.Items.Single().MappedStatus);
    }

    [Fact]
    public void AttemptHistoryIsUsedWhenThereIsNoCurrentStatus()
    {
        const string row = """
            { "item_name": "ExampleViewer", "recent_attempts": [ { "action": "install", "status": "failed" } ] }
            """;

        Assert.Equal("failed", Process(row).Cimian!.Items.Single().MappedStatus);
    }

    [Fact]
    public void StatusReasonFieldsReachThePayload()
    {
        var item = Process(Looping).Cimian!.Items.Single();

        using var sent = JsonDocument.Parse(JsonSerializer.Serialize(item, ReportMateJsonContext.Default.CimianItem));

        Assert.Equal("Install suppressed after repeated reinstalls", sent.RootElement.GetProperty("statusReason").GetString());
        Assert.Equal("loop_suppressed", sent.RootElement.GetProperty("statusReasonCode").GetString());
        Assert.Equal("file", sent.RootElement.GetProperty("detectionMethod").GetString());
    }

    [Fact]
    public void AbsentStatusReasonFieldsAreLeftOutOfThePayload()
    {
        var item = Process(Pending).Cimian!.Items.Single();

        using var sent = JsonDocument.Parse(JsonSerializer.Serialize(item, ReportMateJsonContext.Default.CimianItem));

        Assert.False(sent.RootElement.TryGetProperty("statusReason", out _));
        Assert.False(sent.RootElement.TryGetProperty("statusReasonCode", out _));
        Assert.False(sent.RootElement.TryGetProperty("detectionMethod", out _));
    }

    [Fact]
    public void LatestVersionIsTheCatalogVersionNotTheLastAttempt()
    {
        const string row = """
            {
              "id": "example-viewer", "item_name": "ExampleViewer", "display_name": "Example Viewer",
              "item_type": "managed_installs", "current_status": "Pending",
              "latest_version": "2.0", "installed_version": "1.0",
              "type": "cimian", "last_error": "",
              "recent_attempts": [
                { "session_id": "2026-01-05-0900", "timestamp": "2026-01-05T09:00:00Z", "action": "install", "status": "completed", "version": "1.0" }
              ]
            }
            """;

        Assert.Equal("2.0", Process(row).Cimian!.Items.Single().LatestVersion);
    }

    [Theory]
    [InlineData("")]
    [InlineData("\"latest_version\": \"\",")]
    public void LatestVersionComesFromTheAttemptHistoryWhenTheItemHasNone(string latestVersionField)
    {
        var row = $$"""
            {
              "item_name": "ExampleViewer", "current_status": "Error", {{latestVersionField}}
              "recent_attempts": [ { "action": "install", "status": "failed", "version": "1.0" } ]
            }
            """;

        Assert.Equal("1.0", Process(row).Cimian!.Items.Single().LatestVersion);
    }

}
