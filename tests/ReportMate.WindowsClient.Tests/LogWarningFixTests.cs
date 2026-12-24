using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using ReportMate.WindowsClient.Models;
using ReportMate.WindowsClient.Services;
using Xunit;

namespace ReportMate.WindowsClient.Tests;

public class SharedFileReaderTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("rm-shared-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void ReadAllText_ReadsFileHeldOpenForWrite()
    {
        var path = Path.Combine(_dir, "items.json");
        using var writer = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
        var bytes = Encoding.UTF8.GetBytes("[{\"a\":1}]");
        writer.Write(bytes, 0, bytes.Length);
        writer.Flush();

        Assert.Equal("[{\"a\":1}]", SharedFileReader.ReadAllText(path));
    }

    [Fact]
    public void ReadCompleteLines_DropsPartiallyWrittenLastLine()
    {
        var path = Path.Combine(_dir, "events.jsonl");
        using var writer = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
        var bytes = Encoding.UTF8.GetBytes("{\"event_id\":\"1\"}\r\n{\"event_id\":\"2\"}\n{\"event_id\":\"3\",\"mess");
        writer.Write(bytes, 0, bytes.Length);
        writer.Flush();

        var lines = SharedFileReader.ReadCompleteLines(path);

        Assert.Equal(2, lines.Count);
        Assert.All(lines, l => JsonDocument.Parse(l).Dispose());
    }

    [Fact]
    public void ReadCompleteLines_KeepsUnterminatedLastLineWhenComplete()
    {
        var path = Path.Combine(_dir, "events.jsonl");
        File.WriteAllText(path, "{\"event_id\":\"1\"}\n{\"event_id\":\"2\"}");

        Assert.Equal(2, SharedFileReader.ReadCompleteLines(path).Count);
    }
}

public class PowerShellJsonTests
{
    [Fact]
    public void ParseObjectList_AcceptsSingleObject()
    {
        var list = PowerShellJson.ParseObjectList("{\"Name\":\"Ethernet\",\"MTU\":1500}");

        Assert.Single(list);
        Assert.True(list[0].ContainsKey("Name"));
    }

    [Fact]
    public void ParseObjectList_AcceptsArray()
    {
        var list = PowerShellJson.ParseObjectList("[{\"Name\":\"a\"},{\"Name\":\"b\"}]");

        Assert.Equal(2, list.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void ParseObjectList_EmptyInputGivesEmptyList(string? json)
    {
        Assert.Empty(PowerShellJson.ParseObjectList(json));
    }
}

public class CliXmlErrorTextTests
{
    private const string ProgressOnly =
        "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">" +
        "<Obj S=\"progress\" RefId=\"0\"><TN RefId=\"0\"><T>System.Management.Automation.PSCustomObject</T></TN>" +
        "<MS><I64 N=\"SourceId\">1</I64><PR N=\"Record\"><AV>Preparing modules for first use.</AV></PR></MS></Obj></Objs>";

    [Fact]
    public void ProgressOnlyEnvelope_HasNoErrorText()
    {
        Assert.Equal(string.Empty, BoundedProcess.ExtractErrorText(ProgressOnly));
    }

    [Fact]
    public void EnvelopeKeepsErrorStreamEntries()
    {
        var stderr = ProgressOnly.Replace("</Objs>", "<S S=\"Error\">Get-Thing : not found_x000D__x000A_</S></Objs>");

        Assert.Equal("Get-Thing : not found", BoundedProcess.ExtractErrorText(stderr));
    }

    [Fact]
    public void PlainStderrIsReturnedUnchanged()
    {
        Assert.Equal("boom", BoundedProcess.ExtractErrorText("boom\r\n"));
    }

    [Fact]
    public void ScriptsStartWithSilentProgress()
    {
        Assert.StartsWith("$ProgressPreference = 'SilentlyContinue'", BoundedProcess.WithSilentProgress("Get-Date"));
    }
}

public class ReflectionDisabledSerializationTests
{
    [Fact]
    public void ContextOptionsSerializeStateDictionary()
    {
        var options = new JsonSerializerOptions(ReportMateJsonContext.Default.Options) { WriteIndented = true };

        var json = JsonSerializer.Serialize(new System.Collections.Generic.Dictionary<string, string> { ["k"] = "v" }, options);

        Assert.Contains("\"k\"", json);
        Assert.Equal("v", JsonSerializer.Deserialize(json, ReportMateJsonContext.Default.DictionaryStringString)!["k"]);
    }
}

public class PowerShellSummaryTests
{
    [Fact]
    public void SummarySkipsScaffoldingLines()
    {
        var script = "$ProgressPreference = 'SilentlyContinue'\ntry {\n    Get-NetAdapter | ConvertTo-Json\n} catch {}";
        Assert.Equal("Get-NetAdapter | ConvertTo-Json", ReportMate.WindowsClient.Services.PowerShellRunner.Summarize(script));
    }
}
