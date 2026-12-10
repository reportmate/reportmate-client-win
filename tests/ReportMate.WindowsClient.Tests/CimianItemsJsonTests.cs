using System.Collections.Generic;
using System.Text.Json;
using ReportMate.WindowsClient.Services.Modules;
using Xunit;

namespace ReportMate.WindowsClient.Tests;

public class CimianItemsJsonTests
{
    [Fact]
    public void ArraysOfStringsAndLargeNumbersAreRead()
    {
        using var doc = JsonDocument.Parse("""{"warnings":["a","b"],"bytes":2147483648,"ratio":0.5,"recent_attempts":[{"status":"Installed","version":"1.0"}]}""");
        var map = (Dictionary<string, object>)InstallsModuleProcessor.JsonValue(doc.RootElement);
        Assert.Equal(new List<object> { "a", "b" }, map["warnings"]);
        Assert.Equal((long)int.MaxValue + 1, map["bytes"]);
        Assert.Equal(0.5, map["ratio"]);
        var attempts = Assert.IsType<List<Dictionary<string, object>>>(map["recent_attempts"]);
        Assert.Equal("Installed", attempts[0]["status"]);
    }
}
