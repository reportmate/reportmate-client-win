#nullable enable
using System.Collections.Generic;
using System.Text.Json;
using ReportMate.WindowsClient.Models;

namespace ReportMate.WindowsClient.Services;

/// <summary>
/// Parses ConvertTo-Json output. PowerShell emits a bare object, not a one-element
/// array, when a pipeline yields a single item, so callers that expect a list must
/// accept both shapes.
/// </summary>
public static class PowerShellJson
{
    /// <summary>
    /// Returns the records in <paramref name="json"/> whether it holds an array of
    /// objects or a single object. Empty or non-object input yields an empty list.
    /// </summary>
    public static List<Dictionary<string, object>> ParseObjectList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return new List<Dictionary<string, object>>();

        var trimmed = json.Trim();
        if (trimmed.StartsWith('{'))
        {
            var single = JsonSerializer.Deserialize(trimmed, ReportMateJsonContext.Default.DictionaryStringObject);
            return single == null
                ? new List<Dictionary<string, object>>()
                : new List<Dictionary<string, object>> { single };
        }

        return JsonSerializer.Deserialize(trimmed, ReportMateJsonContext.Default.ListDictionaryStringObject)
               ?? new List<Dictionary<string, object>>();
    }
}
