#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace ReportMate.WindowsClient.Services;

/// <summary>
/// Reads files another process is still writing. File.ReadAllText and
/// File.ReadAllLines open with FileShare.Read, which fails with a sharing violation
/// while the writer (Cimian keeps its session, item and event logs open) holds the
/// file for write. These readers open with FileShare.ReadWrite | FileShare.Delete
/// instead, and retry briefly when the writer opened the file with no sharing at all.
/// </summary>
public static class SharedFileReader
{
    private const int MaxAttempts = 3;
    private static readonly TimeSpan RetryDelay = TimeSpan.FromMilliseconds(100);

    public static string ReadAllText(string path)
    {
        return WithRetry(() =>
        {
            using var stream = Open(path);
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd();
        });
    }

    /// <summary>
    /// Returns the complete lines of the file. A last line the writer has not yet
    /// terminated with a newline may be cut short, so it is dropped rather than
    /// handed to a parser half written.
    /// </summary>
    public static List<string> ReadCompleteLines(string path)
    {
        var text = ReadAllText(path);
        var lines = new List<string>();
        var start = 0;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] != '\n') continue;
            lines.Add(text.Substring(start, i - start).TrimEnd('\r'));
            start = i + 1;
        }

        if (start < text.Length)
        {
            var tail = text.Substring(start);
            if (IsCompleteJsonValue(tail)) lines.Add(tail.TrimEnd('\r'));
        }
        return lines;
    }

    private static bool IsCompleteJsonValue(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return false;
        try
        {
            using var _ = System.Text.Json.JsonDocument.Parse(line);
            return true;
        }
        catch (System.Text.Json.JsonException)
        {
            return false;
        }
    }

    private static FileStream Open(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    private static T WithRetry<T>(Func<T> read)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return read();
            }
            catch (IOException) when (attempt < MaxAttempts)
            {
                Thread.Sleep(RetryDelay);
            }
        }
    }
}
