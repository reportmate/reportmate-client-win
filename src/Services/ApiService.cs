#nullable enable
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using System.Text.Json.Serialization.Metadata;
using System.IO;
using System.IO.Compression;
using System.Linq;
using ReportMate.WindowsClient.Models;
using ReportMate.WindowsClient.Models.Modules;

namespace ReportMate.WindowsClient.Services;

/// <summary>
/// Service for communicating with the ReportMate API
/// Handles authentication, retries, and secure data transmission
/// </summary>
public interface IApiService
{
    Task<bool> SendUnifiedPayloadAsync(UnifiedDevicePayload payload);
    Task<bool> TestConnectivityAsync();
}

public class ApiService : IApiService
{
    /// <summary>
    /// Name format for one transmission's log directory. Written by the payload loggers
    /// and parsed back by the retention sweep - both must use this constant, so that a
    /// change to the format cannot leave the sweep matching nothing.
    /// </summary>
    private const string TransmissionLogDirectoryFormat = "yyyy-MM-dd-HHmmss";

    /// <summary>How many transmission log directories to keep.</summary>
    private const int TransmissionLogDirectoriesRetained = 10;

    /// <summary>
    /// Upper bound on directories removed per run, so an endpoint with a large backlog
    /// does not stall a transmission while it catches up.
    /// </summary>
    private const int MaxTransmissionLogDeletesPerRun = 2000;

    private readonly HttpClient _httpClient;
    private readonly ILogger<ApiService> _logger;
    private readonly IConfiguration _configuration;
    private readonly JsonSerializerOptions _jsonOptions;
    private readonly string? _cacheDirectory;

    private DeviceSigner? _signer;
    private bool _signerCreated;

    /// <summary>How reports are signed; tests supply their own keys.</summary>
    internal Func<DeviceSigner?>? SignerFactory { get; init; }

    public ApiService(HttpClient httpClient, ILogger<ApiService> logger, IConfiguration configuration)
        : this(httpClient, logger, configuration, @"C:\ProgramData\ManagedReports\logs")
    {
    }

    internal ApiService(HttpClient httpClient, ILogger<ApiService> logger, IConfiguration configuration, string logsDirectory)
    {
        _httpClient = httpClient;
        _logger = logger;
        _configuration = configuration;
        
        // Set up logs directory for transmission tracking (separate from cache)
        _cacheDirectory = logsDirectory;
        try
        {
            if (!Directory.Exists(_cacheDirectory))
            {
                Directory.CreateDirectory(_cacheDirectory);
                _logger.LogInformation("Created transmission logs directory: {LogsDirectory}", _cacheDirectory);
            }
            
            // Clean up old payload_ files from cache directory (deprecated)
            CleanupDeprecatedPayloadFiles();
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to create logs directory, transmission logging will be disabled");
            _cacheDirectory = null;
        }
        
        _jsonOptions = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = false,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
            TypeInfoResolver = ReportMateJsonContext.Default,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping // Prevent unnecessary Unicode escaping
        };

        ConfigureHttpClient();
    }

    /// <summary>
    /// Send unified device payload directly to the API
    /// This is the simplified approach that sends the event.json structure directly
    /// </summary>
    public async Task<bool> SendUnifiedPayloadAsync(UnifiedDevicePayload payload)
    {
        try
        {
            _logger.LogInformation("=== UNIFIED PAYLOAD TRANSMISSION STARTING ===");
            _logger.LogInformation("Sending unified payload to ReportMate API...");

            var deviceSerial = payload.Metadata.SerialNumber ?? payload.Inventory?.SerialNumber ?? payload.Metadata.DeviceId;
            var deviceId = payload.Metadata.DeviceId;
            
            _logger.LogInformation("=== TRANSMISSION DETAILS ===");
            _logger.LogInformation("Device UUID: {DeviceId}", deviceId);
            _logger.LogInformation("Device Serial: {DeviceSerial} (used for URL routing)", deviceSerial);
            _logger.LogInformation("Platform: {Platform}", payload.Metadata.Platform);
            _logger.LogInformation("Collection Type: {CollectionType}", payload.Metadata.CollectionType);
            _logger.LogInformation("Enabled Modules: [{EnabledModules}]", string.Join(", ", payload.Metadata.EnabledModules));
            _logger.LogInformation("Client Version: {ClientVersion}", payload.Metadata.ClientVersion);
            _logger.LogInformation("Expected Dashboard URL: /device/{DeviceSerial}", deviceSerial);

            // Add passphrase if configured
            var passphrase = _configuration["ReportMate:Passphrase"];
            if (!string.IsNullOrEmpty(passphrase))
            {
                payload.Metadata.Additional["passphrase"] = passphrase;
                _logger.LogInformation("Client passphrase included in payload");
            }

            var maxRetries = int.TryParse(_configuration["ReportMate:MaxRetryAttempts"], out var retries) ? retries : 3;

            // A full collection serializes to a megabyte or more of highly
            // repetitive module JSON, and gzip takes about an eighth of that to
            // the wire. The shorter a body spends in flight, the smaller the
            // window in which the upload can be interrupted -- and an
            // interrupted upload is by far the most common way a check-in from
            // this client is turned away.
            var sendCompressed = !string.Equals(
                _configuration["ReportMate:CompressPayload"], "false",
                StringComparison.OrdinalIgnoreCase);

            // One key per collection, identical across the retry attempts
            // below: usage rows accumulate on conflict server-side, so a retry
            // after a timeout the server actually processed would double-count
            // the whole payload without it.
            var idempotencyKey = IdempotencyKey.Create(
                deviceSerial ?? string.Empty, "unified", payload.Metadata.CollectedAt);

            for (int attempt = 1; attempt <= maxRetries; attempt++)
            {
                try
                {
                    _logger.LogInformation("=== API TRANSMISSION ATTEMPT {Attempt}/{MaxRetries} ===", attempt, maxRetries);

                    // Serialize the unified payload directly
                    var jsonContent = JsonSerializer.Serialize(payload, ReportMateJsonContext.Default.UnifiedDevicePayload);
                    var httpContent = CreateIngestContent(jsonContent, sendCompressed, out var wireBytes);
                    
                    // Cache the payload for debugging
                    if (_cacheDirectory != null)
                    {
                        await CacheUnifiedPayloadAsync(jsonContent, deviceSerial, attempt);
                    }

                    var dataSizeKB = Math.Round(jsonContent.Length / 1024.0, 2);
                    _logger.LogInformation("Sending POST to /api/v1/events...");
                    if (sendCompressed)
                    {
                        _logger.LogInformation(
                            "Payload size: {DataSize} KB ({DataSizeBytes} bytes), {WireBytes} bytes gzipped",
                            dataSizeKB, jsonContent.Length, wireBytes);
                    }
                    else
                    {
                        _logger.LogInformation("Payload size: {DataSize} KB ({DataSizeBytes} bytes)", dataSizeKB, jsonContent.Length);
                    }
                    _logger.LogInformation("Device Serial in payload: {DeviceSerial}", deviceSerial);

                    var response = await PostWithIdentityAsync(
                        "/api/v1/events",
                        httpContent,
                        deviceSerial,
                        deviceId,
                        payload.Metadata.Additional.TryGetValue("deviceName", out var unifiedName) ? unifiedName?.ToString() : null,
                        payload.Metadata.ClientVersion,
                        payload.Metadata.Platform,
                        idempotencyKey);
                    _logger.LogInformation("API Response: {StatusCode} {ReasonPhrase}", response.StatusCode, response.ReasonPhrase);

                    if (response.IsSuccessStatusCode)
                    {
                        var responseContent = await response.Content.ReadAsStringAsync();
                        _logger.LogInformation("SUCCESS: Unified payload sent to ReportMate API");
                        _logger.LogInformation("Data should now be visible in dashboard at /device/{DeviceSerial}", deviceSerial);
                        _logger.LogInformation("API Response: {Response}", responseContent);
                        return true;
                    }
                    else
                    {
                        var errorContent = await response.Content.ReadAsStringAsync();
                        _logger.LogWarning("API Request Failed - Status: {StatusCode}, Error: {ErrorContent}", 
                            response.StatusCode, errorContent);

                        // 400 is the server saying it could not read what we
                        // sent. An API that predates request-side gzip answers
                        // a compressed body exactly that way, so the retry goes
                        // up uncompressed rather than repeating a request the
                        // other end cannot decode. Costs one attempt against an
                        // old server and nothing at all against a current one,
                        // which is what lets the client roll out ahead of the
                        // API instead of behind it.
                        if (sendCompressed && response.StatusCode == System.Net.HttpStatusCode.BadRequest)
                        {
                            _logger.LogWarning(
                                "Server rejected the compressed body; retrying uncompressed for the rest of this run");
                            sendCompressed = false;
                        }
                        
                        if (attempt == maxRetries)
                        {
                            return false;
                        }
                    }
                }
                catch (HttpRequestException ex)
                {
                    _logger.LogWarning("HTTP Request Exception on attempt {Attempt}: {Exception}", attempt, ex.Message);
                    if (attempt == maxRetries)
                    {
                        return false;
                    }
                }
                catch (TaskCanceledException ex) when (ex.CancellationToken.IsCancellationRequested)
                {
                    _logger.LogWarning("Request timeout on attempt {Attempt}", attempt);
                    if (attempt == maxRetries)
                    {
                        return false;
                    }
                }

                // Wait before retrying
                if (attempt < maxRetries)
                {
                    var delay = TimeSpan.FromSeconds(Math.Pow(2, attempt - 1));
                    _logger.LogDebug("Waiting {Delay} seconds before retry", delay.TotalSeconds);
                    await Task.Delay(delay);
                }
            }

            _logger.LogError("=== UNIFIED PAYLOAD TRANSMISSION FAILED ===");
            _logger.LogError("Failed to send unified payload after {MaxRetries} attempts", maxRetries);
            _logger.LogError("Device Serial: {DeviceSerial}", deviceSerial);
            _logger.LogError("Device UUID: {DeviceId}", deviceId);
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error sending unified payload to API");
            return false;
        }
    }

    public async Task<bool> TestConnectivityAsync()
    {
        try
        {
            _logger.LogInformation("Testing API connectivity");

            // Use the health endpoint for connectivity testing
            var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/health");
            var response = await _httpClient.SendAsync(request);
            
            if (response.IsSuccessStatusCode)
            {
                _logger.LogInformation("API connectivity test successful");
                return true;
            }
            else
            {
                _logger.LogWarning("API connectivity test failed with status: {StatusCode}", response.StatusCode);
                return false;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "API connectivity test failed");
            return false;
        }
    }

    private async Task CacheUnifiedPayloadAsync(string jsonContent, string deviceSerial, int attempt)
    {
        if (string.IsNullOrEmpty(_cacheDirectory))
        {
            return; // Logging disabled
        }

        try
        {
            // Create timestamped directory structure like cache (YYYY-MM-DD-HHmmss)
            var now = DateTime.UtcNow;
            var timestamp = now.ToString(TransmissionLogDirectoryFormat);
            var logDir = Path.Combine(_cacheDirectory, timestamp);
            
            if (!Directory.Exists(logDir))
            {
                Directory.CreateDirectory(logDir);
            }
            
            var filename = $"unified_payload_{deviceSerial}_attempt{attempt}.json";
            var filepath = Path.Combine(logDir, filename);
            
            await File.WriteAllTextAsync(filepath, jsonContent);
            _logger.LogDebug("Unified payload logged to: {FilePath}", filepath);
            
            // Keep only the last 10 transmission logs to avoid disk space issues
            await CleanupOldCacheFilesAsync(deviceSerial);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to log unified payload, continuing with transmission");
        }
    }

    /// <summary>
    /// From a set of directories under the transmission logs root, return the ones that
    /// are past retention, oldest last.
    /// </summary>
    /// <remarks>
    /// Selection is by parsing the directory name as
    /// <see cref="TransmissionLogDirectoryFormat"/>. A name-length test is silently wrong
    /// the moment the format changes, and it was: the format renders 17 characters, so an
    /// earlier <c>Length &gt;= 19</c> filter matched nothing and this cleanup deleted
    /// nothing for as long as it had existed. Endpoints accumulated tens of thousands of
    /// directories as a result.
    /// </remarks>
    internal static string[] SelectExpiredTransmissionLogDirectories(IEnumerable<string> directories)
        => directories
            .Where(d => DateTime.TryParseExact(
                Path.GetFileName(d),
                TransmissionLogDirectoryFormat,
                null,
                System.Globalization.DateTimeStyles.None,
                out _))
            .OrderByDescending(d => Path.GetFileName(d), StringComparer.Ordinal)
            .Skip(TransmissionLogDirectoriesRetained)
            .ToArray();

    private Task CleanupOldCacheFilesAsync(string deviceSerial)
    {
        try
        {
            if (string.IsNullOrEmpty(_cacheDirectory))
            {
                return Task.CompletedTask;
            }

            var logDirs = SelectExpiredTransmissionLogDirectories(
                Directory.GetDirectories(_cacheDirectory));

            // Endpoints that ran with the broken filter have tens of thousands of these
            // directories banked up. Deleting them all in one pass would stall a run for
            // minutes, so take a bounded batch per run and converge over the next few.
            var batch = logDirs.Take(MaxTransmissionLogDeletesPerRun).ToArray();

            foreach (var dir in batch)
            {
                Directory.Delete(dir, true);
                _logger.LogDebug("Deleted old transmission log directory: {DirName}", Path.GetFileName(dir));
            }

            if (logDirs.Length > batch.Length)
            {
                _logger.LogInformation(
                    "Removed {Deleted} of {Total} expired transmission log directories; the remaining {Remaining} will be removed on subsequent runs",
                    batch.Length, logDirs.Length, logDirs.Length - batch.Length);
            }
            else if (batch.Length > 0)
            {
                _logger.LogDebug("Removed {Deleted} expired transmission log directories", batch.Length);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to cleanup old transmission log directories");
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Clean up deprecated payload_ files from the old cache directory structure
    /// These files are being deprecated in favor of the new logs directory organization
    /// </summary>
    private void CleanupDeprecatedPayloadFiles()
    {
        try
        {
            var oldCacheDir = @"C:\ProgramData\ManagedReports\cache";
            if (!Directory.Exists(oldCacheDir))
                return;

            var payloadFiles = Directory.GetFiles(oldCacheDir, "payload_*.json");
            if (payloadFiles.Any())
            {
                _logger.LogInformation("Cleaning up {FileCount} deprecated payload_ files from cache directory", payloadFiles.Length);
                
                foreach (var file in payloadFiles)
                {
                    try
                    {
                        File.Delete(file);
                        _logger.LogDebug("Deleted deprecated payload file: {FileName}", Path.GetFileName(file));
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Failed to delete deprecated payload file: {FileName}", Path.GetFileName(file));
                    }
                }
                
                _logger.LogInformation("Deprecated payload_ files cleanup completed");
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to cleanup deprecated payload files");
        }
    }

    /// <summary>
    /// Build the request body for an ingest POST, gzipped unless disabled.
    /// </summary>
    /// <remarks>
    /// Compression is applied here rather than by a DelegatingHandler so the
    /// uncompressed JSON is still what gets cached for debugging and still
    /// what the size log reports -- the operator question is "how much data
    /// did this machine collect", and answering it in compressed bytes would
    /// make every payload look ten times smaller than it is. wireBytes is
    /// reported alongside so the saving is visible without guessing.
    ///
    /// Optimal rather than Fastest. Measured on three real device payloads,
    /// Fastest gives 6.6x and Optimal 8.3x -- a fifth less on the wire for
    /// about 10ms more on a 2.5 MB body, against a collection that already
    /// takes seconds to minutes. The wire byte is the scarce thing here, not
    /// the millisecond.
    /// </remarks>
    private static HttpContent CreateIngestContent(string json, bool compress, out int wireBytes)
    {
        var raw = Encoding.UTF8.GetBytes(json);
        if (!compress)
        {
            wireBytes = raw.Length;
            var plain = new ByteArrayContent(raw);
            plain.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")
            {
                CharSet = "utf-8"
            };
            return plain;
        }

        using var buffer = new MemoryStream();
        using (var gzip = new GZipStream(buffer, CompressionLevel.Optimal, leaveOpen: true))
        {
            gzip.Write(raw, 0, raw.Length);
        }

        var compressed = buffer.ToArray();
        wireBytes = compressed.Length;
        var content = new ByteArrayContent(compressed);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8"
        };
        content.Headers.ContentEncoding.Add("gzip");
        return content;
    }

    /// <summary>
    /// POST to an ingest endpoint with the device's identity mirrored into
    /// request headers.
    /// </summary>
    /// <remarks>
    /// The payload already carries the serial, but the server can only read it
    /// when the body arrives intact and parses. A check-in that is truncated,
    /// aborted mid-upload, or serialized wrong is rejected with no idea which
    /// machine sent it, and lands in /events/failures as "unidentified" -- a
    /// rejection nobody can act on. Headers survive an unreadable body, so the
    /// server can always name the device it turned away.
    /// </remarks>
    private async Task<HttpResponseMessage> PostWithIdentityAsync(
        string url,
        HttpContent content,
        string? serialNumber,
        string? deviceUuid,
        string? deviceName,
        string? clientVersion,
        string? platform = "Windows",
        string? idempotencyKey = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
        AddIdentityHeader(request, "X-Device-Serial", serialNumber);
        AddIdentityHeader(request, "X-Device-Uuid", deviceUuid);
        AddIdentityHeader(request, "X-Device-Name", deviceName);
        AddIdentityHeader(request, "X-Platform", platform);
        AddIdentityHeader(request, "X-Client-Version", clientVersion);
        AddIdentityHeader(request, "Idempotency-Key", idempotencyKey);
        await SignAsync(request, content);
        var response = await _httpClient.SendAsync(request);
        // A replaced key is said until the server answers that it kept it. Success
        // alone is not that: a proxy or a sign-in page answers 200 too, and so does
        // a server with signing switched off.
        if (response.IsSuccessStatusCode
            && request.Headers.TryGetValues(DeviceSigner.ProblemHeader, out var said)
            && said.Contains(DeviceSigner.ReplacedKey)
            && response.Headers.TryGetValues(DeviceSigner.RecordedHeader, out var recorded)
            && recorded.Contains(DeviceSigner.ReplacedKey)
            && IsFromApi(await response.Content.ReadAsStringAsync()))
        {
            _signer?.ReplacementReported();
        }
        return response;
    }

    /// <summary>Whether a successful answer is recognisably the API's own.</summary>
    internal static bool IsFromApi(string body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            return root.ValueKind == JsonValueKind.Object
                && ((root.TryGetProperty("success", out var success) && success.ValueKind == JsonValueKind.True)
                    || (root.TryGetProperty("status", out var status) && status.ValueKind == JsonValueKind.String
                        && status.GetString() == "duplicate"));
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Sign the body exactly as it goes on the wire, for the serial number in the request.
    /// Signing never costs a check-in: on any failure the report goes unsigned.
    /// </summary>
    private async Task SignAsync(HttpRequestMessage request, HttpContent content)
    {
        try
        {
            if (!_signerCreated)
            {
                _signerCreated = true;
                _signer = SignerFactory is not null
                    ? SignerFactory()
                    : DeviceSigner.Create(_configuration["ReportMate:DeviceIdentity"], _logger);
            }
            if (_signer is null)
            {
                if (DeviceSigner.IsOn(_configuration["ReportMate:DeviceIdentity"]))
                    request.Headers.TryAddWithoutValidation(DeviceSigner.ProblemHeader, DeviceSigner.NoKey);
                return;
            }
            if (!request.Headers.TryGetValues("X-Device-Serial", out var serial)
                || (_httpClient.BaseAddress ?? request.RequestUri) is not { IsAbsoluteUri: true } server)
            {
                return;
            }

            var headers = _signer.Headers(
                await content.ReadAsByteArrayAsync(),
                serial.First(),
                server.IdnHost,
                string.Join(",", content.Headers.ContentEncoding),
                request.Headers.TryGetValues("Idempotency-Key", out var keys) ? keys.First() : string.Empty);
            foreach (var (name, value) in headers)
                request.Headers.TryAddWithoutValidation(name, value);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "The report could not be signed and is sent unsigned");
            request.Headers.TryAddWithoutValidation(DeviceSigner.ProblemHeader, DeviceSigner.SigningFailed);
        }
    }

    /// <summary>
    /// Add one identity header, or nothing if the value is unusable.
    /// </summary>
    /// <remarks>
    /// Values come from hardware and directory lookups that occasionally
    /// return control characters, so CR/LF are stripped before the value goes
    /// anywhere near a header. Identity is diagnostic metadata: a bad value
    /// must never cost the client its check-in, which is why this adds
    /// without validation and skips silently rather than throwing.
    /// </remarks>
    private static void AddIdentityHeader(HttpRequestMessage request, string name, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        var cleaned = new string(value.Where(c => c >= 32 && c < 127).ToArray()).Trim();
        if (cleaned.Length == 0)
        {
            return;
        }

        request.Headers.TryAddWithoutValidation(name, cleaned[..Math.Min(cleaned.Length, 255)]);
    }

    private void ConfigureHttpClient()
    {
        // Ensure base URL is set
        var apiUrl = _configuration["ReportMate:ApiUrl"];
        if (!string.IsNullOrEmpty(apiUrl) && _httpClient.BaseAddress == null)
        {
            _httpClient.BaseAddress = new Uri(apiUrl);
        }

        // Set user agent
        var userAgent = _configuration["ReportMate:UserAgent"] ?? "ReportMate/1.0";
        if (!_httpClient.DefaultRequestHeaders.Contains("User-Agent"))
        {
            _httpClient.DefaultRequestHeaders.Add("User-Agent", userAgent);
        }

        // Set API key if provided
        var apiKey = _configuration["ReportMate:ApiKey"];
        if (!string.IsNullOrEmpty(apiKey) && !_httpClient.DefaultRequestHeaders.Contains("X-API-Key"))
        {
            _httpClient.DefaultRequestHeaders.Add("X-API-Key", apiKey);
        }

        // Set client passphrase if provided
        var passphrase = _configuration["ReportMate:Passphrase"];
        if (!string.IsNullOrEmpty(passphrase) && !_httpClient.DefaultRequestHeaders.Contains("X-Client-Passphrase"))
        {
            _httpClient.DefaultRequestHeaders.Add("X-Client-Passphrase", passphrase);
        }

        // Configure timeout
        var timeoutSeconds = int.TryParse(_configuration["ReportMate:ApiTimeoutSeconds"], out var timeout) ? timeout : 300;
        _httpClient.Timeout = TimeSpan.FromSeconds(timeoutSeconds);

        // Accept JSON
        if (!_httpClient.DefaultRequestHeaders.Contains("Accept"))
        {
            _httpClient.DefaultRequestHeaders.Add("Accept", "application/json");
        }

        _logger.LogDebug("HTTP client configured with BaseAddress: {BaseAddress}, timeout: {Timeout}s, User-Agent: {UserAgent}", 
            _httpClient.BaseAddress, timeoutSeconds, userAgent);
    }
}

/// <summary>
/// Generic API response wrapper
/// </summary>
public class ApiResponse<T>
{
    public bool Success { get; set; }
    public T? Data { get; set; }
    public string? Error { get; set; }
}
