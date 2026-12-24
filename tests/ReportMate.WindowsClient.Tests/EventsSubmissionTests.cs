#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ReportMate.WindowsClient.Models.Modules;
using ReportMate.WindowsClient.Services;
using Xunit;

namespace ReportMate.WindowsClient.Tests;

public class EventsSubmissionTests
{
    private sealed class FixedStatusHandler : HttpMessageHandler
    {
        private readonly HttpStatusCode _status;
        public List<string> Requests { get; } = new();

        public FixedStatusHandler(HttpStatusCode status) => _status = status;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add($"{request.Method} {request.RequestUri!.AbsolutePath}");
            return Task.FromResult(new HttpResponseMessage(_status) { Content = new StringContent("{}") });
        }
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, false)]
    [InlineData(HttpStatusCode.OK, true)]
    public async Task OnlyAnAcceptedSubmissionCountsAsSent(HttpStatusCode status, bool sent)
    {
        var logs = Path.Combine(Path.GetTempPath(), "rm-events-" + Guid.NewGuid().ToString("N"));
        try
        {
            var handler = new FixedStatusHandler(status);
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ReportMate:ApiUrl"] = "https://reports.example.test",
                    ["ReportMate:MaxRetryAttempts"] = "1",
                })
                .Build();
            var api = new ApiService(new HttpClient(handler), NullLogger<ApiService>.Instance, configuration, logs);

            var result = await api.SendUnifiedPayloadAsync(new UnifiedDevicePayload
            {
                Metadata = new EventMetadata { DeviceId = "TEST-DEVICE", SerialNumber = "TEST-SERIAL" }
            });

            Assert.Equal(sent, result);
            Assert.Equal(new[] { "POST /api/v1/events" }, handler.Requests);
            // The payload stays on disk either way.
            Assert.NotEmpty(Directory.GetFiles(logs, "unified_payload_*.json", SearchOption.AllDirectories));
        }
        finally
        {
            if (Directory.Exists(logs)) Directory.Delete(logs, true);
        }
    }
}
