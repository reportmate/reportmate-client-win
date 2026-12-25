#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ReportMate.WindowsClient.Models.Modules;
using ReportMate.WindowsClient.Services;
using Xunit;

namespace ReportMate.WindowsClient.Tests;

public class DeviceSignerTests
{
    private static (SigningKey Key, ECDsa Public) TestKey(string header = "Key")
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = key.ExportSubjectPublicKeyInfo();
        var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(publicKey, out _);
        return (new SigningKey(header, publicKey,
            text => key.SignData(text, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)), verifier);
    }

    private static DeviceSigner? Create(string? setting, SigningKey? certificate, SigningKey? own) =>
        DeviceSigner.Create(setting, NullLogger.Instance, (_, _) => certificate, _ => own);

    private static bool Verifies(ECDsa key, byte[] text, string signature) =>
        key.VerifyData(text, Convert.FromBase64String(signature), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    /// <summary>The same vector the API's tests assert.</summary>
    [Fact]
    public void SignedTextMatchesTheServer()
    {
        var text = DeviceSigner.SignedText(Encoding.UTF8.GetBytes("report"), " abc123 ", "1790000000",
            "00112233445566778899aabbccddeeff", "Reports.Example.org",
            Encoding.UTF8.GetBytes("primary"), Encoding.UTF8.GetBytes("backup"), "GZIP", "key-1");

        Assert.Equal(
            "ReportMate-Signature-v2\nPOST\n/api/v1/events\n" +
            "845e91831319e89c4d656bdb80c278ac09a7230d61e5dfd2e1b1fbb436ac8917\ngzip\nkey-1\n" +
            "ABC123\n1790000000\n00112233445566778899aabbccddeeff\nreports.example.org\n" +
            "986a1b7135f4986150aa5fa0028feeaa66cdaf3ed6a00a355dd86e042f7fb494\n" +
            "54d00d867758cef816bc4685f58e327b949712b07ebd17c3485f3ffc9e9f5133",
            Encoding.UTF8.GetString(text));

        var alone = Encoding.UTF8.GetString(DeviceSigner.SignedText([], "A", "1", "n", "s", []));
        Assert.EndsWith("\nnone", alone);
        Assert.Contains("\nidentity\n\n", alone);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheSecondKeyIsNamedOnlyWhenItSigns(bool signs)
    {
        var (certificate, certificatePublic) = TestKey("Certificate");
        var (own, _) = TestKey();
        var signer = Create("Some Device CA", certificate, signs ? own : own with { Sign = _ => null })!;
        var body = Encoding.UTF8.GetBytes("report");

        var headers = signer.Headers(body, "ABC123", "s", "gzip", "k");

        Assert.Equal(signs, headers.ContainsKey("X-Device-Backup-Key"));
        var text = DeviceSigner.SignedText(body, "ABC123", headers["X-Device-Timestamp"],
            headers["X-Device-Nonce"], "s", certificate.Value, signs ? own.Value : null, "gzip", "k");
        Assert.True(Verifies(certificatePublic, text, headers["X-Device-Signature"]));
    }

    [Theory]
    [InlineData(false, true, "ReportMate Device Identity")]
    [InlineData(true, true, null)]
    [InlineData(true, false, null)]
    public void ABlockedNameGivesWayToOneThatIsRecorded(bool blocked, bool canRecord, string? expected)
    {
        var asked = new System.Collections.Generic.List<string>();
        var discarded = 0;
        string? written = null;

        var (key, replaced) = DeviceSigner.Choose<string>(
            name =>
            {
                asked.Add(name);
                return blocked && asked.Count == 1 ? new KeyAttempt<string>(null, Blocked: true) : new KeyAttempt<string>(name);
            },
            null, name => { written = name; return canRecord; }, _ => discarded++);

        if (!blocked) { Assert.Equal(expected, key); Assert.False(replaced); Assert.Null(written); return; }
        Assert.NotEqual(asked[0], asked[1]);
        Assert.Equal(asked[1], written);
        Assert.Equal(canRecord ? asked[1] : null, key);
        Assert.Equal(canRecord, replaced);
        Assert.Equal(canRecord ? 0 : 1, discarded);
    }

    [Fact]
    public void TheRecordedNameIsUsedAgainAndAnythingElseIsNot()
    {
        foreach (var (recorded, used) in new[] { ("ReportMate Device Identity abc", "ReportMate Device Identity abc"), ("Another key", "ReportMate Device Identity") })
            Assert.Equal(used, DeviceSigner.Choose<string>(name => new KeyAttempt<string>(name), recorded, _ => false, _ => { }).Key);
    }

    /// <summary>Needs to run elevated, as the service does; otherwise there is nothing to check.</summary>
    [Fact]
    public void AKeyAnotherUserOwnsIsDeletedAndMadeAgain()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        if (!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            return;
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        var name = "ReportMate Test " + Guid.NewGuid().ToString("N");
        using var planted = CngKey.Create(CngAlgorithm.ECDsaP256, name,
            new CngKeyCreationParameters { Provider = provider, KeyCreationOptions = CngKeyCreationOptions.MachineKey });
        try
        {
            var owner = new System.Security.AccessControl.RawSecurityDescriptor($"O:{identity.User!.Value}");
            var descriptor = new byte[owner.BinaryLength];
            owner.GetBinaryForm(descriptor, 0);
            planted.SetProperty(new CngProperty("Security Descr", descriptor, (CngPropertyOptions)1));
            Assert.False(DeviceSigner.TrustedOwner(DeviceSigner.Descriptor(planted).Owner));
            var before = DeviceSigner.FromKey(planted, NullLogger.Instance).Value;

            var attempt = DeviceSigner.OpenOrCreate(name, provider, NullLogger.Instance);

            Assert.True(attempt.Replaced);
            Assert.True(DeviceSigner.TrustedOwner(DeviceSigner.Descriptor(attempt.Key!).Owner));
            Assert.NotEqual(before, DeviceSigner.FromKey(attempt.Key!, NullLogger.Instance).Value);
        }
        finally
        {
            if (CngKey.Exists(name, provider, CngKeyOpenOptions.MachineKey))
                CngKey.Open(name, provider, CngKeyOpenOptions.MachineKey).Delete();
        }
    }

    [Fact]
    public void AReportThatCannotBeSignedSaysSo()
    {
        var (own, _) = TestKey();
        var mute = Create("key", null, own with { Sign = _ => null })!;
        Assert.Equal("signing_failed", Assert.Single(mute.Headers([], "A", "s")).Value);

        var replaced = Create("key", null, own with { ReplacedUntrusted = true })!;
        Assert.Equal("untrusted_key_replaced", replaced.Headers([], "A", "s")["X-Device-Problem"]);
        Assert.False(DeviceSigner.IsOn(" off "));
        Assert.True(DeviceSigner.IsOn("key"));
    }

    [Theory]
    [InlineData("S-1-5-18", true)]
    [InlineData("S-1-5-32-544", true)]
    [InlineData("S-1-5-32-545", false)]
    [InlineData("S-1-5-21-1-2-3-1001", false)]
    public void OnlyKeysOwnedBySystemOrAdministratorsAreUsed(string sid, bool trusted)
    {
        Assert.Equal(trusted, DeviceSigner.TrustedOwner(new System.Security.Principal.SecurityIdentifier(sid)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Off")]
    public void OffByDefaultAndTouchesNoKey(string? setting)
    {
        Assert.Null(DeviceSigner.Create(setting, NullLogger.Instance,
            (_, _) => throw new InvalidOperationException(), _ => throw new InvalidOperationException()));
    }

    [Fact]
    public void ACertificateSignsWithTheOwnKeyBesideIt()
    {
        var (certificate, certificatePublic) = TestKey("Certificate");
        var (own, ownPublic) = TestKey();
        var signer = Create("Some Device CA", certificate, own)!;
        var body = Encoding.UTF8.GetBytes("report");

        var headers = signer.Headers(body, "ABC123", "reports.example.org");

        var text = DeviceSigner.SignedText(body, "ABC123", headers["X-Device-Timestamp"],
            headers["X-Device-Nonce"], "reports.example.org", certificate.Value, own.Value);
        Assert.True(Verifies(certificatePublic, text, headers["X-Device-Signature"]));
        Assert.True(Verifies(ownPublic, text, headers["X-Device-Backup-Signature"]));
        Assert.True(headers.ContainsKey("X-Device-Certificate"));
        Assert.True(headers.ContainsKey("X-Device-Backup-Key"));
        Assert.NotEqual(headers["X-Device-Nonce"], signer.Headers(body, "ABC123", "reports.example.org")["X-Device-Nonce"]);
    }

    [Fact]
    public void AMissingCertificateFallsBackToTheOwnKey()
    {
        var (own, _) = TestKey();
        var signer = Create("Some Device CA", null, own)!;

        Assert.Same(own, signer.Primary);
        Assert.Null(signer.Backup);
        Assert.Null(Create("Some Device CA", null, null));
    }

    [Fact]
    public void AnUnknownIssuerIsNotACertificate() =>
        Assert.Null(DeviceSigner.CertificateKey("No Such Issuer " + Guid.NewGuid(), NullLogger.Instance));

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public List<(Dictionary<string, string> Headers, byte[] Body)> Sent { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Sent.Add((request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value)),
                await request.Content!.ReadAsByteArrayAsync(cancellationToken)));
            return new HttpResponseMessage(Sent.Count == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK)
            {
                Content = new StringContent("{}")
            };
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EveryAttemptIsSignedOverTheBytesSent(bool compress)
    {
        var logs = Path.Combine(Path.GetTempPath(), "rm-signed-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (own, ownPublic) = TestKey();
            var handler = new CapturingHandler();
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ReportMate:ApiUrl"] = "https://Reports.example.test",
                    ["ReportMate:MaxRetryAttempts"] = "2",
                    ["ReportMate:CompressPayload"] = compress ? "true" : "false",
                })
                .Build();
            var api = new ApiService(new HttpClient(handler), NullLogger<ApiService>.Instance, configuration, logs)
            {
                SignerFactory = () => Create("key", null, own)
            };

            Assert.True(await api.SendUnifiedPayloadAsync(new UnifiedDevicePayload
            {
                Metadata = new EventMetadata { DeviceId = "TEST-DEVICE", SerialNumber = "test-serial" }
            }));

            Assert.Equal(2, handler.Sent.Count);
            foreach (var (headers, body) in handler.Sent)
            {
                var text = DeviceSigner.SignedText(body, headers["X-Device-Serial"], headers["X-Device-Timestamp"],
                    headers["X-Device-Nonce"], "reports.example.test", own.Value, null,
                    compress ? "gzip" : "", headers["Idempotency-Key"]);
                Assert.True(Verifies(ownPublic, text, headers["X-Device-Signature"]));
            }
            Assert.NotEqual(handler.Sent[0].Headers["X-Device-Nonce"], handler.Sent[1].Headers["X-Device-Nonce"]);
        }
        finally
        {
            if (Directory.Exists(logs)) Directory.Delete(logs, true);
        }
    }
}
