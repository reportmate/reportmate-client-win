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

    /// <summary>The marker held in memory, so no test touches the computer's own.</summary>
    private sealed class Marked
    {
        public bool Value;
        public ReplacedMarker Marker => new(() => Value, () => Value = true, () => Value = false);
    }

    private static DeviceSigner? Create(string? setting, SigningKey? certificate, SigningKey? own, Marked? marked = null) =>
        DeviceSigner.Create(setting, NullLogger.Instance, (_, _) => certificate, _ => own, (marked ?? new Marked()).Marker);

    private static bool Verifies(ECDsa key, byte[] text, string signature) =>
        key.VerifyData(text, Convert.FromBase64String(signature), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    /// <summary>The same vector the API's tests assert.</summary>
    [Fact]
    public void SignedTextMatchesTheServer()
    {
        var text = DeviceSigner.SignedText(Encoding.UTF8.GetBytes("report"), " abc123 ", "1790000000",
            "00112233445566778899aabbccddeeff", "Reports.Example.org",
            Encoding.UTF8.GetBytes("primary"), Encoding.UTF8.GetBytes("backup"), "GZIP", "key-1",
            "untrusted_key_replaced");

        Assert.Equal(
            "ReportMate-Signature-v3\nPOST\n/api/v1/events\n" +
            "845e91831319e89c4d656bdb80c278ac09a7230d61e5dfd2e1b1fbb436ac8917\ngzip\nkey-1\n" +
            "ABC123\n1790000000\n00112233445566778899aabbccddeeff\nreports.example.org\n" +
            "986a1b7135f4986150aa5fa0028feeaa66cdaf3ed6a00a355dd86e042f7fb494\n" +
            "54d00d867758cef816bc4685f58e327b949712b07ebd17c3485f3ffc9e9f5133\n" +
            "untrusted_key_replaced",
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

    private const string Usual = "ReportMate Device Identity";

    private static KeyRecord Describe(string name, string key) => new(name, DeviceSigner.SoftwareProvider, key);

    [Theory]
    [InlineData(false, true, true)]
    [InlineData(true, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    public void ABlockedNameGivesWayToOneThatIsMarkedAndRecorded(bool blocked, bool canRecord, bool canMark)
    {
        var asked = new List<string>();
        var discarded = 0;
        var marked = false;
        KeyRecord? written = null;

        var key = DeviceSigner.Choose<string>(
            (name, _) =>
            {
                asked.Add(name);
                return blocked && asked.Count == 1 ? new KeyAttempt<string>(null, Blocked: true) : new KeyAttempt<string>(name);
            },
            null, Describe, record => { Assert.True(marked || !blocked, "marked first"); written = record; return canRecord; },
            _ => discarded++, () => marked = canMark);

        if (!blocked)
        {
            Assert.Equal(Usual, key);
            Assert.False(marked);
            Assert.Equal(Describe(Usual, Usual), written);
            return;
        }
        Assert.NotEqual(asked[0], asked[1]);
        Assert.Equal(canMark ? Describe(asked[1], asked[1]) : null, written);
        Assert.Equal(canRecord && canMark ? asked[1] : null, key);
        Assert.Equal(canRecord && canMark ? 0 : 1, discarded);
    }

    [Fact]
    public void AKeyThatCannotBeReadIsKeptUnderItsName()
    {
        var asked = 0;
        Assert.Null(DeviceSigner.Choose<string>(
            (_, _) => { asked++; return new KeyAttempt<string>(null, Unreadable: true); },
            null, Describe, _ => throw new InvalidOperationException(), _ => throw new InvalidOperationException(),
            () => throw new InvalidOperationException()));
        Assert.Equal(1, asked);
    }

    /// <summary>A computer's keys, one per provider under a name, or a TPM that errs.</summary>
    private sealed class Providers
    {
        public string? Tpm;
        public string? Software;
        public bool TpmErrs;
        public List<(string Provider, bool Ours, bool Create)> Asked { get; } = new();

        public KeyAttempt<string> Open(string provider, bool ours, bool create)
        {
            Asked.Add((provider, ours, create));
            var tpm = provider == DeviceSigner.PlatformProvider;
            if (tpm && TpmErrs) return DeviceSigner.Failed<string>(true, ours, unchecked((int)0x80090030));
            var key = tpm ? Tpm : Software;
            if (key is null && create)
            {
                key = "new";
                if (tpm) Tpm = key; else Software = key;
            }
            return new KeyAttempt<string>(key);
        }

        public KeyAttempt<string> Find(KeyRecord? held) => DeviceSigner.Find(held, Open, key => key);
    }

    [Fact]
    public void ARecordedSoftwareKeyIsUsedWhateverTheTpmSays()
    {
        var computer = new Providers { Software = "mine", TpmErrs = true };

        Assert.Equal("mine", computer.Find(new KeyRecord(Usual, DeviceSigner.SoftwareProvider, "mine")).Key);
        Assert.Equal((DeviceSigner.SoftwareProvider, true, false), Assert.Single(computer.Asked));
    }

    [Fact]
    public void ATpmErrorOnARecordedTpmKeyKeepsItAndMakesNoSoftwareKey()
    {
        var computer = new Providers { TpmErrs = true };

        Assert.Equal(new KeyAttempt<string>(null, Unreadable: true),
            computer.Find(new KeyRecord(Usual, DeviceSigner.PlatformProvider, "mine")));
        Assert.Equal((DeviceSigner.PlatformProvider, true, false), Assert.Single(computer.Asked));
        Assert.Null(computer.Software);
    }

    [Theory]
    [InlineData(DeviceSigner.PlatformProvider)]
    [InlineData(DeviceSigner.SoftwareProvider)]
    public void AKeyThatIsNotTheRecordedOneIsReplacedAndMarked(string provider)
    {
        var computer = new Providers { Tpm = "other", Software = "other" };
        var recorded = new KeyRecord(Usual, provider, "mine");
        Assert.Equal(new KeyAttempt<string>(null, Blocked: true, Untrusted: true), computer.Find(recorded));

        var marked = false;
        KeyRecord? written = null;
        var key = DeviceSigner.Choose<string>(
            (name, held) => name == Usual ? computer.Find(held) : new KeyAttempt<string>("fresh"),
            recorded, Describe, record => { written = record; return true; }, _ => { }, () => marked = true);

        Assert.Equal("fresh", key);
        Assert.True(marked);
        Assert.StartsWith(Usual + " ", written!.Name);
        Assert.Equal("fresh", written.PublicKeyHash);
    }

    [Fact]
    public void ARecordedKeyThatIsGoneIsMadeAgainTpmFirst()
    {
        var computer = new Providers();

        Assert.Equal("new", computer.Find(new KeyRecord(Usual, DeviceSigner.SoftwareProvider, "mine")).Key);
        Assert.Equal("new", computer.Tpm);
        Assert.Null(computer.Software);
    }

    [Fact]
    public void WithNoRecordAKeyIsNotTakenForTheClientsOwn()
    {
        var computer = new Providers { TpmErrs = true };

        Assert.Equal(new KeyAttempt<string>(null, Blocked: true, Untrusted: true), computer.Find(null));
        Assert.Null(computer.Software);
    }

    [Theory]
    [InlineData(true, true, 0x80090030u, false, false, true)]   // ours, and the TPM is not ready
    [InlineData(true, true, 0x80070005u, false, false, true)]   // ours, and access is denied
    [InlineData(true, true, 0x80090005u, false, false, true)]   // ours, and bad data
    [InlineData(true, false, 0x80090030u, true, true, false)]   // no record: a plant, for all we know
    [InlineData(true, false, 0x80070005u, true, true, false)]
    [InlineData(false, false, 0x80090010u, true, false, false)] // may not create here
    [InlineData(false, false, 0x80090030u, false, false, false)]
    [InlineData(false, true, 0x80090030u, false, false, false)]
    public void AnErrorIsToldApart(bool exists, bool ours, uint error, bool blocked, bool untrusted, bool unreadable) =>
        Assert.Equal(new KeyAttempt<string>(null, blocked, untrusted, unreadable),
            DeviceSigner.Failed<string>(exists, ours, unchecked((int)error)));

    [Theory]
    [InlineData(0x80090030u, false, true)]  // the TPM is not ready
    [InlineData(0x80070005u, false, true)]  // access denied
    [InlineData(0x80280013u, false, true)]  // a TPM error
    [InlineData(0x80090016u, false, false)] // no such key
    [InlineData(0x80090011u, false, false)]
    [InlineData(0x80090017u, false, false)] // no such provider
    [InlineData(0x8028400Fu, false, false)] // no TPM
    [InlineData(0x80090030u, true, false)]  // not ready, because there is none
    public void OnlyAnErrorThatRulesAKeyOutMeansThereIsNone(uint error, bool noTpm, bool may) =>
        Assert.Equal(may, DeviceSigner.MayExist(unchecked((int)error), noTpm));

    /// <summary>The answer depends on the computer; what is checked is that the call works.</summary>
    [Fact]
    public void WindowsCanBeAskedWhetherThereIsATpm() => _ = DeviceSigner.NoTpm();

    [Fact]
    public void TheRecordedNameIsUsedAgainAndAnythingElseIsNot()
    {
        foreach (var (recorded, used) in new[] { (Usual + " abc", Usual + " abc"), ("Another key", Usual), (Usual, Usual), (null, Usual) })
        {
            var record = recorded is null ? null : Describe(recorded, used);
            var written = new List<KeyRecord>();
            Assert.Equal(used, DeviceSigner.Choose<string>(
                (name, held) => { Assert.Equal(recorded == used ? record : null, held); return new KeyAttempt<string>(name); },
                record, (name, _) => Describe(name, used), r => { written.Add(r); return false; }, _ => { }, () => false));
            // A key already on record is not written again.
            Assert.Equal(recorded == used ? 0 : 1, written.Count);
        }
    }

    /// <summary>
    /// The asking is faked: an elevated session reads past a key file's permissions, so
    /// a real key cannot be made unreadable to the test.
    /// </summary>
    [Theory]
    [InlineData(0x80090030u)] // not ready
    [InlineData(0x80070005u)] // access denied
    public void AnErrorAskingForTheKeyNeverMakesOne(uint error)
    {
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        var name = "ReportMate Test " + Guid.NewGuid().ToString("N");
        KeyAttempt<CngKey> Attempt(bool ours) => DeviceSigner.OpenOrCreate(name, provider, ours, NullLogger.Instance,
            isThere: (_, _) => throw new CryptographicException(unchecked((int)error)));

        Assert.Equal(new KeyAttempt<CngKey>(null, Blocked: true, Untrusted: true), Attempt(false));
        Assert.Equal(new KeyAttempt<CngKey>(null, Unreadable: true), Attempt(true));
        Assert.False(CngKey.Exists(name, provider, CngKeyOpenOptions.MachineKey));
    }

    /// <summary>Needs to run elevated, as the service does; otherwise there is nothing to check.</summary>
    [Fact]
    public void AKeyAnotherUserOwnsIsNotUsedAndNotDeleted()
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

            var attempt = DeviceSigner.OpenOrCreate(name, provider, false, NullLogger.Instance);

            Assert.Null(attempt.Key);
            Assert.True(attempt.Untrusted && attempt.Blocked);
            using var kept = CngKey.Open(name, provider, CngKeyOpenOptions.MachineKey);
            Assert.Equal(before, DeviceSigner.FromKey(kept, NullLogger.Instance).Value);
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

        var replaced = Create("key", null, own, new Marked { Value = true })!;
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

        /// <summary>What a success says, and whether it says the label was kept.</summary>
        public string Answer { get; init; } = "{\"success\": true}";
        public bool Records { get; init; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Sent.Add((request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value)),
                await request.Content!.ReadAsByteArrayAsync(cancellationToken)));
            var response = new HttpResponseMessage(Sent.Count == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK)
            {
                Content = new StringContent(Answer)
            };
            if (Records) response.Headers.Add("X-Device-Problem-Recorded", "untrusted_key_replaced");
            return response;
        }
    }

    [Theory]
    [InlineData(1, "{\"success\": true}", true, false)]                 // refused: 503
    [InlineData(2, "<html>Sign in to the network</html>", false, false)] // some other 200
    [InlineData(2, "{}", false, false)]
    [InlineData(2, "<html>Sign in</html>", true, false)]
    [InlineData(2, "{\"success\": true}", false, false)]                // the API, not saying it kept it
    [InlineData(2, "{\"success\": false}", true, false)]
    [InlineData(2, "{\"success\": true}", true, true)]
    [InlineData(2, "{\"status\": \"duplicate\"}", true, true)]
    public async Task AReplacedKeyIsSaidUntilTheServerSaysItKeptIt(int attempts, string answer, bool records, bool cleared)
    {
        var logs = Path.Combine(Path.GetTempPath(), "rm-signed-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (own, _) = TestKey();
            var marked = new Marked { Value = true };
            // Answers 503 first and 200 after.
            var handler = new CapturingHandler { Answer = answer, Records = records };
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ReportMate:ApiUrl"] = "https://reports.example.test",
                    ["ReportMate:MaxRetryAttempts"] = attempts.ToString(System.Globalization.CultureInfo.InvariantCulture),
                })
                .Build();
            var api = new ApiService(new HttpClient(handler), NullLogger<ApiService>.Instance, configuration, logs)
            {
                SignerFactory = () => Create("key", null, own, marked)
            };

            Assert.Equal(attempts > 1, await api.SendUnifiedPayloadAsync(new UnifiedDevicePayload
            {
                Metadata = new EventMetadata { DeviceId = "TEST-DEVICE", SerialNumber = "test-serial" }
            }));

            Assert.All(handler.Sent, sent => Assert.Equal("untrusted_key_replaced", sent.Headers["X-Device-Problem"]));
            Assert.Equal(!cleared, marked.Value);
        }
        finally
        {
            if (Directory.Exists(logs)) Directory.Delete(logs, true);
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
