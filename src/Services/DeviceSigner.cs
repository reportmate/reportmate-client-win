#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging;

namespace ReportMate.WindowsClient.Services;

/// <summary>One way of signing: a certificate, or a bare public key.</summary>
/// <param name="Header">"Certificate" or "Key".</param>
/// <param name="Value">The certificate or public key, DER encoded.</param>
/// <param name="Sign">Signs with SHA-256; returns null when the key cannot be used.</param>
internal sealed record SigningKey(string Header, byte[] Value, Func<byte[], byte[]?> Sign);

/// <summary>
/// Signs each report with a key only this computer holds, so the server can tell which
/// computer sent it. Off unless the DeviceIdentity setting says otherwise:
/// off (default) adds nothing; key uses a machine key the client makes for itself; any
/// other value is the common name of a certificate issuer, and the client signs with the
/// certificate from that CA in LocalMachine\My, falling back to its own key.
/// The headers and the signed text are described in the API's wiki/Device-Credentials.md.
/// </summary>
internal sealed class DeviceSigner
{
    private const string SignatureVersion = "ReportMate-Signature-v2";
    private const string SignedPath = "/api/v1/events";
    private const string KeyName = "ReportMate Device Identity";
    private const string PlatformProvider = "Microsoft Platform Crypto Provider";

    private readonly ILogger _logger;

    public SigningKey Primary { get; }

    /// <summary>
    /// The client's own key, sent beside a certificate so the server already trusts it if
    /// the certificate goes away.
    /// </summary>
    public SigningKey? Backup { get; }

    private DeviceSigner(SigningKey primary, SigningKey? backup, ILogger logger)
    {
        Primary = primary;
        Backup = backup;
        _logger = logger;
    }

    /// <summary>Null when signing is off, or no key can be used (the report is sent unsigned).</summary>
    public static DeviceSigner? Create(
        string? setting,
        ILogger logger,
        Func<string, ILogger, SigningKey?>? certificateKey = null,
        Func<ILogger, SigningKey?>? ownKey = null)
    {
        var identity = setting?.Trim() ?? string.Empty;
        if (identity.Length == 0 || identity.Equals("off", StringComparison.OrdinalIgnoreCase))
            return null;

        var own = (ownKey ?? OwnKey)(logger);
        SigningKey? certificate = null;
        if (!identity.Equals("key", StringComparison.OrdinalIgnoreCase))
        {
            certificate = (certificateKey ?? CertificateKey)(identity, logger);
            if (certificate is null)
                logger.LogWarning("No usable certificate from issuer '{Issuer}'; signing with the client's own key", identity);
        }

        if (certificate is not null) return new DeviceSigner(certificate, own, logger);
        if (own is not null) return new DeviceSigner(own, null, logger);
        logger.LogWarning("No key could be used; the report will be sent unsigned");
        return null;
    }

    /// <summary>
    /// What both keys sign. It covers the certificate or key that signs and the second
    /// key, so neither can be swapped, added or taken away on the way, and the other
    /// headers the server acts on.
    /// </summary>
    public static byte[] SignedText(
        byte[] body, string serial, string timestamp, string nonce, string server,
        byte[] key, byte[]? backupKey = null, string contentEncoding = "", string idempotencyKey = "")
    {
        static string Digest(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        var encoding = contentEncoding.Trim().ToLowerInvariant();
        return Encoding.UTF8.GetBytes(string.Join('\n',
            SignatureVersion,
            "POST",
            SignedPath,
            Digest(body),
            encoding.Length == 0 ? "identity" : encoding,
            idempotencyKey.Trim(),
            serial.Trim().ToUpperInvariant(),
            timestamp,
            nonce,
            server.ToLowerInvariant(),
            Digest(key),
            backupKey is null ? "none" : Digest(backupKey)));
    }

    /// <summary>
    /// The headers for one attempt at sending <paramref name="body"/>, which must be the
    /// bytes that go on the wire. Each call has its own time and nonce, since the server
    /// accepts a signature once.
    /// </summary>
    public Dictionary<string, string> Headers(
        byte[] body, string serial, string server, string contentEncoding = "",
        string idempotencyKey = "", DateTimeOffset? now = null)
    {
        var timestamp = (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        byte[] Text(byte[]? backupKey) => SignedText(
            body, serial, timestamp, nonce, server, Primary.Value, backupKey, contentEncoding, idempotencyKey);

        // The second key signs first: the text names it only if it can.
        var text = Text(Backup?.Value);
        var second = Backup?.Sign(text);
        if (Backup is not null && second is null) text = Text(null);

        var signature = Primary.Sign(text);
        if (signature is null)
        {
            _logger.LogWarning("Signing failed; the report is sent unsigned");
            return new Dictionary<string, string>();
        }

        var headers = new Dictionary<string, string>
        {
            ["X-Device-Timestamp"] = timestamp,
            ["X-Device-Nonce"] = nonce,
            ["X-Device-Server"] = server.ToLowerInvariant(),
            ["X-Device-" + Primary.Header] = Convert.ToBase64String(Primary.Value),
            ["X-Device-Signature"] = Convert.ToBase64String(signature),
        };
        if (Backup is not null && second is not null)
        {
            headers["X-Device-Backup-Key"] = Convert.ToBase64String(Backup.Value);
            headers["X-Device-Backup-Signature"] = Convert.ToBase64String(second);
        }
        return headers;
    }

    /// <summary>
    /// The newest valid certificate from the named issuer whose key this process may use.
    /// Machine keys are normally usable by SYSTEM and administrators only.
    /// </summary>
    internal static SigningKey? CertificateKey(string issuer, ILogger logger)
    {
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var now = DateTime.Now;
            var candidates = store.Certificates
                .Where(c => c.HasPrivateKey && c.NotBefore <= now && now <= c.NotAfter
                    && string.Equals(c.GetNameInfo(X509NameType.SimpleName, forIssuer: true), issuer, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(c => c.NotBefore);

            foreach (var certificate in candidates)
            {
                var sign = Signer(certificate, logger);
                // Prove it can be used before offering it.
                if (sign is not null && sign(Encoding.ASCII.GetBytes("ReportMate")) is not null)
                    return new SigningKey("Certificate", certificate.RawData, sign);
                logger.LogWarning("A certificate from '{Issuer}' is present but its key cannot be used", issuer);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or UnauthorizedAccessException)
        {
            logger.LogWarning("The computer certificate store could not be read: {Error}", ex.Message);
        }
        return null;
    }

    private static Func<byte[], byte[]?>? Signer(X509Certificate2 certificate, ILogger logger)
    {
        try
        {
            if (certificate.GetRSAPrivateKey() is { } rsa)
                return text => Try(() => rsa.SignData(text, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), logger);
            if (certificate.GetECDsaPrivateKey() is { } ec)
                return text => Try(() => ec.SignData(text, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence), logger);
        }
        catch (CryptographicException ex)
        {
            logger.LogDebug("No private key: {Error}", ex.Message);
        }
        return null;
    }

    private static byte[]? Try(Func<byte[]> sign, ILogger logger)
    {
        try
        {
            return sign();
        }
        catch (CryptographicException ex)
        {
            logger.LogDebug("Signing failed: {Error}", ex.Message);
            return null;
        }
    }

    /// <summary>
    /// A P-256 machine key, held by the TPM where there is one and never exportable. Only
    /// SYSTEM and administrators may use it.
    /// </summary>
    internal static SigningKey? OwnKey(ILogger logger)
    {
        var key = OpenOrCreate(KeyName, new CngProvider(PlatformProvider), logger)
            ?? OpenOrCreate(KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, logger);
        return key is null ? null : FromKey(key, logger);
    }

    internal static SigningKey FromKey(CngKey key, ILogger logger)
    {
        var ec = new ECDsaCng(key);
        return new SigningKey("Key", ec.ExportSubjectPublicKeyInfo(),
            text => Try(() => ec.SignData(text, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence), logger));
    }

    private const string DescriptorProperty = "Security Descr";
    private const CngPropertyOptions OwnerSecurityInformation = (CngPropertyOptions)1;
    private const CngPropertyOptions DaclSecurityInformation = (CngPropertyOptions)4;

    internal static RawSecurityDescriptor Descriptor(CngKey key) => new(
        key.GetProperty(DescriptorProperty, OwnerSecurityInformation | DaclSecurityInformation).GetValue()!, 0);

    /// <summary>SYSTEM or the Administrators group, which a standard user cannot set as owner.</summary>
    internal static bool TrustedOwner(SecurityIdentifier? owner) =>
        owner is not null && (owner.IsWellKnown(WellKnownSidType.LocalSystemSid)
            || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));

    internal static CngKey? OpenOrCreate(string name, CngProvider provider, ILogger logger)
    {
        try
        {
            if (CngKey.Exists(name, provider, CngKeyOpenOptions.MachineKey))
            {
                var existing = CngKey.Open(name, provider, CngKeyOpenOptions.MachineKey);
                if (TrustedOwner(Descriptor(existing).Owner)) return existing;
                // Another user can create a machine key under this name and keep a copy.
                existing.Dispose();
                logger.LogWarning("The key '{Name}' was not created by SYSTEM or an administrator; it is not used", name);
                return null;
            }

            var parameters = new CngKeyCreationParameters
            {
                Provider = provider,
                KeyCreationOptions = CngKeyCreationOptions.MachineKey,
                ExportPolicy = CngExportPolicies.None,
                KeyUsage = CngKeyUsages.Signing,
            };
            var security = new RawSecurityDescriptor("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
            var descriptor = new byte[security.BinaryLength];
            security.GetBinaryForm(descriptor, 0);
            parameters.Parameters.Add(new CngProperty(DescriptorProperty, descriptor, DaclSecurityInformation));
            return CngKey.Create(CngAlgorithm.ECDsaP256, name, parameters);
        }
        catch (CryptographicException ex)
        {
            logger.LogDebug("No machine key from {Provider}: {Error}", provider.Provider, ex.Message);
            return null;
        }
    }
}
