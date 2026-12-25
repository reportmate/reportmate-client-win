#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace ReportMate.WindowsClient.Services;

/// <summary>One way of signing: a certificate, or a bare public key.</summary>
/// <param name="Header">"Certificate" or "Key".</param>
/// <param name="Value">The certificate or public key, DER encoded.</param>
/// <param name="Sign">Signs with SHA-256; returns null when the key cannot be used.</param>
internal sealed record SigningKey(string Header, byte[] Value, Func<byte[], byte[]?> Sign);

/// <summary>What came of opening or creating a key under one name.</summary>
/// <param name="Blocked">The name cannot be used, so the client moves to another.</param>
/// <param name="Untrusted">A key is there that is not this client's, or is not a key. It is left in place.</param>
/// <param name="Unreadable">A key is there and could not be read just now. It may be the client's own.</param>
internal readonly record struct KeyAttempt<T>(
    T? Key, bool Blocked = false, bool Untrusted = false, bool Unreadable = false) where T : class;

/// <summary>Which key is the client's own: its name, the provider that holds it, and its public key.</summary>
internal sealed record KeyRecord(string Name, string? Provider, string? PublicKeyHash);

/// <summary>Remembers, past this run, that a key was replaced and the server has not heard.</summary>
internal sealed record ReplacedMarker(Func<bool> IsSet, Func<bool> Set, Action Clear);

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
    private const string SignatureVersion = "ReportMate-Signature-v3";
    private const string SignedPath = "/api/v1/events";
    private const string KeyName = "ReportMate Device Identity";
    internal const string PlatformProvider = "Microsoft Platform Crypto Provider";
    internal const string SoftwareProvider = "Microsoft Software Key Storage Provider";

    /// <summary>A label sent when signing did not go as set up, so the server can show it.</summary>
    public const string ProblemHeader = "X-Device-Problem";
    /// <summary>The server's answer that it kept the label it was sent.</summary>
    public const string RecordedHeader = "X-Device-Problem-Recorded";
    public const string NoKey = "no_key";
    public const string SigningFailed = "signing_failed";
    public const string ReplacedKey = "untrusted_key_replaced";

    public static bool IsOn(string? setting) =>
        !string.IsNullOrWhiteSpace(setting) && !setting.Trim().Equals("off", StringComparison.OrdinalIgnoreCase);

    private readonly ILogger _logger;
    private readonly ReplacedMarker _replaced;

    /// <summary>Set while a replaced key has not been reported to the server.</summary>
    public string? Problem => _replaced.IsSet() ? ReplacedKey : null;

    /// <summary>Call only after the server accepted a report that carried the label.</summary>
    public void ReplacementReported() => _replaced.Clear();

    public SigningKey Primary { get; }

    /// <summary>
    /// The client's own key, sent beside a certificate so the server already trusts it if
    /// the certificate goes away.
    /// </summary>
    public SigningKey? Backup { get; }

    private DeviceSigner(SigningKey primary, SigningKey? backup, ReplacedMarker replaced, ILogger logger)
    {
        Primary = primary;
        Backup = backup;
        _replaced = replaced;
        _logger = logger;
    }

    /// <summary>
    /// Null when signing is off, or no key can be used. The report is then sent unsigned,
    /// labelled with no_key when signing is on.
    /// </summary>
    public static DeviceSigner? Create(
        string? setting,
        ILogger logger,
        Func<string, ILogger, SigningKey?>? certificateKey = null,
        Func<ILogger, SigningKey?>? ownKey = null,
        ReplacedMarker? marker = null)
    {
        if (!IsOn(setting)) return null;
        var identity = setting!.Trim();

        var replaced = marker ?? RegistryMarker(logger);
        var own = ownKey is not null ? ownKey(logger) : OwnKey(replaced, logger);
        SigningKey? certificate = null;
        if (!identity.Equals("key", StringComparison.OrdinalIgnoreCase))
        {
            certificate = (certificateKey ?? CertificateKey)(identity, logger);
            if (certificate is null)
                logger.LogWarning("No usable certificate from issuer '{Issuer}'; signing with the client's own key", identity);
        }

        if (certificate is not null) return new DeviceSigner(certificate, own, replaced, logger);
        if (own is not null) return new DeviceSigner(own, null, replaced, logger);
        logger.LogWarning("No key could be used; the report will be sent unsigned");
        return null;
    }

    /// <summary>
    /// What both keys sign. It covers the certificate or key that signs and the second
    /// key, so neither can be swapped, added or taken away on the way, the other
    /// headers the server acts on, and the problem label.
    /// </summary>
    public static byte[] SignedText(
        byte[] body, string serial, string timestamp, string nonce, string server,
        byte[] key, byte[]? backupKey = null, string contentEncoding = "", string idempotencyKey = "",
        string? problem = null)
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
            backupKey is null ? "none" : Digest(backupKey),
            problem ?? "none"));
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
        var problem = Problem;
        byte[] Text(byte[]? backupKey) => SignedText(
            body, serial, timestamp, nonce, server, Primary.Value, backupKey, contentEncoding, idempotencyKey, problem);

        // The second key signs first: the text names it only if it can.
        var text = Text(Backup?.Value);
        var second = Backup?.Sign(text);
        if (Backup is not null && second is null) text = Text(null);

        var signature = Primary.Sign(text);
        if (signature is null)
        {
            _logger.LogWarning("Signing failed; the report is sent unsigned");
            return new Dictionary<string, string> { [ProblemHeader] = SigningFailed };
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
        if (problem is not null) headers[ProblemHeader] = problem;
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
    internal static SigningKey? OwnKey(ReplacedMarker replaced, ILogger logger)
    {
        KeyAttempt<CngKey> Attempt(string name, KeyRecord? held) => Find(
            held,
            (provider, ours, create) => OpenOrCreate(name, new CngProvider(provider), ours, logger, create: create),
            PublicKeyHash);

        var key = Choose(
            Attempt, ReadRecord(logger),
            (name, k) => new KeyRecord(name, k.Provider!.Provider, PublicKeyHash(k)),
            record => WriteRecord(record, logger), k => k.Delete(), replaced.Set);
        return key is null ? null : FromKey(key, logger);
    }

    private static string PublicKeyHash(CngKey key)
    {
        using var ec = new ECDsaCng(key);
        return Convert.ToHexString(SHA256.HashData(ec.ExportSubjectPublicKeyInfo()));
    }

    /// <summary>
    /// The key under one name. A recorded key is looked for only in the provider that
    /// holds it, and it must still be that key: an error there is a fault in the client's
    /// own key, and a TPM that answers badly does not matter to a key kept in software.
    /// With no record, or no key where the record says, the TPM is asked first.
    /// </summary>
    internal static KeyAttempt<T> Find<T>(
        KeyRecord? held, Func<string, bool, bool, KeyAttempt<T>> open, Func<T, string> publicKeyHash)
        where T : class
    {
        // Asked for a provider, whether the key is the client's own, and whether to make one.
        if (held is { Provider: PlatformProvider or SoftwareProvider, PublicKeyHash: { } recorded })
        {
            var kept = open(held.Provider, true, false);
            if (kept.Key is not null)
                return publicKeyHash(kept.Key) == recorded ? kept : new KeyAttempt<T>(null, Blocked: true, Untrusted: true);
            if (kept.Blocked || kept.Untrusted || kept.Unreadable) return kept;
        }

        var tpm = open(PlatformProvider, false, true);
        // A key that is there settles the name. A software key is only for when the TPM
        // holds none and will not make one.
        if (tpm.Key is not null || tpm.Untrusted || tpm.Unreadable) return tpm;
        var software = open(SoftwareProvider, false, true);
        return software.Key is null && !software.Unreadable
            ? software with { Blocked = tpm.Blocked || software.Blocked }
            : software;
    }

    /// <summary>
    /// The key under the usual name, or under the name used last time. A key that was had
    /// is recorded where only an administrator can change it, and that record is what says
    /// a later error on it is a fault in the client's own key. When a name cannot be used,
    /// one nobody could have guessed is taken instead. What is under the old name is left
    /// there. A recorded key that only could not be read is kept, and there is no key this
    /// time.
    /// </summary>
    internal static T? Choose<T>(
        Func<string, KeyRecord?, KeyAttempt<T>> attempt, KeyRecord? recorded, Func<string, T, KeyRecord> describe,
        Func<KeyRecord, bool> record, Action<T> discard, Func<bool> markReplaced)
        where T : class
    {
        var named = recorded is not null && recorded.Name.StartsWith(KeyName, StringComparison.Ordinal) ? recorded : null;
        var usual = named?.Name ?? KeyName;
        var first = attempt(usual, named);
        if (!first.Blocked)
        {
            // A record that fails to be written is tried again on the next run.
            if (first.Key is not null && describe(usual, first.Key) is var had && had != recorded) record(had);
            return first.Key;
        }

        var fresh = KeyName + " " + Guid.NewGuid().ToString("N");
        var second = attempt(fresh, null);
        if (second.Key is null) return null;
        // Marked before the record changes, so a change is never one the server misses.
        if (markReplaced() && record(describe(fresh, second.Key))) return second.Key;
        // A name that is forgotten would mean a new key on every run.
        discard(second.Key);
        return null;
    }

    private const string SettingsKey = @"SOFTWARE\ReportMate";
    private const string NameValue = "DeviceKeyName";
    private const string ProviderValue = "DeviceKeyProvider";
    private const string HashValue = "DeviceKeyHash";
    private const string ReplacedValue = "DeviceKeyReplaced";

    /// <summary>Beside the key's name, where only an administrator can write.</summary>
    private static ReplacedMarker RegistryMarker(ILogger logger)
    {
        bool Do(Func<bool> action)
        {
            try
            {
                return action();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                logger.LogWarning("The replaced-key marker could not be used: {Error}", ex.Message);
                return false;
            }
        }

        return new ReplacedMarker(
            () => Do(() =>
            {
                using var settings = Registry.LocalMachine.OpenSubKey(SettingsKey);
                return settings?.GetValue(ReplacedValue) is not null;
            }),
            () => Do(() =>
            {
                using var settings = Registry.LocalMachine.CreateSubKey(SettingsKey);
                settings.SetValue(ReplacedValue, 1, RegistryValueKind.DWord);
                return true;
            }),
            () => Do(() =>
            {
                using var settings = Registry.LocalMachine.OpenSubKey(SettingsKey, writable: true);
                settings?.DeleteValue(ReplacedValue, throwOnMissingValue: false);
                return true;
            }));
    }

    private static KeyRecord? ReadRecord(ILogger logger)
    {
        try
        {
            using var settings = Registry.LocalMachine.OpenSubKey(SettingsKey);
            return settings?.GetValue(NameValue) is string name
                ? new KeyRecord(name, settings.GetValue(ProviderValue) as string, settings.GetValue(HashValue) as string)
                : null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            logger.LogDebug("The key record could not be read: {Error}", ex.Message);
            return null;
        }
    }

    private static bool WriteRecord(KeyRecord record, ILogger logger)
    {
        try
        {
            using var settings = Registry.LocalMachine.CreateSubKey(SettingsKey);
            settings.SetValue(NameValue, record.Name, RegistryValueKind.String);
            settings.SetValue(ProviderValue, record.Provider!, RegistryValueKind.String);
            settings.SetValue(HashValue, record.PublicKeyHash!, RegistryValueKind.String);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            logger.LogWarning("The key could not be recorded: {Error}", ex.Message);
            return false;
        }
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

    /// <summary>
    /// Another user can create a machine key under the client's name first, so a key that
    /// SYSTEM or an administrator does not own is not used. Nothing found is deleted.
    /// </summary>
    internal static KeyAttempt<CngKey> OpenOrCreate(
        string name, CngProvider provider, bool ours, ILogger logger,
        Func<string, CngProvider, bool>? isThere = null, bool create = true)
    {
        var exists = false;
        try
        {
            try
            {
                exists = isThere?.Invoke(name, provider)
                    ?? CngKey.Exists(name, provider, CngKeyOpenOptions.MachineKey);
            }
            catch (CryptographicException ex) when (!MayExist(ex.HResult, provider.Provider == PlatformProvider && NoTpm()))
            {
                logger.LogDebug("{Provider} holds no key '{Name}': {Error}", provider.Provider, name, ex.Message);
            }
            catch (CryptographicException)
            {
                exists = true;
                throw;
            }

            if (exists)
            {
                var existing = CngKey.Open(name, provider, CngKeyOpenOptions.MachineKey);
                if (TrustedOwner(Descriptor(existing).Owner) && existing.AlgorithmGroup == CngAlgorithmGroup.ECDsa)
                    return new KeyAttempt<CngKey>(existing);
                logger.LogWarning("The key '{Name}' is not one SYSTEM or an administrator made for this; leaving it", name);
                return new KeyAttempt<CngKey>(null, Blocked: true, Untrusted: true);
            }

            if (!create) return new KeyAttempt<CngKey>(null);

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
            var created = CngKey.Create(CngAlgorithm.ECDsaP256, name, parameters);
            if (TrustedOwner(Descriptor(created).Owner)) return new KeyAttempt<CngKey>(created);
            // This process is neither, so a key it makes is not one to rely on.
            created.Delete();
            return new KeyAttempt<CngKey>(null);
        }
        catch (CryptographicException ex)
        {
            logger.LogWarning("No machine key '{Name}' from {Provider}: {Error}", name, provider.Provider, ex.Message);
            return Failed<CngKey>(exists, ours, ex.HResult);
        }
    }

    /// <summary>
    /// What an error means. On a key that may exist under a name the client has recorded,
    /// it is a read error on the client's own key, so the name is kept. Under a name with
    /// no record the key may be one somebody planted, so the name is given up: otherwise
    /// an unreadable key under the usual name would stop the signing for good. With no
    /// key there, only being refused gives the name up.
    /// </summary>
    internal static KeyAttempt<T> Failed<T>(bool exists, bool ours, int error) where T : class
    {
        if (!exists)
        {
            // NTE_EXISTS, NTE_PERM, access denied.
            var refused = error is unchecked((int)0x8009000F) or unchecked((int)0x80090010) or unchecked((int)0x80070005);
            return new KeyAttempt<T>(null, Blocked: refused);
        }
        return ours
            ? new KeyAttempt<T>(null, Unreadable: true)
            : new KeyAttempt<T>(null, Blocked: true, Untrusted: true);
    }

    /// <summary>
    /// Whether a key may be there when asking threw. Only an error that says there is no
    /// such key, or no provider to hold one, means it is not: taking a passing TPM fault
    /// for that would make a software key in place of the TPM's.
    /// </summary>
    internal static bool MayExist(int error, bool noTpm) => !noTpm && unchecked((uint)error) is not (
        0x80090016 or 0x8009000D or 0x80090011 or 0x80070002 // no such key
        or 0x80090017 or 0x8009001D or 0x8009001E or 0x80090029 or 0x8028400F); // no such provider, or no TPM

    [StructLayout(LayoutKind.Sequential)]
    private struct TpmDeviceInfo
    {
        public uint StructVersion, TpmVersion, InterfaceType, ImplementationRevision;
    }

    [DllImport("tbs.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint Tbsi_GetDeviceInfo(uint size, out TpmDeviceInfo info);

    /// <summary>
    /// True only when Windows says there is no TPM. The TPM's key provider answers such a
    /// computer with the same "not ready" error a TPM gives in passing.
    /// </summary>
    internal static bool NoTpm()
    {
        try
        {
            return Tbsi_GetDeviceInfo(16, out _) == 0x8028400F; // TBS_E_TPM_NOT_FOUND
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }
}
