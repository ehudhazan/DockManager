// File: src/eh.DockManager.Server/Security/CryptoAndCertManager.cs
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using eh.DockManager.Server.Models;
using Microsoft.AspNetCore.DataProtection.Repositories;

namespace eh.DockManager.Server.Security;

/// <summary>
/// AES-256-GCM secret vault. The 256-bit master key lives at <c>/data/.master.key</c>
/// with POSIX mode 0600 and is loaded exactly once per process.
/// Ciphertext layout: <c>base64( nonce[12] || tag[16] || ciphertext )</c>.
/// </summary>
public sealed class CryptoVault
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const string EncryptedPrefix = "enc:v1:";
    private readonly byte[] _masterKey;
    private readonly string _keyPath;

    public CryptoVault(string? keyPath = null)
    {
        var path = keyPath ?? EhConstants.MasterKeyPath;
        _keyPath = path;
        _masterKey = LoadOrCreateKey(path);
    }

    internal string KeyPath => _keyPath;

    internal byte[] ExportMasterKeyCopy() => (byte[])_masterKey.Clone();

    internal void ReplaceMasterKey(byte[] newKey, string? backupSuffix = null)
    {
        if (newKey is null || newKey.Length != 32)
            throw new ArgumentException("Master key must be 32 bytes.", nameof(newKey));
        if (!string.IsNullOrWhiteSpace(backupSuffix) && File.Exists(_keyPath))
        {
            var prevCopy = File.ReadAllBytes(_keyPath);
            WriteRestrictedBytes(_keyPath + backupSuffix, prevCopy);
        }
        WriteRestrictedBytes(_keyPath, newKey);
        Buffer.BlockCopy(newKey, 0, _masterKey, 0, 32);
    }

    internal static byte[] EncryptBytesWithKey(byte[] key, ReadOnlySpan<byte> plainBytes, ReadOnlySpan<byte> aad = default)
    {
        if (key is null || key.Length != 32) throw new ArgumentException("Key must be 32 bytes.", nameof(key));
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var cipher = new byte[plainBytes.Length];
        var tag = new byte[TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plainBytes, cipher, tag, aad);
        var blob = new byte[NonceSize + TagSize + cipher.Length];
        Buffer.BlockCopy(nonce, 0, blob, 0, NonceSize);
        Buffer.BlockCopy(tag, 0, blob, NonceSize, TagSize);
        Buffer.BlockCopy(cipher, 0, blob, NonceSize + TagSize, cipher.Length);
        return blob;
    }

    internal static byte[] DecryptBytesWithKey(byte[] key, ReadOnlySpan<byte> blob, ReadOnlySpan<byte> aad = default)
    {
        if (key is null || key.Length != 32) throw new ArgumentException("Key must be 32 bytes.", nameof(key));
        if (blob.Length < NonceSize + TagSize) throw new CryptographicException("Encrypted payload too short.");
        var nonce = blob[..NonceSize];
        var tag = blob.Slice(NonceSize, TagSize);
        var cipher = blob[(NonceSize + TagSize)..];
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, cipher, tag, plain, aad);
        return plain;
    }

    private static byte[] LoadOrCreateKey(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        if (File.Exists(path))
        {
            var existing = File.ReadAllBytes(path);
            if (existing.Length == 32) return existing;
        }

        var key = RandomNumberGenerator.GetBytes(32);
        WriteRestrictedBytes(path, key);
        return key;
    }

    internal static void TryRestrict(string path, UnixFileMode mode)
    {
        try { File.SetUnixFileMode(path, mode); }
        catch { /* Best effort on non-POSIX hosts. */ }
    }

    /// <summary>Creates or overwrites a secret file atomically with 0600 POSIX permissions (no TOCTOU window).</summary>
    internal static void WriteRestrictedBytes(string path, byte[] data)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        if (!OperatingSystem.IsWindows())
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.Create,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
            };
            using var fs = new FileStream(path, options);
            fs.Write(data, 0, data.Length);
            fs.Flush(flushToDisk: true);
            TryRestrict(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            return;
        }
        File.WriteAllBytes(path, data);
    }

    /// <summary>Creates or overwrites a UTF-8 secret file atomically with 0600 POSIX permissions.</summary>
    internal static void WriteRestrictedText(string path, string text)
        => WriteRestrictedBytes(path, Encoding.UTF8.GetBytes(text));

    /// <summary>Derives a deterministic hex subkey for internal PKI / PFX wrapping from the master key.</summary>
    public string DeriveSubkeyHex(string purpose)
    {
        var mac = HMACSHA256.HashData(_masterKey, Encoding.UTF8.GetBytes("ehdm:subkey:" + purpose));
        return Convert.ToHexString(mac).ToLowerInvariant();
    }

    /// <summary>Encrypts a secret with a versioned prefix so mixed legacy/encrypted values migrate cleanly.</summary>
    public string? ProtectSecret(string? plaintext)
    {
        if (string.IsNullOrEmpty(plaintext)) return null;
        if (plaintext.StartsWith(EncryptedPrefix, StringComparison.Ordinal)) return plaintext;
        return EncryptedPrefix + EncryptString(plaintext);
    }

    /// <summary>Decrypts a secret protected by <see cref="ProtectSecret"/>, falling back cleanly for legacy rows.</summary>
    public string? UnprotectSecret(string? stored, bool tryLegacyCiphertext = false)
    {
        if (string.IsNullOrEmpty(stored)) return null;
        if (stored.StartsWith(EncryptedPrefix, StringComparison.Ordinal))
            return DecryptString(stored[EncryptedPrefix.Length..]);
        if (tryLegacyCiphertext)
        {
            try { return DecryptString(stored); }
            catch { return stored; }
        }
        return stored;
    }

    public string EncryptString(string plaintext)
    {
        if (plaintext is null) throw new ArgumentNullException(nameof(plaintext));
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var cipher = new byte[plainBytes.Length];
        var tag = new byte[TagSize];
        using var aes = new AesGcm(_masterKey, TagSize);
        aes.Encrypt(nonce, plainBytes, cipher, tag);
        var blob = new byte[NonceSize + TagSize + cipher.Length];
        Buffer.BlockCopy(nonce, 0, blob, 0, NonceSize);
        Buffer.BlockCopy(tag, 0, blob, NonceSize, TagSize);
        Buffer.BlockCopy(cipher, 0, blob, NonceSize + TagSize, cipher.Length);
        return Convert.ToBase64String(blob);
    }

    public string DecryptString(string encoded)
    {
        if (string.IsNullOrEmpty(encoded)) return string.Empty;
        var blob = Convert.FromBase64String(encoded);
        if (blob.Length < NonceSize + TagSize) throw new CryptographicException("Vault payload too short.");
        var nonce = blob.AsSpan(0, NonceSize);
        var tag = blob.AsSpan(NonceSize, TagSize);
        var cipher = blob.AsSpan(NonceSize + TagSize);
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(_masterKey, TagSize);
        aes.Decrypt(nonce, cipher, tag, plain);
        return Encoding.UTF8.GetString(plain);
    }

    /// <summary>Encrypts a UTF-8 secret, returning null when the input is null/empty.</summary>
    public string? EncryptOrNull(string? plaintext)
        => string.IsNullOrEmpty(plaintext) ? null : EncryptString(plaintext);

    public string? DecryptOrNull(string? encoded)
        => string.IsNullOrEmpty(encoded) ? null : DecryptString(encoded);
}

/// <summary>
/// Owns the internal PKI: an ECDSA P-384 root CA, the ECDSA P-256 leaf server certificate
/// with dynamic SANs, and on-demand mutual-TLS client certificates.
/// The active server certificate is swapped atomically with <see cref="Interlocked.Exchange{T}"/>.
/// </summary>
public sealed class CertificateManager
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    private readonly string _certsDir;
    private readonly string _caPfxPath;
    private readonly string _caCrtPath;
    private readonly string _caPrevCrtPath;
    private readonly string _caBundlePath;
    private readonly string _caRotationPath;
    private readonly string _tlsPfxPath;
    private readonly string _vaultTlsPfxPath;
    private readonly string _clientsDir;
    private readonly string _sanManifestPath;
    private readonly string _acmeStatePath;
    private readonly string _acmeChainPath;
    private readonly ILogger<CertificateManager> _log;
    private volatile string _portalDomain;

    private X509Certificate2 _caCertificate;
    private X509Certificate2? _previousCaCertificate;
    private DateTimeOffset? _previousCaGraceExpiresAt;
    private X509Certificate2? _serverCertificate;
    private X509Certificate2? _vaultServerCertificate;
    private readonly object _mutex = new();
    private readonly ConcurrentDictionary<string, X509Certificate2> _clientCache = new();

    private const string LegacyCaCertPassword = "eh-dockmanager-ca";
    private const string LegacyTlsCertPassword = "eh-dockmanager-tls";
    private readonly string _caCertPassword;
    private readonly string _tlsCertPassword;

    public CertificateManager(ILogger<CertificateManager> log, string? certsDir = null, string? portalDomain = null,
        CryptoVault? vault = null)
    {
        _log = log;
        _caCertPassword = vault?.DeriveSubkeyHex("pki-ca") ?? LegacyCaCertPassword;
        _tlsCertPassword = vault?.DeriveSubkeyHex("pki-tls") ?? LegacyTlsCertPassword;
        _portalDomain = string.IsNullOrWhiteSpace(portalDomain)
            ? (Environment.GetEnvironmentVariable("EHDM_PORTAL_DOMAIN") is { Length: > 0 } envDomain
                ? envDomain.Trim()
                : EhConstants.DefaultPortalDomain)
            : portalDomain.Trim();
        _certsDir = certsDir ?? EhConstants.CertsDir;
        _caPfxPath = Path.Combine(_certsDir, "ca.pfx");
        _caCrtPath = Path.Combine(_certsDir, "ca.crt");
        _caPrevCrtPath = Path.Combine(_certsDir, "ca-prev.crt");
        _caBundlePath = Path.Combine(_certsDir, "ca-bundle.pem");
        _caRotationPath = Path.Combine(_certsDir, "ca-rotation.json");
        _tlsPfxPath = Path.Combine(_certsDir, "tls.pfx");
        _vaultTlsPfxPath = Path.Combine(_certsDir, "vault-server.pfx");
        _clientsDir = Path.Combine(_certsDir, "clients");
        _sanManifestPath = Path.Combine(_certsDir, "san-manifest.json");
        _acmeStatePath = Path.Combine(_certsDir, "acme-state.json");
        _acmeChainPath = Path.Combine(_certsDir, "acme-fullchain.pem");

        Directory.CreateDirectory(_certsDir);
        Directory.CreateDirectory(_clientsDir);

        _caCertificate = LoadOrCreateRootCa();
        LoadPreviousCaState();
        WriteCaBundleFile();
        _serverCertificate = LoadOrCreateServerCertificate(ReadSanManifest());
        _vaultServerCertificate = LoadOrCreateVaultServerCertificate();
    }

    public X509Certificate2 CaCertificate => _caCertificate;

    /// <summary>The certificate currently presented by Kestrel for the portal/UI (hot-swappable).</summary>
    public X509Certificate2? ServerCertificate => Volatile.Read(ref _serverCertificate);

    /// <summary>
    /// Isolated internal-CA-signed leaf presented for Vault Tier-2 mTLS/API traffic so portal SSL
    /// regeneration and Let's Encrypt ACME switches never disrupt running containers.
    /// </summary>
    public X509Certificate2? VaultServerCertificate => Volatile.Read(ref _vaultServerCertificate);

    public string CaCertificatePem => _caCertificate.ExportCertificatePem();

    public string CaBundlePem
    {
        get
        {
            lock (_mutex)
            {
                var prev = ActivePreviousCaLocked();
                return prev is null
                    ? _caCertificate.ExportCertificatePem()
                    : _caCertificate.ExportCertificatePem().TrimEnd() + "\n" + prev.ExportCertificatePem();
            }
        }
    }

    /// <summary>
    /// Updates the domain used for the certificate CN and default SANs. Does not re-issue the
    /// certificate by itself; call <see cref="RegenerateServerCertificate"/> to apply it.
    /// </summary>
    public void SetPortalDomain(string domain)
    {
        if (!string.IsNullOrWhiteSpace(domain)) _portalDomain = domain.Trim().Trim('.').ToLowerInvariant();
    }

    /// <summary>Describes the leaf certificate Kestrel currently presents (subject, SANs, expiry).</summary>
    public ServerCertificateInfo GetServerCertificateInfo() => DescribeCertificate(ServerCertificate);

    /// <summary>Describes the isolated internal-CA leaf certificate presented by the Vault Tier-2 listener.</summary>
    public ServerCertificateInfo GetVaultServerCertificateInfo() => DescribeCertificate(VaultServerCertificate);

    private static ServerCertificateInfo DescribeCertificate(X509Certificate2? cert)
    {
        var dns = new List<string>();
        var ips = new List<string>();
        if (cert is not null)
        {
            foreach (var ext in cert.Extensions)
            {
                if (ext is not X509SubjectAlternativeNameExtension san) continue;
                dns.AddRange(san.EnumerateDnsNames());
                ips.AddRange(san.EnumerateIPAddresses().Select(address => address.ToString()));
            }
        }
        return new ServerCertificateInfo(
            cert?.Subject ?? string.Empty,
            cert?.Thumbprint ?? string.Empty,
            cert?.NotAfter ?? DateTimeOffset.MinValue,
            dns,
            ips);
    }

    // ──────────────────────────────────────────────────────────────────────
    // Root CA
    // ──────────────────────────────────────────────────────────────────────

    private static X509Certificate2 LoadPkcs12WithFallback(string path, string primaryPassword, string legacyPassword)
    {
        try
        {
            return X509CertificateLoader.LoadPkcs12FromFile(path, primaryPassword, X509KeyStorageFlags.Exportable);
        }
        catch when (!string.Equals(primaryPassword, legacyPassword, StringComparison.Ordinal))
        {
            return X509CertificateLoader.LoadPkcs12FromFile(path, legacyPassword, X509KeyStorageFlags.Exportable);
        }
    }

    private X509Certificate2 LoadOrCreateRootCa()
    {
        if (File.Exists(_caPfxPath))
        {
            try
            {
                var ca = LoadPkcs12WithFallback(_caPfxPath, _caCertPassword, LegacyCaCertPassword);
                _log.LogInformation("Loaded internal root CA {Subject} (expires {Expiry:u}).", ca.Subject, ca.NotAfter);
                return ca;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Failed to load existing root CA; regenerating.");
            }
        }

        return CreateAndPersistRootCa();
    }

    private X509Certificate2 CreateAndPersistRootCa()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var req = new CertificateRequest(
            "CN=eh.DockManager Internal Root CA, O=eh.DockManager, OU=PKI",
            key, HashAlgorithmName.SHA384);

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

        var now = DateTimeOffset.UtcNow.AddDays(-1);
        using var selfSigned = req.CreateSelfSigned(now, now.AddYears(10));
        var caPfx = selfSigned.Export(X509ContentType.Pfx, _caCertPassword);
        var caCert = X509CertificateLoader.LoadPkcs12(caPfx, _caCertPassword, X509KeyStorageFlags.Exportable);

        CryptoVault.WriteRestrictedBytes(_caPfxPath, caPfx);
        File.WriteAllText(_caCrtPath, caCert.ExportCertificatePem());
        CryptoVault.TryRestrict(_caCrtPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        _log.LogInformation("Generated new ECDSA P-384 internal root CA (expires {Expiry:u}).", caCert.NotAfter);
        return caCert;
    }

    private void LoadPreviousCaState()
    {
        try
        {
            if (!File.Exists(_caPrevCrtPath)) return;
            var prev = X509CertificateLoader.LoadCertificateFromFile(_caPrevCrtPath);
            DateTimeOffset? grace = null;
            if (File.Exists(_caRotationPath))
            {
                var rot = JsonSerializer.Deserialize<CaRotationState>(File.ReadAllText(_caRotationPath), JsonOpts);
                grace = rot?.GraceExpiresAt;
            }
            if (grace.HasValue && DateTimeOffset.UtcNow >= grace.Value)
            {
                try { File.Delete(_caPrevCrtPath); } catch { }
                try { File.Delete(_caRotationPath); } catch { }
                return;
            }
            _previousCaCertificate = prev;
            _previousCaGraceExpiresAt = grace;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Failed to load previous CA grace certificate.");
        }
    }

    private X509Certificate2? ActivePreviousCaLocked()
    {
        if (_previousCaCertificate is null) return null;
        if (_previousCaGraceExpiresAt.HasValue && DateTimeOffset.UtcNow >= _previousCaGraceExpiresAt.Value)
        {
            _previousCaCertificate = null;
            _previousCaGraceExpiresAt = null;
            try { if (File.Exists(_caPrevCrtPath)) File.Delete(_caPrevCrtPath); } catch { }
            try { if (File.Exists(_caRotationPath)) File.Delete(_caRotationPath); } catch { }
            return null;
        }
        return _previousCaCertificate;
    }

    private void WriteCaBundleFile()
    {
        var pem = CaBundlePem;
        File.WriteAllText(_caBundlePath, pem);
        CryptoVault.TryRestrict(_caBundlePath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
    }

    public VaultCaRotationStatusDto GetCaRotationStatus()
    {
        lock (_mutex)
        {
            var prev = ActivePreviousCaLocked();
            return new VaultCaRotationStatusDto(
                _caCertificate.Subject,
                _caCertificate.Thumbprint,
                _caCertificate.SerialNumber,
                _caCertificate.NotAfter,
                prev is not null,
                prev?.Thumbprint,
                prev?.SerialNumber,
                prev is not null ? _previousCaGraceExpiresAt : null);
        }
    }

    /// <summary>
    /// Rotates the internal Root CA with a Dual-CA grace window so running containers and remote agents
    /// continue validating against <c>ca-bundle.pem</c> while new client certs and Vault server TLS rotate.
    /// Never overwrites an active ACME portal leaf certificate.
    /// </summary>
    public VaultCaRotationStatusDto RotateRootCa(int graceDays = 7)
    {
        lock (_mutex)
        {
            var clampedGrace = Math.Clamp(graceDays, 1, 90);
            var oldCa = _caCertificate;
            var graceUntil = DateTimeOffset.UtcNow.AddDays(clampedGrace);

            File.WriteAllText(_caPrevCrtPath, oldCa.ExportCertificatePem());
            CryptoVault.TryRestrict(_caPrevCrtPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            File.WriteAllText(_caRotationPath, JsonSerializer.Serialize(new CaRotationState
            {
                GraceExpiresAt = graceUntil,
                RotatedAt = DateTimeOffset.UtcNow,
                PreviousThumbprint = oldCa.Thumbprint
            }, JsonOpts));

            _previousCaCertificate = oldCa;
            _previousCaGraceExpiresAt = graceUntil;
            _caCertificate = CreateAndPersistRootCa();
            WriteCaBundleFile();

            _clientCache.Clear();
            var freshVaultCert = GenerateVaultServerCertificate();
            Interlocked.Exchange(ref _vaultServerCertificate, freshVaultCert);

            if (!IsAcmeActive)
            {
                var freshServerCert = GenerateServerCertificate(ReadSanManifest());
                Interlocked.Exchange(ref _serverCertificate, freshServerCert);
            }

            _log.LogInformation("Rotated internal Root CA to {NewThumb}; previous CA {OldThumb} stays trusted until {Grace:u}.",
                _caCertificate.Thumbprint, oldCa.Thumbprint, graceUntil);
            return GetCaRotationStatus();
        }
    }

    /// <summary>Ends the Dual-CA grace window and shrinks <c>ca-bundle.pem</c> to the active Root CA only.</summary>
    public VaultCaRotationStatusDto RetirePreviousCa()
    {
        lock (_mutex)
        {
            _previousCaCertificate = null;
            _previousCaGraceExpiresAt = null;
            try { if (File.Exists(_caPrevCrtPath)) File.Delete(_caPrevCrtPath); } catch { }
            try { if (File.Exists(_caRotationPath)) File.Delete(_caRotationPath); } catch { }
            WriteCaBundleFile();
            _log.LogInformation("Retired previous internal Root CA; only {Thumb} is now trusted.", _caCertificate.Thumbprint);
            return GetCaRotationStatus();
        }
    }

    // ──────────────────────────────────────────────────────────────────────
    // Server certificate
    // ──────────────────────────────────────────────────────────────────────

    public (List<string> Dns, List<string> Ips) DefaultSans() => (
        [.. Portal.PortalHostHelper.DefaultDnsSans(_portalDomain)],
        new List<string> { "127.0.0.1", "::1" });

    private (List<string> Dns, List<string> Ips) ReadSanManifest()
    {
        if (File.Exists(_sanManifestPath))
        {
            try
            {
                var m = JsonSerializer.Deserialize<SanManifest>(File.ReadAllText(_sanManifestPath), JsonOpts);
                if (m is not null && (m.Dns.Count > 0 || m.Ips.Count > 0)) return (m.Dns, m.Ips);
            }
            catch { /* fall through to defaults */ }
        }
        return DefaultSans();
    }

    private X509Certificate2 LoadOrCreateServerCertificate((List<string> Dns, List<string> Ips) sans)
    {
        if (File.Exists(_tlsPfxPath))
        {
            try
            {
                var tls = LoadPkcs12WithFallback(_tlsPfxPath, _tlsCertPassword, LegacyTlsCertPassword);
                if (tls.NotAfter > DateTimeOffset.UtcNow.AddDays(7)
                    && SanMatches(tls, sans))
                {
                    _log.LogInformation("Loaded server certificate {Subject} (expires {Expiry:u}).", tls.Subject, tls.NotAfter);
                    return tls;
                }
                _log.LogInformation("Regenerating server certificate (expired or SAN change detected).");
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Failed to load existing server certificate; regenerating.");
            }
        }
        return GenerateServerCertificate(sans);
    }

    private static bool SanMatches(X509Certificate2 cert, (List<string> Dns, List<string> Ips) sans)
    {
        try
        {
            var wanted = new HashSet<string>(sans.Dns, StringComparer.OrdinalIgnoreCase);
            foreach (var ip in sans.Ips) wanted.Add(ip);
            var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ext in cert.Extensions)
            {
                if (ext is not X509SubjectAlternativeNameExtension san) continue;
                foreach (var dns in san.EnumerateDnsNames()) present.Add(dns);
                foreach (var ip in san.EnumerateIPAddresses()) present.Add(ip.ToString());
            }
            return wanted.All(present.Contains);
        }
        catch { return true; }
    }

    private X509Certificate2 GenerateServerCertificate((List<string> Dns, List<string> Ips) sans)
    {
        lock (_mutex)
        {
            var ca = _caCertificate;
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest("CN=" + _portalDomain,
                key, HashAlgorithmName.SHA256);

            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
            {
                new Oid("1.3.6.1.5.5.7.3.1") // serverAuth
            }, false));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

            var san = new SubjectAlternativeNameBuilder();
            foreach (var dns in sans.Dns.Distinct(StringComparer.OrdinalIgnoreCase)) san.AddDnsName(dns);
            foreach (var ip in sans.Ips.Distinct())
                if (IPAddress.TryParse(ip, out var parsed)) san.AddIpAddress(parsed);
            req.CertificateExtensions.Add(san.Build());

            var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
            var notAfter = notBefore.AddYears(2);
            var serial = RandomNumberGenerator.GetBytes(16);
            using var issued = req.Create(ca, notBefore, notAfter, serial);
            using var withKey = issued.CopyWithPrivateKey(key);

            var pfx = withKey.Export(X509ContentType.Pfx, _tlsCertPassword);
            CryptoVault.WriteRestrictedBytes(_tlsPfxPath, pfx);

            File.WriteAllText(_sanManifestPath, JsonSerializer.Serialize(
                new SanManifest { Dns = sans.Dns, Ips = sans.Ips }, JsonOpts));

            var result = X509CertificateLoader.LoadPkcs12(pfx, _tlsCertPassword, X509KeyStorageFlags.Exportable);
            _log.LogInformation("Generated ECDSA P-256 server certificate with SANs: {Sans}. Expires {Expiry:u}.",
                string.Join(", ", sans.Dns.Concat(sans.Ips)), result.NotAfter);
            return result;
        }
    }

    /// <summary>Regenerates the leaf certificate with new SANs and hot-swaps it into Kestrel.</summary>
    public X509Certificate2 RegenerateServerCertificate(IEnumerable<string>? dnsNames, IEnumerable<string>? ipAddresses)
    {
        var (defaultDns, defaultIps) = DefaultSans();
        var dns = (dnsNames ?? Enumerable.Empty<string>())
            .Where(d => !string.IsNullOrWhiteSpace(d)).Select(d => d.Trim())
            .Concat(defaultDns).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var ips = (ipAddresses ?? Enumerable.Empty<string>())
            .Where(i => !string.IsNullOrWhiteSpace(i)).Select(i => i.Trim())
            .Concat(defaultIps).Distinct().ToList();

        var fresh = GenerateServerCertificate((dns, ips));
        var previous = Interlocked.Exchange(ref _serverCertificate, fresh);
        _log.LogInformation("Hot-swapped server certificate (previous thumbprint {Old}, new {New}).",
            previous?.Thumbprint, fresh.Thumbprint);
        return fresh;
    }

    // ──────────────────────────────────────────────────────────────────────
    // ACME / Let's Encrypt certificates
    // ──────────────────────────────────────────────────────────────────────

    /// <summary>
    /// True when the active leaf was issued by ACME, so the startup routine must not replace it
    /// with an internally signed certificate.
    /// </summary>
    public bool IsAcmeActive
    {
        get
        {
            try
            {
                if (!File.Exists(_acmeStatePath)) return false;
                using var doc = JsonDocument.Parse(File.ReadAllText(_acmeStatePath));
                return doc.RootElement.TryGetProperty("active", out var active) && active.GetBoolean();
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Installs an externally issued (ACME) leaf with its chain, persists it as the active leaf and
    /// hot-swaps it into Kestrel. The SAN manifest is updated so a restart keeps the external
    /// certificate instead of regenerating an internal one.
    /// </summary>
    public X509Certificate2 InstallExternalServerCertificate(X509Certificate2 certificate,
        IEnumerable<string> dnsNames, string? chainPem = null)
    {
        lock (_mutex)
        {
            var dns = dnsNames.Select(d => d.Trim())
                .Where(d => d.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var pfx = certificate.Export(X509ContentType.Pfx, _tlsCertPassword);
            CryptoVault.WriteRestrictedBytes(_tlsPfxPath, pfx);

            File.WriteAllText(_sanManifestPath, JsonSerializer.Serialize(
                new SanManifest { Dns = dns, Ips = new List<string>() }, JsonOpts));

            if (!string.IsNullOrWhiteSpace(chainPem))
            {
                File.WriteAllText(_acmeChainPath, chainPem);
                CryptoVault.TryRestrict(_acmeChainPath, UnixFileMode.UserRead | UnixFileMode.UserWrite
                    | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }

            File.WriteAllText(_acmeStatePath, JsonSerializer.Serialize(new
            {
                active = true,
                domains = dns,
                notAfter = certificate.NotAfter,
                installedAt = DateTimeOffset.UtcNow
            }, JsonOpts));

            var stable = X509CertificateLoader.LoadPkcs12(pfx, _tlsCertPassword, X509KeyStorageFlags.Exportable);
            var previous = Interlocked.Exchange(ref _serverCertificate, stable);
            _log.LogInformation("Installed external (ACME) certificate {Subject}, expiring {Expiry:u}; hot-swapped {Old}.",
                stable.Subject, stable.NotAfter, previous?.Thumbprint);
            return stable;
        }
    }

    // ──────────────────────────────────────────────────────────────────────
    // mTLS client certificates
    // ──────────────────────────────────────────────────────────────────────

    /// <summary>Issues (or loads) a client certificate for an agent/host, signed by the internal CA.</summary>
    public (X509Certificate2 Certificate, string CertPem, string KeyPem) IssueClientCertificate(string commonName, int validDays = 825)
    {
        commonName = Sanitize(commonName);
        var cacheKey = commonName;
        if (_clientCache.TryGetValue(cacheKey, out var cached)
            && cached.NotAfter > DateTimeOffset.UtcNow.AddDays(7))
        {
            return (cached, cached.ExportCertificatePem(),
                cached.GetECDsaPrivateKey()?.ExportECPrivateKeyPem() ?? string.Empty);
        }

        var pfxPath = Path.Combine(_clientsDir, commonName + ".pfx");
        X509Certificate2 cert;
        if (File.Exists(pfxPath))
        {
            cert = LoadPkcs12WithFallback(pfxPath, _caCertPassword, LegacyCaCertPassword);
            if (cert.NotAfter <= DateTimeOffset.UtcNow.AddDays(7))
                cert = CreateClientCertificate(commonName, validDays, pfxPath);
        }
        else
        {
            cert = CreateClientCertificate(commonName, validDays, pfxPath);
        }

        _clientCache[cacheKey] = cert;
        var keyPem = cert.GetECDsaPrivateKey()?.ExportECPrivateKeyPem() ?? string.Empty;
        return (cert, cert.ExportCertificatePem(), keyPem);
    }

    private X509Certificate2 CreateClientCertificate(string commonName, int validDays, string pfxPath)
    {
        lock (_mutex)
        {
            var ca = _caCertificate;
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest($"CN={commonName}, OU=Docker Agent, O=eh.DockManager",
                key, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
            {
                new Oid("1.3.6.1.5.5.7.3.2") // clientAuth
            }, false));

            var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
            var notAfter = notBefore.AddDays(validDays);
            using var issued = req.Create(ca, notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
            using var withKey = issued.CopyWithPrivateKey(key);
            var pfx = withKey.Export(X509ContentType.Pfx, _caCertPassword);
            CryptoVault.WriteRestrictedBytes(pfxPath, pfx);
            return X509CertificateLoader.LoadPkcs12(pfx, _caCertPassword, X509KeyStorageFlags.Exportable);
        }
    }

    /// <summary>
    /// Issues a server certificate for the single-binary agent (<c>--agent</c>), signed by the
    /// internal root CA, so DockManager's Docker client can validate the agent's TLS endpoint
    /// through the same CA chain it already trusts. The remote host name/IP are added as SANs.
    /// </summary>
    public (X509Certificate2 Certificate, string CertPem, string KeyPem) IssueAgentServerCertificate(
        string commonName, IEnumerable<string>? dnsNames = null, IEnumerable<string>? ipAddresses = null,
        int validDays = 825)
    {
        commonName = Sanitize(commonName);
        lock (_mutex)
        {
            var ca = _caCertificate;
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest($"CN={commonName}, OU=Docker Agent, O=eh.DockManager",
                key, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
            {
                new Oid("1.3.6.1.5.5.7.3.1") // serverAuth
            }, false));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

            var dns = new List<string> { "localhost" };
            var ips = new List<IPAddress> { IPAddress.Loopback };
            foreach (var raw in (dnsNames ?? Enumerable.Empty<string>())
                         .Concat(ipAddresses ?? Enumerable.Empty<string>())
                         .Where(x => !string.IsNullOrWhiteSpace(x))
                         .Select(x => x.Trim()))
            {
                if (IPAddress.TryParse(raw, out var parsedIp)) ips.Add(parsedIp);
                else dns.Add(raw);
            }
            var san = new SubjectAlternativeNameBuilder();
            foreach (var name in dns.Distinct(StringComparer.OrdinalIgnoreCase)) san.AddDnsName(name);
            foreach (var ip in ips.Distinct()) san.AddIpAddress(ip);
            req.CertificateExtensions.Add(san.Build());

            var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
            var notAfter = notBefore.AddDays(validDays);
            using var issued = req.Create(ca, notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
            using var withKey = issued.CopyWithPrivateKey(key);
            var certPem = issued.ExportCertificatePem();
            var keyPem = key.ExportECPrivateKeyPem();
            var pfx = withKey.Export(X509ContentType.Pfx, _caCertPassword);
            _log.LogInformation(
                "Issued agent server certificate CN={CommonName} (SANs: {Sans}; expires {Expiry:u}).",
                commonName, string.Join(", ", dns), notAfter);
            return (X509CertificateLoader.LoadPkcs12(pfx, _caCertPassword, X509KeyStorageFlags.Exportable),
                certPem, keyPem);
        }
    }

    private static (List<string> Dns, List<string> Ips) DefaultVaultSans()
    {
        var dns = new List<string> { "vault.ehdm.internal", "eh-dockmanager", "host.docker.internal", "localhost" };
        var ips = new List<string> { "127.0.0.1", "::1" };
        var lanIp = Environment.GetEnvironmentVariable("EHDM_LAN_IP");
        if (!string.IsNullOrWhiteSpace(lanIp) && IPAddress.TryParse(lanIp.Trim(), out _))
            ips.Add(lanIp.Trim());
        return (dns.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), ips.Distinct().ToList());
    }

    private X509Certificate2 LoadOrCreateVaultServerCertificate()
    {
        var expectedSans = DefaultVaultSans();
        if (File.Exists(_vaultTlsPfxPath))
        {
            try
            {
                var cert = LoadPkcs12WithFallback(_vaultTlsPfxPath, _tlsCertPassword, LegacyTlsCertPassword);
                if (cert.NotAfter > DateTimeOffset.UtcNow.AddDays(14)
                    && SanMatches(cert, expectedSans)
                    && ValidateChainWithEku(cert, _caCertificate, "1.3.6.1.5.5.7.3.1"))
                {
                    _log.LogInformation("Loaded isolated Vault TLS certificate {Subject} (expires {Expiry:u}).", cert.Subject, cert.NotAfter);
                    return cert;
                }
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Failed to load existing Vault TLS certificate; regenerating.");
            }
        }
        return GenerateVaultServerCertificate();
    }

    private X509Certificate2 GenerateVaultServerCertificate()
    {
        lock (_mutex)
        {
            var ca = _caCertificate;
            var sans = DefaultVaultSans();
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest("CN=vault.ehdm.internal, OU=Vault TLS, O=eh.DockManager",
                key, HashAlgorithmName.SHA256);

            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
            {
                new Oid("1.3.6.1.5.5.7.3.1") // serverAuth
            }, false));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

            var san = new SubjectAlternativeNameBuilder();
            foreach (var dns in sans.Dns) san.AddDnsName(dns);
            foreach (var ip in sans.Ips)
                if (IPAddress.TryParse(ip, out var parsed)) san.AddIpAddress(parsed);
            req.CertificateExtensions.Add(san.Build());

            var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
            var notAfter = notBefore.AddYears(2);
            using var issued = req.Create(ca, notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
            using var withKey = issued.CopyWithPrivateKey(key);
            var pfx = withKey.Export(X509ContentType.Pfx, _tlsCertPassword);
            CryptoVault.WriteRestrictedBytes(_vaultTlsPfxPath, pfx);
            var result = X509CertificateLoader.LoadPkcs12(pfx, _tlsCertPassword, X509KeyStorageFlags.Exportable);
            _log.LogInformation("Generated isolated Vault TLS certificate CN=vault.ehdm.internal (expires {Expiry:u}).", result.NotAfter);
            return result;
        }
    }

    /// <summary>
    /// Mints an ephemeral short-lived mTLS client certificate for a Vault-connected service container
    /// (<c>CN=stack.&lt;stack&gt;.svc.&lt;service&gt;</c>, EKU <c>clientAuth</c>). Private key stays in memory/RAM only.
    /// </summary>
    public (X509Certificate2 Certificate, string CertPem, string KeyPem, string Serial, DateTimeOffset NotAfter)
        IssueVaultServiceClientCertificate(string stackName, string serviceName, int validHours = 24)
    {
        var safeStack = Sanitize(stackName);
        var safeService = Sanitize(serviceName);
        var commonName = $"stack.{safeStack}.svc.{safeService}";
        var hours = Math.Clamp(validHours, 1, 8760);

        lock (_mutex)
        {
            var ca = _caCertificate;
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest($"CN={commonName}, OU=Vault Service, O=eh.DockManager",
                key, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
            {
                new Oid("1.3.6.1.5.5.7.3.2") // clientAuth
            }, false));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

            var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
            var notAfter = DateTimeOffset.UtcNow.AddHours(hours);
            using var issued = req.Create(ca, notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
            using var withKey = issued.CopyWithPrivateKey(key);
            var certPem = issued.ExportCertificatePem();
            var keyPem = key.ExportECPrivateKeyPem();
            var serial = issued.SerialNumber;
            var loaded = X509CertificateLoader.LoadPkcs12(
                withKey.Export(X509ContentType.Pfx, string.Empty), string.Empty, X509KeyStorageFlags.Exportable);
            return (loaded, certPem, keyPem, serial, notAfter);
        }
    }

    /// <summary>Validates a presented client certificate against the active or dual-CA grace root and clientAuth EKU.</summary>
    public bool ValidateClientCertificate(X509Certificate2? client)
    {
        if (client is null) return false;
        if (ValidateChainWithEku(client, _caCertificate, "1.3.6.1.5.5.7.3.2"))
            return true;
        X509Certificate2? prev;
        lock (_mutex) { prev = ActivePreviousCaLocked(); }
        return prev is not null && ValidateChainWithEku(client, prev, "1.3.6.1.5.5.7.3.2");
    }

    /// <summary>Validates a remote server certificate against the internal root CA, serverAuth EKU, and expected host SAN.</summary>
    public bool ValidateServerCertificate(X509Certificate2? server, string expectedHost)
    {
        if (server is null || string.IsNullOrWhiteSpace(expectedHost)) return false;
        if (!ValidateChainWithEku(server, _caCertificate, "1.3.6.1.5.5.7.3.1")) return false;
        return MatchesHostSan(server, expectedHost.Trim());
    }

    /// <summary>Validates a certificate against a specific root CA and required EKU OID.</summary>
    public static bool ValidateChainWithEku(X509Certificate2? cert, X509Certificate2 rootCa, string requiredEkuOid)
    {
        if (cert is null) return false;
        if (!HasEku(cert, requiredEkuOid)) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(rootCa);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        return chain.Build(cert);
    }

    private static bool HasEku(X509Certificate2 cert, string oid)
    {
        var ekuFound = false;
        foreach (var ext in cert.Extensions)
        {
            if (ext is not X509EnhancedKeyUsageExtension eku) continue;
            ekuFound = true;
            foreach (var item in eku.EnhancedKeyUsages)
                if (string.Equals(item.Value, oid, StringComparison.Ordinal)) return true;
        }
        return !ekuFound;
    }

    private static bool MatchesHostSan(X509Certificate2 cert, string host)
    {
        var isIp = IPAddress.TryParse(host, out var targetIp);
        foreach (var ext in cert.Extensions)
        {
            if (ext is not X509SubjectAlternativeNameExtension san) continue;
            if (isIp)
            {
                foreach (var ip in san.EnumerateIPAddresses())
                    if (ip.Equals(targetIp)) return true;
            }
            else
            {
                foreach (var dns in san.EnumerateDnsNames())
                {
                    if (string.Equals(dns, host, StringComparison.OrdinalIgnoreCase)) return true;
                    if (dns.StartsWith("*.", StringComparison.Ordinal))
                    {
                        var suffix = dns[1..]; // ".example.com"
                        var dot = host.IndexOf('.');
                        if (dot > 0 && string.Equals(host[dot..], suffix, StringComparison.OrdinalIgnoreCase))
                            return true;
                    }
                }
            }
        }
        return false;
    }

    private static string Sanitize(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (var c in name)
            sb.Append(char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '-');
        return sb.ToString();
    }

    private sealed class SanManifest
    {
        public List<string> Dns { get; set; } = new();
        public List<string> Ips { get; set; } = new();
    }

    private sealed class CaRotationState
    {
        public DateTimeOffset? GraceExpiresAt { get; set; }
        public DateTimeOffset? RotatedAt { get; set; }
        public string? PreviousThumbprint { get; set; }
    }
}

/// <summary>Immutable snapshot of the active leaf certificate used by the settings UI.</summary>
public sealed record ServerCertificateInfo(
    string Subject,
    string Thumbprint,
    DateTimeOffset NotAfter,
    IReadOnlyList<string> DnsNames,
    IReadOnlyList<string> IpAddresses);

/// <summary>
/// Trimmer-safe ASP.NET Core DataProtection <see cref="IXmlRepository"/> that encrypts key XML
/// files on disk with <see cref="CryptoVault"/> (AES-256-GCM) and mode 0600, while transparently
/// reading any pre-existing plaintext key XML files from earlier releases.
/// </summary>
public sealed class VaultXmlRepository : IXmlRepository
{
    private readonly string _directory;
    private readonly CryptoVault _vault;
    private readonly object _lock = new();

    public VaultXmlRepository(string directory, CryptoVault vault)
    {
        _directory = directory;
        _vault = vault;
        Directory.CreateDirectory(_directory);
        CryptoVault.TryRestrict(_directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public IReadOnlyCollection<XElement> GetAllElements()
    {
        lock (_lock)
        {
            if (!Directory.Exists(_directory)) return Array.Empty<XElement>();
            var list = new List<XElement>();
            foreach (var file in Directory.EnumerateFiles(_directory, "*.xml"))
            {
                try
                {
                    var raw = File.ReadAllText(file, Encoding.UTF8).Trim();
                    if (raw.Length == 0) continue;
                    var xml = _vault.UnprotectSecret(raw);
                    if (!string.IsNullOrWhiteSpace(xml))
                        list.Add(XElement.Parse(xml));
                }
                catch
                {
                    // Skip unreadable/corrupt key files so startup stays resilient.
                }
            }
            return list;
        }
    }

    public void StoreElement(XElement element, string friendlyName)
    {
        var safeName = new string((friendlyName ?? Guid.NewGuid().ToString("N"))
            .Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '-').ToArray());
        if (safeName.Length == 0) safeName = Guid.NewGuid().ToString("N");
        var path = Path.Combine(_directory, safeName + ".xml");
        var protectedXml = _vault.ProtectSecret(element.ToString(SaveOptions.DisableFormatting))!;
        lock (_lock)
        {
            Directory.CreateDirectory(_directory);
            CryptoVault.WriteRestrictedText(path, protectedXml);
        }
    }
}

/// <summary>Shared URL scheme and outbound SSRF guardrails.</summary>
public static class UrlSecurity
{
    public static IReadOnlyList<string> ResolveComposeImportCandidates(string rawUrl)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
            return new[] { rawUrl };

        if (uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.Equals("www.github.com", StringComparison.OrdinalIgnoreCase))
        {
            var segs = uri.AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length >= 2)
            {
                var owner = segs[0];
                var repo = segs[1].EndsWith(".git", StringComparison.OrdinalIgnoreCase) ? segs[1][..^4] : segs[1];
                if (segs.Length >= 5 && segs[2].Equals("blob", StringComparison.OrdinalIgnoreCase))
                {
                    var rest = string.Join('/', segs.Skip(3));
                    return new[] { $"https://raw.githubusercontent.com/{owner}/{repo}/{rest}" };
                }
                var branch = "HEAD";
                var subPath = string.Empty;
                if (segs.Length >= 4 && segs[2].Equals("tree", StringComparison.OrdinalIgnoreCase))
                {
                    branch = segs[3];
                    if (segs.Length > 4)
                        subPath = string.Join('/', segs.Skip(4)) + "/";
                }
                return new[]
                {
                    $"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subPath}compose.yaml",
                    $"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subPath}compose.yml",
                    $"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subPath}docker-compose.yaml",
                    $"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subPath}docker-compose.yml"
                };
            }
        }

        if (uri.Host.Equals("gitlab.com", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.Equals("www.gitlab.com", StringComparison.OrdinalIgnoreCase))
        {
            var path = uri.AbsolutePath;
            var blobIdx = path.IndexOf("/-/blob/", StringComparison.OrdinalIgnoreCase);
            if (blobIdx >= 0)
            {
                var rawPath = path[..blobIdx] + "/-/raw/" + path[(blobIdx + "/-/blob/".Length)..];
                return new[] { $"https://{uri.Host}{rawPath}" };
            }
        }

        return new[] { rawUrl };
    }

    /// <summary>Returns true when <paramref name="url"/> is an absolute http:// or https:// URL.</summary>
    public static bool IsSafeHttpUrl(string? url, bool requireHttps = false)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)) return false;
        if (requireHttps) return uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        return uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Validates an outbound URL against SSRF targets. Blocks non-HTTP(S) schemes and cloud metadata
    /// addresses; when <paramref name="allowPrivateNetworks"/> is false, also blocks loopback,
    /// link-local, and RFC 1918 / ULA private address ranges.
    /// </summary>
    public static async Task<(bool Allowed, string? Error)> ValidateOutboundUrlAsync(
        string? url, bool allowPrivateNetworks, CancellationToken ct = default)
    {
        if (!IsSafeHttpUrl(url))
            return (false, "Only http:// and https:// URLs are permitted.");

        var uri = new Uri(url!.Trim());
        var host = uri.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host))
            return (false, "URL host is missing.");

        if (!allowPrivateNetworks && (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
            || host.Equals("metadata.google.internal", StringComparison.OrdinalIgnoreCase)))
        {
            return (false, $"Host '{host}' is not allowed for outbound fetches.");
        }

        IPAddress[] addresses;
        if (IPAddress.TryParse(host, out var literal))
        {
            addresses = new[] { literal };
        }
        else
        {
            try { addresses = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false); }
            catch (Exception ex) { return (false, $"Could not resolve host '{host}': {ex.Message}"); }
        }

        foreach (var addr in addresses)
        {
            var ip = addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4() : addr;
            if (IsCloudMetadata(ip))
                return (false, "Cloud metadata endpoints are blocked.");
            if (!allowPrivateNetworks && IsPrivateOrLoopback(ip))
                return (false, $"Private or loopback address '{ip}' is not allowed for outbound fetches.");
        }

        return (true, null);
    }

    private static bool IsCloudMetadata(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            // 169.254.169.254 (AWS/GCP/Azure IMDS) and 169.254.170.2 (ECS)
            return b[0] == 169 && b[1] == 254 && (b[2] == 169 || b[2] == 170);
        }
        return ip.ToString().StartsWith("fd00:ec2::", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsPrivateOrLoopback(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 0
                || b[0] == 10
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) // CGNAT
                || (b[0] == 127)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168);
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (b[0] & 0xFE) == 0xFC; // fc00::/7 ULA
        }
        return false;
    }
}
