// File: src/eh.DockManager.Server/Security/VaultCryptoService.cs
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Security;

/// <summary>Thrown when a secret read/write operation is attempted while the Vault is sealed.</summary>
public sealed class VaultSealedException : InvalidOperationException
{
    public VaultSealedException(string message = "Vault is sealed. Unseal the Vault with the Vault passphrase to access secrets.")
        : base(message) { }
}

/// <summary>
/// Envelope encryption (random per-version 256-bit DEK wrapped by a 256-bit Vault KEK),
/// optional Sealed Mode passphrase protection, PBKDF2-HMAC-SHA512 portable wrapping,
/// server-side secret/keypair generation, and structural secret validation.
/// </summary>
public sealed class VaultCryptoService
{
    public const int PassphraseIterations = 600_000;
    private const int KeyBytes = 32;
    private const int SaltBytes = 32;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;

    private static readonly Regex TemplateRefRegex = new(
        @"\{\{\s*vault\s+""([^""]+)""\s*\}\}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private readonly CryptoVault _masterVault;
    private readonly object _gate = new();
    private byte[]? _activeKek;
    private VaultKeyEnvelope _envelope = new();

    public VaultCryptoService(CryptoVault masterVault)
    {
        _masterVault = masterVault;
    }

    internal CryptoVault MasterVault => _masterVault;

    public bool IsSealed
    {
        get { lock (_gate) return _activeKek is null; }
    }

    public VaultKeyEnvelope Envelope
    {
        get { lock (_gate) return CloneEnvelope(_envelope); }
    }

    /// <summary>Initializes or loads the Vault key envelope; auto-unseals unless SealedMode is enabled.</summary>
    public (VaultKeyEnvelope Envelope, bool Created) Initialize(VaultKeyEnvelope? existing)
    {
        lock (_gate)
        {
            if (existing is null)
            {
                var kek = RandomNumberGenerator.GetBytes(KeyBytes);
                var kekId = "kek-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
                var wrapped = _masterVault.EncryptString(Convert.ToBase64String(kek));
                var env = new VaultKeyEnvelope
                {
                    Id = 1,
                    KekId = kekId,
                    Algorithm = "AES-256-GCM",
                    SealedMode = false,
                    WrappedKek = wrapped,
                    CreatedAt = DateTimeOffset.UtcNow
                };
                _envelope = env;
                _activeKek = kek;
                return (CloneEnvelope(env), true);
            }

            _envelope = CloneEnvelope(existing);
            if (!existing.SealedMode)
            {
                var b64 = _masterVault.DecryptString(existing.WrappedKek);
                var kek = Convert.FromBase64String(b64);
                if (kek.Length != KeyBytes)
                    throw new CryptographicException("Invalid Vault KEK length.");
                SetActiveKekLocked(kek);
            }
            else
            {
                ClearActiveKekLocked();
            }

            return (CloneEnvelope(_envelope), false);
        }
    }

    /// <summary>Clears the active Vault KEK from RAM immediately.</summary>
    public void Seal()
    {
        lock (_gate)
        {
            ClearActiveKekLocked();
        }
    }

    /// <summary>Unwraps the active Vault KEK into RAM (using the Vault passphrase in SealedMode, or master key otherwise).</summary>
    public bool Unseal(string? passphrase = null)
    {
        lock (_gate)
        {
            if (_activeKek is not null) return true;
            if (!_envelope.SealedMode)
            {
                var b64 = _masterVault.DecryptString(_envelope.WrappedKek);
                var kek = Convert.FromBase64String(b64);
                if (kek.Length != KeyBytes) return false;
                SetActiveKekLocked(kek);
                return true;
            }

            if (string.IsNullOrEmpty(passphrase) || string.IsNullOrEmpty(_envelope.PassphraseSalt)
                || string.IsNullOrEmpty(_envelope.PassphraseVerifier))
                return false;

            try
            {
                var kek = UnwrapKekWithPassphrase(_envelope.WrappedKek, _envelope.PassphraseSalt,
                    _envelope.PassphraseVerifier, passphrase, _envelope.KekId);
                SetActiveKekLocked(kek);
                return true;
            }
            catch (CryptographicException)
            {
                return false;
            }
        }
    }

    /// <summary>Switches between AutoUnseal and passphrase-protected SealedMode without re-encrypting DEKs.</summary>
    public VaultKeyEnvelope ConfigureSealedMode(bool enableSealedMode, string? passphrase)
    {
        lock (_gate)
        {
            var kek = RequireActiveKekLocked();
            var updated = CloneEnvelope(_envelope);
            updated.SealedMode = enableSealedMode;

            if (enableSealedMode)
            {
                if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 8)
                    throw new ArgumentException("A Vault passphrase of at least 8 characters is required for Sealed Mode.");
                var (wrapped, saltB64, verifierB64) = WrapKekWithPassphrase(kek, passphrase, updated.KekId);
                updated.WrappedKek = wrapped;
                updated.PassphraseSalt = saltB64;
                updated.PassphraseVerifier = verifierB64;
            }
            else
            {
                updated.WrappedKek = _masterVault.EncryptString(Convert.ToBase64String(kek));
                updated.PassphraseSalt = null;
                updated.PassphraseVerifier = null;
            }

            _envelope = updated;
            return CloneEnvelope(updated);
        }
    }

    /// <summary>Prepares a fresh KEK for atomic rotation and returns the re-wrapped DEKs alongside the new envelope.</summary>
    public (VaultKeyEnvelope NewEnvelope, byte[] NewKek, List<(long VersionId, string NewWrappedDek)> RewrappedDeks)
        PrepareKekRotation(IReadOnlyList<VaultSecretVersion> versions, string? currentPassphrase = null)
    {
        lock (_gate)
        {
            var currentKek = RequireActiveKekLocked();
            if (_envelope.SealedMode)
            {
                if (string.IsNullOrWhiteSpace(currentPassphrase)
                    || string.IsNullOrEmpty(_envelope.PassphraseSalt)
                    || string.IsNullOrEmpty(_envelope.PassphraseVerifier))
                {
                    throw new ArgumentException("Current Vault passphrase is required to rotate KEK in Sealed Mode.");
                }
                // Verify caller knows the passphrase before rotating.
                using var _ = System.IO.Stream.Null;
                var check = UnwrapKekWithPassphrase(_envelope.WrappedKek, _envelope.PassphraseSalt,
                    _envelope.PassphraseVerifier, currentPassphrase, _envelope.KekId);
                CryptographicOperations.ZeroMemory(check);
            }

            var newKek = RandomNumberGenerator.GetBytes(KeyBytes);
            var newKekId = "kek-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
            var newEnv = CloneEnvelope(_envelope);
            newEnv.KekId = newKekId;
            newEnv.RotatedAt = DateTimeOffset.UtcNow;

            if (newEnv.SealedMode)
            {
                var (wrapped, saltB64, verifierB64) = WrapKekWithPassphrase(newKek, currentPassphrase!, newKekId);
                newEnv.WrappedKek = wrapped;
                newEnv.PassphraseSalt = saltB64;
                newEnv.PassphraseVerifier = verifierB64;
            }
            else
            {
                newEnv.WrappedKek = _masterVault.EncryptString(Convert.ToBase64String(newKek));
            }

            var updates = new List<(long VersionId, string NewWrappedDek)>(versions.Count);
            foreach (var ver in versions)
            {
                var dek = CryptoVault.DecryptBytesWithKey(currentKek, Convert.FromBase64String(ver.WrappedDek));
                try
                {
                    var rewrapped = CryptoVault.EncryptBytesWithKey(newKek, dek);
                    updates.Add((ver.Id, Convert.ToBase64String(rewrapped)));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(dek);
                }
            }

            return (newEnv, newKek, updates);
        }
    }

    public void CommitKekRotation(VaultKeyEnvelope newEnvelope, byte[] newKek)
    {
        lock (_gate)
        {
            _envelope = CloneEnvelope(newEnvelope);
            SetActiveKekLocked(newKek);
        }
    }

    /// <summary>Creates a fresh KEK wrapped under this host's active master key (used during cross-host restore without master-key transplant).</summary>
    public VaultKeyEnvelope CreateFreshEnvelopeForCurrentHost()
    {
        lock (_gate)
        {
            var kek = RandomNumberGenerator.GetBytes(KeyBytes);
            var kekId = "kek-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
            var env = new VaultKeyEnvelope
            {
                Id = 1,
                KekId = kekId,
                Algorithm = "AES-256-GCM",
                SealedMode = false,
                WrappedKek = _masterVault.EncryptString(Convert.ToBase64String(kek)),
                CreatedAt = DateTimeOffset.UtcNow
            };
            _envelope = env;
            SetActiveKekLocked(kek);
            return CloneEnvelope(env);
        }
    }

    /// <summary>Encrypts a plaintext secret using a fresh 256-bit DEK wrapped by the active Vault KEK.</summary>
    public (string WrappedDek, string EncryptedValue, string ValueSha256, int ByteLength) EncryptSecret(string plaintext)
    {
        if (plaintext is null) throw new ArgumentNullException(nameof(plaintext));
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var shaHex = Convert.ToHexString(SHA256.HashData(plainBytes)).ToLowerInvariant();
        var dek = RandomNumberGenerator.GetBytes(KeyBytes);

        try
        {
            byte[] wrappedDek;
            lock (_gate)
            {
                var kek = RequireActiveKekLocked();
                wrappedDek = CryptoVault.EncryptBytesWithKey(kek, dek);
            }
            var encrypted = CryptoVault.EncryptBytesWithKey(dek, plainBytes);
            return (
                Convert.ToBase64String(wrappedDek),
                Convert.ToBase64String(encrypted),
                shaHex,
                plainBytes.Length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <summary>Decrypts a secret version by unwrapping its DEK under the active Vault KEK.</summary>
    public string DecryptSecret(string wrappedDekBase64, string encryptedValueBase64)
    {
        byte[] dek;
        lock (_gate)
        {
            var kek = RequireActiveKekLocked();
            dek = CryptoVault.DecryptBytesWithKey(kek, Convert.FromBase64String(wrappedDekBase64));
        }

        byte[]? plainBytes = null;
        try
        {
            plainBytes = CryptoVault.DecryptBytesWithKey(dek, Convert.FromBase64String(encryptedValueBase64));
            return Encoding.UTF8.GetString(plainBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            if (plainBytes is not null) CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    // ── Passphrase envelope cipher (for .ehvault & system backup wrapping) ──

    public sealed record PassphraseSealedBlob(
        string Kdf,
        int Iterations,
        string SaltBase64,
        string NonceBase64,
        string TagBase64,
        string CiphertextBase64);

    public static PassphraseSealedBlob EncryptWithPassphrase(byte[] plainBytes, string passphrase, byte[]? aad = null)
    {
        if (string.IsNullOrEmpty(passphrase))
            throw new ArgumentException("Backup passphrase is required.", nameof(passphrase));

        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var key = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase), salt, PassphraseIterations, HashAlgorithmName.SHA512, KeyBytes);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
            var cipher = new byte[plainBytes.Length];
            var tag = new byte[TagBytes];
            using var aes = new AesGcm(key, TagBytes);
            aes.Encrypt(nonce, plainBytes, cipher, tag, aad ?? ReadOnlySpan<byte>.Empty);
            return new PassphraseSealedBlob(
                "PBKDF2-HMAC-SHA512",
                PassphraseIterations,
                Convert.ToBase64String(salt),
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(tag),
                Convert.ToBase64String(cipher));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static byte[] DecryptWithPassphrase(PassphraseSealedBlob blob, string passphrase, byte[]? aad = null)
    {
        if (string.IsNullOrEmpty(passphrase))
            throw new ArgumentException("Backup passphrase is required.", nameof(passphrase));
        var salt = Convert.FromBase64String(blob.SaltBase64);
        var nonce = Convert.FromBase64String(blob.NonceBase64);
        var tag = Convert.FromBase64String(blob.TagBase64);
        var cipher = Convert.FromBase64String(blob.CiphertextBase64);
        var iterations = blob.Iterations > 0 ? blob.Iterations : PassphraseIterations;
        var key = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase), salt, iterations, HashAlgorithmName.SHA512, KeyBytes);
        try
        {
            var plain = new byte[cipher.Length];
            using var aes = new AesGcm(key, TagBytes);
            aes.Decrypt(nonce, cipher, tag, plain, aad ?? ReadOnlySpan<byte>.Empty);
            return plain;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    // ── Server-side secret & keypair generator ──────────────────────────────

    public static VaultGenerateResult GenerateSecret(VaultGenerateRequest req)
    {
        var kind = (req.Kind ?? "password").Trim().ToLowerInvariant();
        switch (kind)
        {
            case "password":
            {
                var len = Math.Clamp(req.Length ?? 28, 12, 128);
                const string alphaNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                const string symbols = "!@#$%^&*()-_=+[]{}";
                var chars = req.IncludeSymbols ? alphaNum + symbols : alphaNum;
                var val = RandomNumberGenerator.GetString(chars, len);
                return new VaultGenerateResult("password", val, null);
            }
            case "token":
            {
                var bytes = Math.Clamp(req.Length ?? 32, 16, 128);
                var val = Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes))
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_');
                return new VaultGenerateResult("token", val, null);
            }
            case "hex":
            {
                var bytes = Math.Clamp(req.Length ?? 32, 8, 128);
                var val = Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();
                return new VaultGenerateResult("hex", val, null);
            }
            case "base64":
            {
                var bytes = Math.Clamp(req.Length ?? 32, 8, 128);
                return new VaultGenerateResult("base64", Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes)), null);
            }
            case "uuid":
                return new VaultGenerateResult("uuid", Guid.CreateVersion7().ToString("D"), null);
            case "ecdsa-p256":
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                return new VaultGenerateResult("ecdsa-p256", key.ExportPkcs8PrivateKeyPem(), key.ExportSubjectPublicKeyInfoPem());
            }
            case "ecdsa-p384":
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                return new VaultGenerateResult("ecdsa-p384", key.ExportPkcs8PrivateKeyPem(), key.ExportSubjectPublicKeyInfoPem());
            }
            case "rsa-2048":
            {
                using var key = RSA.Create(2048);
                return new VaultGenerateResult("rsa-2048", key.ExportPkcs8PrivateKeyPem(), key.ExportSubjectPublicKeyInfoPem());
            }
            case "rsa-4096":
            {
                using var key = RSA.Create(4096);
                return new VaultGenerateResult("rsa-4096", key.ExportPkcs8PrivateKeyPem(), key.ExportSubjectPublicKeyInfoPem());
            }
            default:
                throw new ArgumentException($"Unsupported generator kind '{req.Kind}'.");
        }
    }

    // ── Content inspection & structural validation ──────────────────────────

    public static VaultCertInspectionDto? InspectCertificate(string? content)
    {
        if (string.IsNullOrWhiteSpace(content) || !content.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal))
            return null;
        try
        {
            using var cert = X509Certificate2.CreateFromPem(content);
            var sans = new List<string>();
            foreach (var ext in cert.Extensions)
            {
                if (ext is not X509SubjectAlternativeNameExtension san) continue;
                sans.AddRange(san.EnumerateDnsNames());
                sans.AddRange(san.EnumerateIPAddresses().Select(ip => ip.ToString()));
            }
            return new VaultCertInspectionDto(
                true,
                cert.Subject,
                cert.Issuer,
                cert.NotBefore,
                cert.NotAfter,
                sans,
                cert.Thumbprint);
        }
        catch
        {
            return null;
        }
    }

    public static List<string> ExtractTemplateReferences(string? template)
    {
        if (string.IsNullOrWhiteSpace(template)) return new List<string>();
        var refs = new List<string>();
        foreach (Match m in TemplateRefRegex.Matches(template))
        {
            var name = m.Groups[1].Value.Trim();
            if (name.Length > 0 && !refs.Contains(name, StringComparer.OrdinalIgnoreCase))
                refs.Add(name);
        }
        return refs;
    }

    public static VaultContentValidationDto ValidateContent(
        VaultSecretKind kind,
        string content,
        IReadOnlySet<string>? knownSecretNames = null)
    {
        var errors = new List<string>();
        var warnings = new List<string>();
        var refs = ExtractTemplateReferences(content);
        var certInfo = InspectCertificate(content);

        if (string.IsNullOrEmpty(content))
            errors.Add("Secret value cannot be empty.");

        if (kind == VaultSecretKind.File && !string.IsNullOrWhiteSpace(content))
        {
            var trimmed = content.Trim();
            if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
            {
                try { using var _ = JsonDocument.Parse(trimmed); }
                catch (JsonException ex) { errors.Add($"Invalid JSON file secret: {ex.Message}"); }
            }
            else if (trimmed.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal))
            {
                if (certInfo is null)
                    errors.Add("PEM certificate block could not be parsed.");
                else if (certInfo.NotAfter.HasValue && certInfo.NotAfter.Value <= DateTimeOffset.UtcNow)
                    warnings.Add($"X.509 certificate expired on {certInfo.NotAfter.Value:yyyy-MM-dd}.");
            }
            else if (trimmed.Contains("-----BEGIN", StringComparison.Ordinal)
                     && !trimmed.Contains("-----END", StringComparison.Ordinal))
            {
                errors.Add("Incomplete PEM block: missing -----END header.");
            }
        }
        else if (kind == VaultSecretKind.KeyValue && !string.IsNullOrWhiteSpace(content))
        {
            var lines = content.Replace("\r\n", "\n").Split('\n');
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i].Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                var idx = line.IndexOf('=');
                if (idx <= 0)
                    errors.Add($"KeyValue line {i + 1} must be in KEY=VALUE format.");
            }
        }
        else if (kind == VaultSecretKind.Template)
        {
            if (refs.Count == 0)
                warnings.Add("Template contains no {{ vault \"SECRET_NAME\" }} placeholders.");
            else if (knownSecretNames is not null)
            {
                foreach (var r in refs)
                {
                    var keyOnly = r.Contains(':') ? r[(r.IndexOf(':') + 1)..] : r;
                    if (!knownSecretNames.Contains(r) && !knownSecretNames.Contains(keyOnly))
                        warnings.Add($"Referenced Vault secret '{r}' was not found yet.");
                }
            }
        }

        return new VaultContentValidationDto(errors.Count == 0, errors, warnings, refs, certInfo);
    }

    private byte[] RequireActiveKekLocked()
    {
        if (_activeKek is null) throw new VaultSealedException();
        return _activeKek;
    }

    private void SetActiveKekLocked(byte[] kek)
    {
        ClearActiveKekLocked();
        _activeKek = kek;
    }

    private void ClearActiveKekLocked()
    {
        if (_activeKek is not null)
        {
            CryptographicOperations.ZeroMemory(_activeKek);
            _activeKek = null;
        }
    }

    private static (string WrappedKekB64, string SaltB64, string VerifierB64) WrapKekWithPassphrase(
        byte[] kek, string passphrase, string kekId)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var derived = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase), salt, PassphraseIterations, HashAlgorithmName.SHA512, KeyBytes);
        try
        {
            var aad = Encoding.UTF8.GetBytes("ehdm:vault-kek:" + kekId);
            var wrapped = CryptoVault.EncryptBytesWithKey(derived, kek, aad);
            var verifier = HMACSHA256.HashData(derived, Encoding.UTF8.GetBytes("ehdm:vault-verifier:" + kekId));
            return (
                Convert.ToBase64String(wrapped),
                Convert.ToBase64String(salt),
                Convert.ToBase64String(verifier));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    private static byte[] UnwrapKekWithPassphrase(
        string wrappedKekB64, string saltB64, string verifierB64, string passphrase, string kekId)
    {
        var salt = Convert.FromBase64String(saltB64);
        var expectedVerifier = Convert.FromBase64String(verifierB64);
        var derived = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase), salt, PassphraseIterations, HashAlgorithmName.SHA512, KeyBytes);
        try
        {
            var actualVerifier = HMACSHA256.HashData(derived, Encoding.UTF8.GetBytes("ehdm:vault-verifier:" + kekId));
            if (!CryptographicOperations.FixedTimeEquals(expectedVerifier, actualVerifier))
                throw new CryptographicException("Invalid Vault passphrase.");
            var aad = Encoding.UTF8.GetBytes("ehdm:vault-kek:" + kekId);
            return CryptoVault.DecryptBytesWithKey(derived, Convert.FromBase64String(wrappedKekB64), aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    private static VaultKeyEnvelope CloneEnvelope(VaultKeyEnvelope e) => new()
    {
        Id = e.Id,
        KekId = e.KekId,
        Algorithm = e.Algorithm,
        SealedMode = e.SealedMode,
        WrappedKek = e.WrappedKek,
        PassphraseSalt = e.PassphraseSalt,
        PassphraseVerifier = e.PassphraseVerifier,
        CreatedAt = e.CreatedAt,
        RotatedAt = e.RotatedAt
    };
}
