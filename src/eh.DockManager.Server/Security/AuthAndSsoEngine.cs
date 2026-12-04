// File: src/eh.DockManager.Server/Security/AuthAndSsoEngine.cs
using System.Collections.Concurrent;
using System.Collections.Specialized;
using System.IO.Compression;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;
using Fido2NetLib;
using Fido2NetLib.Objects;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Http;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Schemas.Metadata;
using Microsoft.IdentityModel.Tokens;

namespace eh.DockManager.Server.Security;

/// <summary>Central claim keys persisted in the session cookie.</summary>
public static class EhClaims
{
    public const string UserId = "eh:uid";
    public const string Username = "eh:username";
    public const string Email = "eh:email";
    public const string Role = "eh:role";
    public const string Provider = "eh:provider";
    public const string Amr = "eh:amr";
    public const string SessionId = "eh:sid";
    public const string Name = ClaimTypes.Name;
    public const string RoleClaim = ClaimTypes.Role;
}

/// <summary>PBKDF2-HMAC-SHA512 password hashing with constant-time verification.</summary>
public static class PasswordHasher
{
    public const int Iterations = 600_000;
    private const int SaltSize = 32;
    private const int HashSize = 64;

    public static (string Hash, string Salt) Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password), salt, Iterations, HashAlgorithmName.SHA512, HashSize);
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
    }

    public static bool Verify(string password, string? hashBase64, string? saltBase64)
    {
        if (string.IsNullOrEmpty(hashBase64) || string.IsNullOrEmpty(saltBase64)) return false;
        try
        {
            var expected = Convert.FromBase64String(hashBase64);
            var salt = Convert.FromBase64String(saltBase64);
            var actual = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password), salt, Iterations, HashAlgorithmName.SHA512, expected.Length);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

/// <summary>RFC 4648 Base32 used by authenticator applications for TOTP secrets.</summary>
public static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string Encode(byte[] data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                sb.Append(Alphabet[(buffer >> (bitsLeft - 5)) & 31]);
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) sb.Append(Alphabet[(buffer << (5 - bitsLeft)) & 31]);
        return sb.ToString();
    }

    public static byte[] Decode(string input)
    {
        input = input.Trim().TrimEnd('=').Replace(" ", "").ToUpperInvariant();
        var output = new List<byte>(input.Length * 5 / 8);
        int buffer = 0, bitsLeft = 0;
        foreach (var c in input)
        {
            int value = Alphabet.IndexOf(c);
            if (value < 0) continue;
            buffer = (buffer << 5) | value;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                output.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }
        return output.ToArray();
    }
}

/// <summary>RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 second period) plus otpauth:// URIs.</summary>
public static class TotpService
{
    public const int Digits = 6;
    public const int PeriodSeconds = 30;

    public static string GenerateSecret(int byteLength = 20) => Base32.Encode(RandomNumberGenerator.GetBytes(byteLength));

    public static string ComputeCode(string base32Secret, DateTimeOffset at)
    {
        var key = Base32.Decode(base32Secret);
        long counter = at.ToUnixTimeSeconds() / PeriodSeconds;
        var counterBytes = BitConverter.GetBytes(counter);
        if (BitConverter.IsLittleEndian) Array.Reverse(counterBytes);
        using var hmac = new HMACSHA1(key);
        var hash = hmac.ComputeHash(counterBytes);
        int offset = hash[^1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                   | ((hash[offset + 1] & 0xFF) << 16)
                   | ((hash[offset + 2] & 0xFF) << 8)
                   | (hash[offset + 3] & 0xFF);
        int otp = binary % 1_000_000;
        return otp.ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
    }

    public static bool ValidateCode(string base32Secret, string? code, int window = 1)
        => ValidateCode(base32Secret, code, out _, window);

    public static bool ValidateCode(string base32Secret, string? code, out long matchedStep, int window = 1)
    {
        matchedStep = 0;
        if (string.IsNullOrWhiteSpace(code) || code.Length != Digits) return false;
        foreach (var c in code) if (!char.IsDigit(c)) return false;
        var now = DateTimeOffset.UtcNow;
        var currentStep = now.ToUnixTimeSeconds() / PeriodSeconds;
        var supplied = Encoding.ASCII.GetBytes(code);
        for (int i = -window; i <= window; i++)
        {
            var candidate = Encoding.ASCII.GetBytes(ComputeCode(base32Secret, now.AddSeconds(i * PeriodSeconds)));
            if (CryptographicOperations.FixedTimeEquals(candidate, supplied))
            {
                matchedStep = currentStep + i;
                return true;
            }
        }
        return false;
    }

    public static string BuildOtpAuthUri(string issuer, string account, string secret) =>
        "otpauth://totp/" + Uri.EscapeDataString(issuer) + ":" + Uri.EscapeDataString(account) +
        "?secret=" + secret +
        "&issuer=" + Uri.EscapeDataString(issuer) +
        "&algorithm=SHA1&digits=" + Digits + "&period=" + PeriodSeconds;

    public static string BuildQrSvg(string otpAuthUri) => QrCodeGenerator.ToSvg(otpAuthUri);
}

/// <summary>
/// SAML assertion replay protector. Combines a process-local <see cref="ConcurrentDictionary{TKey,TValue}"/>
/// with durable <c>INSERT OR IGNORE</c> rows in the <c>SamlSeenAssertions</c> table, implementing
/// <see cref="ITokenReplayCache"/> for the ITfoxtec validation pipeline.
/// </summary>
public sealed class SamlAssertionReplayProtector : ITokenReplayCache
{
    private readonly SqliteWalStore _store;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seen = new();
    private readonly ILogger<SamlAssertionReplayProtector> _log;

    public SamlAssertionReplayProtector(SqliteWalStore store, ILogger<SamlAssertionReplayProtector> log)
    {
        _store = store;
        _log = log;
    }

    public bool TryAdd(string key, DateTime expiresOn)
    {
        if (string.IsNullOrEmpty(key)) return false;
        var expiresOnOffset = new DateTimeOffset(DateTime.SpecifyKind(expiresOn, DateTimeKind.Utc));
        if (_seen.TryGetValue(key, out var existing) && existing > DateTimeOffset.UtcNow)
        {
            _log.LogWarning("Rejected replayed SAML token {Key}.", key);
            return false;
        }
        try
        {
            var inserted = _store.TryInsertSamlAssertionAsync(new SamlSeenAssertion
            {
                Id = key,
                Issuer = "replay-cache",
                NotOnOrAfter = expiresOnOffset
            }).GetAwaiter().GetResult();
            if (!inserted)
            {
                _seen[key] = expiresOnOffset;
                _log.LogWarning("Rejected replayed SAML token {Key} (durable store).", key);
                return false;
            }
            _seen[key] = expiresOnOffset;
            return true;
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Replay cache persistence failed for {Key}; failing closed.", key);
            return false;
        }
    }

    public bool TryFind(string key)
    {
        if (string.IsNullOrEmpty(key)) return false;
        if (_seen.TryGetValue(key, out var exp) && exp > DateTimeOffset.UtcNow) return true;
        try
        {
            if (_store.HasSamlAssertionAsync(key).GetAwaiter().GetResult())
            {
                _seen[key] = DateTimeOffset.UtcNow.AddMinutes(10);
                return true;
            }
            return false;
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Replay cache lookup failed for {Key}; failing closed.", key);
            return true;
        }
    }

    /// <summary>Explicitly records a ResponseId so a replayed top-level response is rejected.</summary>
    public bool RecordResponseId(string responseId, string issuer, DateTimeOffset notOnOrAfter)
    {
        if (string.IsNullOrWhiteSpace(responseId)) return false;
        var key = "resp:" + responseId;
        if (_seen.TryGetValue(key, out var existing) && existing > DateTimeOffset.UtcNow)
        {
            _log.LogWarning("Rejected replayed SAML response {ResponseId}.", responseId);
            return false;
        }
        try
        {
            var inserted = _store.TryInsertSamlAssertionAsync(new SamlSeenAssertion
            {
                Id = key,
                ResponseId = responseId,
                Issuer = issuer,
                NotOnOrAfter = notOnOrAfter
            }).GetAwaiter().GetResult();
            if (!inserted)
            {
                _seen[key] = notOnOrAfter;
                _log.LogWarning("Rejected replayed SAML response {ResponseId} (durable store).", responseId);
                return false;
            }
            _seen[key] = notOnOrAfter;
            return true;
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Replay cache persistence failed for SAML response {ResponseId}; failing closed.", responseId);
            return false;
        }
    }

    public void Prune() => _store.PruneSamlAssertionsAsync().GetAwaiter().GetResult();
}

/// <summary>Hardened SAML 2.0 Service Provider built on ITfoxtec.Identity.Saml2.</summary>
public sealed class SamlSpService
{
    private readonly SqliteWalStore _store;
    private readonly SamlAssertionReplayProtector _replay;
    private readonly IHttpClientFactory _http;
    private readonly CertificateManager _certs;
    private readonly CryptoVault _vault;
    private readonly ILogger<SamlSpService> _log;

    private Saml2Configuration? _configuration;
    private SamlSpConfig _spConfig = new();
    private DateTimeOffset _builtAt = DateTimeOffset.MinValue;

    public SamlSpService(SqliteWalStore store, SamlAssertionReplayProtector replay,
        IHttpClientFactory http, CertificateManager certs, CryptoVault vault, ILogger<SamlSpService> log)
    {
        _store = store;
        _replay = replay;
        _http = http;
        _certs = certs;
        _vault = vault;
        _log = log;
    }

    public SamlSpConfig Config => _spConfig;
    public bool IsEnabled => _spConfig.Enabled;

    public async Task ReloadAsync(CancellationToken ct = default)
    {
        _spConfig = await _store.GetConfigObjectAsync("saml.sp", new SamlSpConfig(), ct).ConfigureAwait(false);
        if (!_spConfig.Enabled)
        {
            _configuration = null;
            return;
        }

        var config = new Saml2Configuration
        {
            Issuer = _spConfig.EntityId,
            AllowedIssuer = _spConfig.IdpEntityId,
            SignatureAlgorithm = Saml2SecurityAlgorithms.RsaSha256Signature,
            // Sign AuthnRequests with the dedicated SP PFX. ITfoxtec only signs a redirect-bound
            // AuthnRequest when this flag is set (the metadata's AuthnRequestsSigned alone is not
            // enough), so without it the SP advertises signing but sends unsigned requests.
            SignAuthnRequest = true,
            CertificateValidationMode = System.ServiceModel.Security.X509CertificateValidationMode.ChainTrust,
            RevocationMode = X509RevocationMode.Online,
            DetectReplayedTokens = true,
            TokenReplayCache = _replay
        };

        if (!string.IsNullOrEmpty(_spConfig.IdpSsoUrl))
            config.SingleSignOnDestination = new Uri(_spConfig.IdpSsoUrl);

        var signing = LoadOrCreateSpSigningCertificate();
        if (signing is not null)
        {
            config.SigningCertificate = signing;
            // ITfoxtec only signs an AuthnRequest when both SigningCertificate and
            // SignAuthnRequest are set (see Saml2RedirectBinding). The dedicated SP PFX is
            // always available, so SP-initiated login is signed by default.
            config.SignAuthnRequest = true;
        }

        // Resolve IdP metadata (cards, SSO URL, validation certificates).
        try
        {
            string? metadataXml = _spConfig.IdpMetadataXml;
            if (string.IsNullOrWhiteSpace(metadataXml) && !string.IsNullOrWhiteSpace(_spConfig.IdpMetadataUrl))
                metadataXml = await _http.CreateClient("saml").GetStringAsync(_spConfig.IdpMetadataUrl, ct)
                    .ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(metadataXml))
            {
                GuardXml(metadataXml);
                var entity = new EntityDescriptor().ReadIdPSsoDescriptor(metadataXml);
                config.AllowedIssuer ??= entity.EntityId ?? _spConfig.IdpEntityId;
                var idp = entity.IdPSsoDescriptor;
                if (idp is not null)
                {
                    var sso = idp.SingleSignOnServices?.FirstOrDefault();
                    if (sso?.Location is not null && string.IsNullOrEmpty(_spConfig.IdpSsoUrl))
                        config.SingleSignOnDestination = sso.Location;
                    foreach (var cert in idp.SigningCertificates ?? Enumerable.Empty<X509Certificate2>())
                        config.SignatureValidationCertificates.Add(cert);
                }
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Failed to resolve SAML IdP metadata; SP login may fail until corrected.");
        }

        _configuration = config;
        _builtAt = DateTimeOffset.UtcNow;
        _log.LogInformation("SAML SP configuration loaded (IdP SSO: {Sso}).", config.SingleSignOnDestination);
    }

    /// <summary>
    /// Signing certificate for SP AuthnRequests. An operator-supplied PFX
    /// (<see cref="SamlSpConfig.SpSigningCertPfxBase64"/>) wins; otherwise a dedicated, persisted
    /// <c>sp-signing.pfx</c> is generated and reused. It is deliberately separate from the TLS
    /// certificate (and from the SAML IdP's <c>idp-signing.pfx</c>), so rotating TLS never breaks
    /// SAML signing and vice versa.
    /// </summary>
    private X509Certificate2? LoadOrCreateSpSigningCertificate()
    {
        if (!string.IsNullOrEmpty(_spConfig.SpSigningCertPfxBase64))
        {
            try
            {
                var pfxBase64 = _vault.UnprotectSecret(_spConfig.SpSigningCertPfxBase64) ?? _spConfig.SpSigningCertPfxBase64;
                var pfxPassword = _vault.UnprotectSecret(_spConfig.SpSigningCertPassword) ?? _spConfig.SpSigningCertPassword;
                var bytes = Convert.FromBase64String(pfxBase64);
                return X509CertificateLoader.LoadPkcs12(bytes, pfxPassword,
                    X509KeyStorageFlags.Exportable);
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Invalid SP signing certificate; falling back to the dedicated SP PFX.");
            }
        }

        var path = Path.Combine(EhConstants.CertsDir, "sp-signing.pfx");
        const string legacyPassword = "eh-dockmanager-sp";
        var password = _vault.DeriveSubkeyHex("saml-sp");
        if (File.Exists(path))
        {
            try
            {
                X509Certificate2 existing;
                try { existing = X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.Exportable); }
                catch { existing = X509CertificateLoader.LoadPkcs12FromFile(path, legacyPassword, X509KeyStorageFlags.Exportable); }
                if (existing.NotAfter > DateTimeOffset.UtcNow.AddDays(7)) return existing;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Reloading the SAML SP signing certificate.");
            }
        }

        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=eh.DockManager SAML SP, O=eh.DockManager", rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var now = DateTimeOffset.UtcNow.AddDays(-1);
        using var self = req.CreateSelfSigned(now, now.AddYears(5));
        var exported = self.Export(X509ContentType.Pfx, password);
        CryptoVault.WriteRestrictedBytes(path, exported);
        _log.LogInformation("Issued dedicated SAML SP signing certificate at {Path} (expires {Expiry:u}).",
            path, self.NotAfter);
        return X509CertificateLoader.LoadPkcs12(exported, password,
            X509KeyStorageFlags.Exportable);
    }

    public Saml2Configuration GetLiveConfiguration()
    {
        if (_configuration is null) throw new InvalidOperationException("SAML SP is not configured or enabled.");
        return _configuration;
    }

    public string BuildMetadataXml()
    {
        var config = GetLiveConfiguration();
        var acsUrl = new Uri(new Uri(config.Issuer), "/api/auth/saml2/acs");
        var sp = new SPSsoDescriptor
        {
            AuthnRequestsSigned = config.SigningCertificate is not null,
            WantAssertionsSigned = _spConfig.WantAssertionsSigned,
            AssertionConsumerServices = new List<AssertionConsumerService>
            {
                new() { Binding = ProtocolBindings.HttpPost, Location = acsUrl, Index = 0, IsDefault = true }
            }
        };
        if (config.SigningCertificate is not null)
            sp.SigningCertificates = new List<X509Certificate2> { config.SigningCertificate };

        var entity = new EntityDescriptor(config)
        {
            SPSsoDescriptor = sp
        };
        return new Saml2Metadata(entity).CreateMetadata().ToXml();
    }

    /// <summary>Builds a redirect-bound AuthnRequest and returns the redirect URL plus request id.</summary>
    public (string Url, string RequestId) BuildLoginRedirect(string returnUrl, string acsUrl)
    {
        var config = GetLiveConfiguration();
        var request = new Saml2AuthnRequest(config)
        {
            AssertionConsumerServiceUrl = new Uri(acsUrl),
            ForceAuthn = false,
            NameIdPolicy = new NameIdPolicy { AllowCreate = true },
            Destination = config.SingleSignOnDestination
        };

        var binding = new Saml2RedirectBinding();
        binding.SetRelayStateQuery(new Dictionary<string, string>
        {
            ["returnUrl"] = string.IsNullOrEmpty(returnUrl) ? "/" : returnUrl,
            ["reqId"] = request.IdAsString
        });
        binding.Bind(request);
        return (binding.RedirectLocation.ToString(), request.IdAsString);
    }

    /// <summary>
    /// Hardened ACS handler. Enforces bounded decoding, XXE/XML-bomb validation, mandatory
    /// <c>InResponseTo</c> state binding, and durable response/assertion replay rejection.
    /// </summary>
    public SamlAssertionResult HandleAcs(bool isPost, NameValueCollection query, NameValueCollection form,
        string rawQueryString, string? expectedInResponseTo = null)
    {
        if (string.IsNullOrWhiteSpace(expectedInResponseTo))
            throw new InvalidOperationException("Missing or expired SAML login state cookie.");

        var encoded = isPost ? form["SAMLResponse"] : query["SAMLResponse"];
        if (string.IsNullOrEmpty(encoded))
            throw new InvalidOperationException("Missing SAMLResponse payload.");

        var xml = isPost ? DecodePost(encoded) : DecodeRedirect(encoded);
        GuardXml(xml);

        var httpRequest = new ITfoxtec.Identity.Saml2.Http.HttpRequest
        {
            Method = isPost ? "POST" : "GET",
            Query = query,
            Form = form,
            QueryString = rawQueryString
        };

        Saml2Binding binding = isPost ? new Saml2PostBinding() : new Saml2RedirectBinding();
        var response = new Saml2AuthnResponse(GetLiveConfiguration());
        binding.Unbind(httpRequest, response);

        if (response.Status != Saml2StatusCodes.Success)
            throw new InvalidOperationException($"SAML authentication failed with status {response.Status}.");

        if (!string.Equals(response.InResponseToAsString, expectedInResponseTo, StringComparison.Ordinal))
            throw new InvalidOperationException("SAML InResponseTo does not match the initiated login request.");

        var identity = response.ClaimsIdentity;
        var nameId = identity.Get(ClaimTypes.NameIdentifier)
                     ?? identity.Get("http://schemas.itfoxtec.com/ws/2014/02/identity/claims/saml2sessionnameid")
                     ?? identity.Get(ClaimTypes.Name);
        var sessionIndex = identity.Get("http://schemas.itfoxtec.com/ws/2014/02/identity/claims/saml2sessionindex");

        var responseId = response.IdAsString;
        var inResponseTo = response.InResponseToAsString;
        var notOnOrAfter = DateTimeOffset.UtcNow.AddMinutes(10);
        var issuer = GetLiveConfiguration().Issuer ?? "sp";
        if (!string.IsNullOrEmpty(responseId) && !_replay.RecordResponseId(responseId, issuer, notOnOrAfter))
            throw new InvalidOperationException("Replayed SAML response detected.");
        if (!string.IsNullOrEmpty(inResponseTo) && !_replay.RecordResponseId("irt:" + inResponseTo, issuer, notOnOrAfter))
            throw new InvalidOperationException("Replayed SAML request state detected.");

        return new SamlAssertionResult(identity, nameId, sessionIndex, responseId);
    }

    private const int MaxDecodedXmlBytes = 524_288;

    internal static string DecodePost(string value)
    {
        if (value.Length > (MaxDecodedXmlBytes * 4 / 3) + 16)
            throw new InvalidOperationException("SAML payload exceeds maximum allowed size.");
        var bytes = Convert.FromBase64String(value);
        if (bytes.Length > MaxDecodedXmlBytes)
            throw new InvalidOperationException("SAML XML exceeds maximum allowed size.");
        return Encoding.UTF8.GetString(bytes);
    }

    internal static string DecodeRedirect(string value)
    {
        var unescaped = Uri.UnescapeDataString(value);
        if (unescaped.Length > (MaxDecodedXmlBytes * 4 / 3) + 16)
            throw new InvalidOperationException("SAML redirect payload exceeds maximum allowed size.");
        var raw = Convert.FromBase64String(unescaped);
        using var input = new MemoryStream(raw);
        using var deflate = new DeflateStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        int total = 0;
        while (true)
        {
            var read = deflate.Read(buffer, 0, buffer.Length);
            if (read <= 0) break;
            total += read;
            if (total > MaxDecodedXmlBytes)
                throw new InvalidOperationException("Decompressed SAML payload exceeds maximum allowed size.");
            output.Write(buffer, 0, read);
        }
        return Encoding.UTF8.GetString(output.GetBuffer(), 0, (int)output.Length);
    }

    /// <summary>Rejects DTDs, external entity resolution, and oversized documents before unbinding.</summary>
    internal static void GuardXml(string xml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxDecodedXmlBytes,
            MaxCharactersFromEntities = 0,
            IgnoreComments = true,
            ConformanceLevel = ConformanceLevel.Document
        };
        using var stringReader = new StringReader(xml);
        using var reader = XmlReader.Create(stringReader, settings);
        while (reader.Read()) { }
    }
}

public sealed record SamlAssertionResult(ClaimsIdentity Identity, string? NameId, string? SessionIndex, string? ResponseId);

/// <summary>Minimal-but-correct SAML 2.0 Identity Provider that lets self-hosted apps trust this server.</summary>
public sealed class SamlIdpService
{
    private readonly SqliteWalStore _store;
    private readonly CertificateManager _certs;
    private readonly CryptoVault _vault;
    private readonly ILogger<SamlIdpService> _log;
    private SamlIdpConfig _config = new();
    private X509Certificate2? _signingCertificate;

    public SamlIdpService(SqliteWalStore store, CertificateManager certs, CryptoVault vault, ILogger<SamlIdpService> log)
    {
        _store = store;
        _certs = certs;
        _vault = vault;
        _log = log;
    }

    public SamlIdpConfig Config => _config;

    public async Task ReloadAsync(CancellationToken ct = default)
    {
        _config = await _store.GetConfigObjectAsync("saml.idp", new SamlIdpConfig(), ct).ConfigureAwait(false);
        _signingCertificate = LoadOrCreateSigningCertificate();
    }

    private X509Certificate2 LoadOrCreateSigningCertificate()
    {
        var path = Path.Combine(EhConstants.CertsDir, "idp-signing.pfx");
        const string legacyPassword = "eh-dockmanager-idp";
        var password = _vault.DeriveSubkeyHex("saml-idp");
        if (File.Exists(path))
        {
            try
            {
                X509Certificate2 existing;
                try { existing = X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.Exportable); }
                catch { existing = X509CertificateLoader.LoadPkcs12FromFile(path, legacyPassword, X509KeyStorageFlags.Exportable); }
                if (existing.NotAfter > DateTimeOffset.UtcNow.AddDays(7)) return existing;
            }
            catch (Exception ex) { _log.LogWarning(ex, "Reloading SAML IdP signing certificate."); }
        }

        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=eh.DockManager SAML IdP, O=eh.DockManager", rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        var now = DateTimeOffset.UtcNow.AddDays(-1);
        using var self = req.CreateSelfSigned(now, now.AddYears(5));
        var exported = self.Export(X509ContentType.Pfx, password);
        CryptoVault.WriteRestrictedBytes(path, exported);
        return X509CertificateLoader.LoadPkcs12(exported, password,
            X509KeyStorageFlags.Exportable);
    }

    /// <summary>Parses a SAML AuthnRequest (POST or Redirect binding) safely after XXE/size checks.</summary>
    public static (string? RequestId, string? Issuer, string? AcsUrl) ParseAuthnRequest(string? encoded, bool isPost)
    {
        if (string.IsNullOrWhiteSpace(encoded)) return (null, null, null);
        var xml = isPost ? SamlSpService.DecodePost(encoded) : SamlSpService.DecodeRedirect(encoded);
        SamlSpService.GuardXml(xml);
        var doc = XDocument.Parse(xml, LoadOptions.None);
        var root = doc.Root;
        if (root is null || !string.Equals(root.Name.LocalName, "AuthnRequest", StringComparison.Ordinal))
            throw new InvalidOperationException("Invalid SAML AuthnRequest.");
        var requestId = root.Attribute("ID")?.Value;
        var acsUrl = root.Attribute("AssertionConsumerServiceURL")?.Value;
        var issuer = root.Elements().FirstOrDefault(e => e.Name.LocalName == "Issuer")?.Value?.Trim();
        return (requestId, issuer, acsUrl);
    }

    /// <summary>Validates that the requested ACS URL belongs to an explicitly registered HTTPS SP.</summary>
    public SamlAllowedSp? ValidateSpTarget(string? acsUrl, string? requestedEntityId)
    {
        if (string.IsNullOrWhiteSpace(acsUrl) || !UrlSecurity.IsSafeHttpUrl(acsUrl, requireHttps: true))
            return null;
        var trimmedAcs = acsUrl.Trim();
        foreach (var sp in _config.AllowedSps ?? Enumerable.Empty<SamlAllowedSp>())
        {
            if (string.IsNullOrWhiteSpace(sp.AcsUrl) || string.IsNullOrWhiteSpace(sp.EntityId)) continue;
            if (!string.Equals(sp.AcsUrl.Trim(), trimmedAcs, StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.IsNullOrWhiteSpace(requestedEntityId)
                && !string.Equals(sp.EntityId.Trim(), requestedEntityId.Trim(), StringComparison.Ordinal))
                continue;
            return sp;
        }
        return null;
    }

    public string GetMetadataXml()
    {
        var certB64 = Convert.ToBase64String(_signingCertificate?.RawData ?? Array.Empty<byte>());
        var sso = _config.SsoUrl;
        var xml =
            "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" " +
            "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" " +
            $"entityID=\"{XmlEscape(_config.EntityId)}\">" +
            "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">" +
            "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" + certB64 +
            "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
            "<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>" +
            "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" " +
            $"Location=\"{XmlEscape(sso)}\"/>" +
            "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" " +
            $"Location=\"{XmlEscape(sso)}\"/>" +
            "</md:IDPSSODescriptor>" +
            "</md:EntityDescriptor>";
        return xml;
    }

    /// <summary>Builds and signs a SAMLResponse for the given user; returns base64 for the POST binding.</summary>
    public string BuildSignedResponse(string acsUrl, string audience, string? inResponseTo,
        string subjectNameId, IDictionary<string, string> attributes)
    {
        if (_signingCertificate is null) throw new InvalidOperationException("SAML IdP signing certificate unavailable.");
        if (!UrlSecurity.IsSafeHttpUrl(acsUrl, requireHttps: true))
            throw new InvalidOperationException("SAML IdP ACS URL must be a registered HTTPS endpoint.");
        if (string.IsNullOrWhiteSpace(audience))
            throw new InvalidOperationException("SAML IdP assertion requires an AudienceRestriction.");
        var now = DateTimeOffset.UtcNow;
        var notOnOrAfter = now.AddMinutes(_config.AssertionLifetimeMinutes);
        var responseId = "_" + Guid.NewGuid().ToString("N");
        var assertionId = "_" + Guid.NewGuid().ToString("N");

        XNamespace samlp = "urn:oasis:names:tc:SAML:2.0:protocol";
        XNamespace saml = "urn:oasis:names:tc:SAML:2.0:assertion";

        var attributeElements = attributes.Select(kv =>
            new XElement(saml + "Attribute",
                new XAttribute("Name", kv.Key),
                new XElement(saml + "AttributeValue", kv.Value))).ToArray();

        var assertion = new XElement(saml + "Assertion",
            new XAttribute("ID", assertionId),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", now.ToString("O")),
            new XElement(saml + "Issuer", _config.EntityId),
            new XElement(saml + "Subject",
                new XElement(saml + "NameID",
                    new XAttribute("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"),
                    subjectNameId),
                new XElement(saml + "SubjectConfirmation",
                    new XAttribute("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer"),
                    new XElement(saml + "SubjectConfirmationData",
                        new XAttribute("NotOnOrAfter", notOnOrAfter.ToString("O")),
                        new XAttribute("Recipient", acsUrl),
                        string.IsNullOrWhiteSpace(inResponseTo) ? null : new XAttribute("InResponseTo", inResponseTo)))),
            new XElement(saml + "Conditions",
                new XAttribute("NotBefore", now.AddMinutes(-1).ToString("O")),
                new XAttribute("NotOnOrAfter", notOnOrAfter.ToString("O")),
                new XElement(saml + "AudienceRestriction",
                    new XElement(saml + "Audience", audience))),
            new XElement(saml + "AuthnStatement",
                new XAttribute("AuthnInstant", now.ToString("O")),
                new XAttribute("SessionIndex", "_" + Guid.NewGuid().ToString("N")),
                new XElement(saml + "AuthnContext",
                    new XElement(saml + "AuthnContextClassRef",
                        "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"))),
            new XElement(saml + "AttributeStatement", attributeElements));

        var response = new XElement(samlp + "Response",
            new XAttribute("ID", responseId),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", now.ToString("O")),
            new XAttribute("Destination", acsUrl),
            inResponseTo is null ? null : new XAttribute("InResponseTo", inResponseTo),
            new XElement(saml + "Issuer", _config.EntityId),
            new XElement(samlp + "Status", new XElement(samlp + "StatusCode",
                new XAttribute("Value", "urn:oasis:names:tc:SAML:2.0:status:Success"))),
            assertion);

        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(response.ToString(SaveOptions.DisableFormatting));

        var signed = SignAssertion(doc, assertionId);
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(signed.OuterXml));
    }

    private XmlDocument SignAssertion(XmlDocument doc, string assertionId)
    {
        var assertionNode = doc.GetElementsByTagName("Assertion", "urn:oasis:names:tc:SAML:2.0:assertion")
            .Cast<XmlElement>().FirstOrDefault(e => e.GetAttribute("ID") == assertionId)
            ?? throw new InvalidOperationException("Unable to locate assertion for signing.");

        var signedXml = new SignedXmlWithId(doc)
        {
            SigningKey = _signingCertificate!.GetRSAPrivateKey()
        };
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        var reference = new Reference("#" + assertionId)
        {
            DigestMethod = SignedXml.XmlDsigSHA256Url
        };
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signedXml.AddReference(reference);
        var keyInfo = new KeyInfo();
        keyInfo.AddClause(new KeyInfoX509Data(_signingCertificate));
        signedXml.KeyInfo = keyInfo;
        signedXml.ComputeSignature();
        var signature = signedXml.GetXml();
        assertionNode.ParentNode!.InsertAfter(doc.ImportNode(signature, true), assertionNode);
        return doc;
    }

    private static string XmlEscape(string value) => System.Security.SecurityElement.Escape(value) ?? string.Empty;

    /// <summary>SignedXml subclass that resolves ID attributes so references like #assertionId work.</summary>
    private sealed class SignedXmlWithId : SignedXml
    {
        public SignedXmlWithId(XmlDocument document) : base(document) { }

        public override XmlElement? GetIdElement(XmlDocument? document, string idValue)
            => base.GetIdElement(document, idValue)
               ?? document?.GetElementsByTagName("*").Cast<XmlElement>()
                   .FirstOrDefault(e => e.GetAttribute("ID") == idValue);
    }
}

/// <summary>Registers/looks up users from external identity providers under the strict pending policy.</summary>
public sealed class ExternalIdentityService
{
    private readonly SqliteWalStore _store;
    private readonly ILogger<ExternalIdentityService> _log;

    public ExternalIdentityService(SqliteWalStore store, ILogger<ExternalIdentityService> log)
    {
        _store = store;
        _log = log;
    }

    /// <summary>
    /// Returns the local user for the given external identity, creating a <see cref="UserRole.Pending"/>
    /// account when it is unknown. Never auto-links an external identity into a Local Admin account,
    /// and requires a verified email before linking across providers.
    /// </summary>
    public async Task<(User User, bool IsNew)> ResolveAsync(IdentityProvider provider, string email,
        string? displayName, string? subject = null, bool emailVerified = false, CancellationToken ct = default)
    {
        var normalized = email.Trim().ToLowerInvariant();
        var user = await _store.GetUserByEmailAsync(normalized, ct).ConfigureAwait(false);
        if (user is not null)
        {
            if (user.Provider == IdentityProvider.Local)
            {
                if (user.Role == UserRole.Admin)
                {
                    _log.LogWarning("Blocked automatic {Provider} linking to local Admin account {Email}.", provider, normalized);
                    throw new InvalidOperationException("External login cannot automatically link to a local administrator account.");
                }
                if (!emailVerified)
                {
                    _log.LogWarning("Blocked unverified {Provider} login linking to local account {Email}.", provider, normalized);
                    throw new InvalidOperationException("Identity provider did not verify this email address.");
                }
                user.LastLoginAt = DateTimeOffset.UtcNow;
                await _store.UpsertUserAsync(user, ct).ConfigureAwait(false);
            }
            else if (user.Provider != provider && !emailVerified)
            {
                throw new InvalidOperationException("Identity provider did not verify this email address.");
            }
            return (user, false);
        }

        var created = new User
        {
            Username = normalized,
            Email = normalized,
            DisplayName = displayName,
            Provider = provider,
            Role = UserRole.Pending,
            Approved = false,
            CreatedAt = DateTimeOffset.UtcNow
        };
        await _store.UpsertUserAsync(created, ct).ConfigureAwait(false);
        await _store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.System,
            Action = "user.pending",
            Target = normalized,
            Detail = $"New {provider} identity awaiting approval.",
            Timestamp = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);
        _log.LogInformation("Created pending {Provider} user for {Email}.", provider, normalized);
        return (created, true);
    }
}

/// <summary>Persisted WebAuthn / passkey ceremonies backed by Fido2.AspNet.</summary>
public sealed class PasskeyService
{
    private readonly Fido2 _fido2;
    private readonly SqliteWalStore _store;
    private readonly ILogger<PasskeyService> _log;
    private readonly ConcurrentDictionary<string, Ceremony> _ceremonies = new();

    private sealed record Ceremony(string OptionsJson, long? UserId, DateTimeOffset Expires);

    public PasskeyService(SqliteWalStore store, IConfiguration configuration,
        Portal.PortalProxyConfigurator portal, ILogger<PasskeyService> log)
    {
        _store = store;
        _log = log;
        // Follow the *configured* portal domain (persisted value wins over the environment
        // variable) so the WebAuthn RP ID matches the host the browser actually visits.
        var domain = string.IsNullOrWhiteSpace(portal.PortalDomain)
            ? EhConstants.DefaultPortalDomain
            : portal.PortalDomain;
        var origins = (configuration["EHDM_ORIGINS"] ?? $"https://{domain}")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        _fido2 = new Fido2(new Fido2Configuration
        {
            ServerDomain = domain,
            ServerName = "eh.DockManager",
            ServerIcon = $"https://{domain}/favicon.ico",
            Origins = origins.ToHashSet(StringComparer.OrdinalIgnoreCase),
            TimestampDriftTolerance = 300,
            ChallengeSize = 32
        });
    }

    public (string FlowId, string OptionsJson) BeginRegistration(User user)
    {
        var existing = _store.GetPasskeysAsync(user.Id).GetAwaiter().GetResult();
        var options = _fido2.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User
            {
                Id = Encoding.UTF8.GetBytes(user.Id.ToString()),
                Name = user.Username,
                DisplayName = user.DisplayName ?? user.Username
            },
            ExcludeCredentials = existing
                .Select(p => new PublicKeyCredentialDescriptor(PublicKeyCredentialType.PublicKey, p.CredentialId))
                .ToList(),
            AuthenticatorSelection = new AuthenticatorSelection
            {
                UserVerification = UserVerificationRequirement.Preferred,
                ResidentKey = ResidentKeyRequirement.Preferred
            },
            AttestationPreference = AttestationConveyancePreference.None,
            PubKeyCredParams = DefaultPubKeyCredParams()
        });

        return StoreCeremony(options.ToJson(), user.Id, options);
    }

    public async Task<Passkey> CompleteRegistrationAsync(string flowId, string attestationJson,
        string passkeyName, long expectedUserId, CancellationToken ct = default)
    {
        var ceremony = TakeCeremony(flowId, out var userId);
        if (userId is null || userId.Value != expectedUserId)
            throw new InvalidOperationException("Unknown passkey registration ceremony.");
        var options = CredentialCreateOptions.FromJson(ceremony.OptionsJson);
        var raw = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(attestationJson,
            Fido2Json.Options) ?? throw new InvalidOperationException("Invalid attestation payload.");

        var result = await _fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
        {
            AttestationResponse = raw,
            OriginalOptions = options,
            IsCredentialIdUniqueToUserCallback = async (p, token) =>
                await _store.GetPasskeyByCredentialIdAsync(p.CredentialId, token).ConfigureAwait(false) is null
        }, ct).ConfigureAwait(false);

        var passkey = new Passkey
        {
            UserId = userId.Value,
            Name = string.IsNullOrWhiteSpace(passkeyName) ? "Passkey" : passkeyName,
            CredentialId = result.Id,
            PublicKey = result.PublicKey,
            SignCount = result.SignCount,
            AaGuid = result.AaGuid,
            Transports = (result.Transports ?? Array.Empty<AuthenticatorTransport>()).Select(t => (uint)t).ToArray(),
            BackupEligible = result.IsBackupEligible,
            BackupState = result.IsBackedUp,
            UserVerified = false,
            CreatedAt = DateTimeOffset.UtcNow
        };
        await _store.AddPasskeyAsync(passkey, ct).ConfigureAwait(false);
        return passkey;
    }

    public (string FlowId, string OptionsJson) BeginLogin(User? user)
    {
        IReadOnlyList<PublicKeyCredentialDescriptor> allowed = Array.Empty<PublicKeyCredentialDescriptor>();
        if (user is not null)
        {
            var keys = _store.GetPasskeysAsync(user.Id).GetAwaiter().GetResult();
            allowed = keys
                .Select(p => new PublicKeyCredentialDescriptor(PublicKeyCredentialType.PublicKey, p.CredentialId))
                .ToList();
        }

        var options = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = allowed,
            UserVerification = UserVerificationRequirement.Preferred
        });
        return StoreCeremony(options.ToJson(), user?.Id, options);
    }

    public async Task<(User User, Passkey Passkey)> CompleteLoginAsync(string flowId, string assertionJson,
        CancellationToken ct = default)
    {
        var ceremony = TakeCeremony(flowId, out _);
        var options = AssertionOptions.FromJson(ceremony.OptionsJson);
        var raw = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(assertionJson, Fido2Json.Options)
                  ?? throw new InvalidOperationException("Invalid assertion payload.");

        var stored = await _store.GetPasskeyByCredentialIdAsync(raw.RawId, ct).ConfigureAwait(false)
                     ?? throw new InvalidOperationException("Unknown credential.");

        var result = await _fido2.MakeAssertionAsync(new MakeAssertionParams
        {
            AssertionResponse = raw,
            OriginalOptions = options,
            StoredPublicKey = stored.PublicKey,
            StoredSignatureCounter = (uint)stored.SignCount,
            IsUserHandleOwnerOfCredentialIdCallback = (p, token) =>
                Task.FromResult(
                    p.CredentialId.SequenceEqual(stored.CredentialId)
                    && (p.UserHandle is null || p.UserHandle.Length == 0
                        || string.Equals(Encoding.UTF8.GetString(p.UserHandle), stored.UserId.ToString(), StringComparison.Ordinal)))
        }, ct).ConfigureAwait(false);

        stored.SignCount = result.SignCount;
        stored.BackupState = result.IsBackedUp;
        stored.LastUsedAt = DateTimeOffset.UtcNow;
        await _store.UpdatePasskeyCounterAsync(stored.Id, result.SignCount, result.IsBackedUp, ct).ConfigureAwait(false);

        var user = await _store.GetUserByIdAsync(stored.UserId, ct).ConfigureAwait(false)
                   ?? throw new InvalidOperationException("Passkey owner no longer exists.");
        return (user, stored);
    }

    private (string FlowId, string OptionsJson) StoreCeremony(string optionsJson, long? userId, object options)
    {
        var flowId = Guid.NewGuid().ToString("N");
        _ceremonies[flowId] = new Ceremony(optionsJson, userId, DateTimeOffset.UtcNow.AddMinutes(5));
        PruneCeremonies();
        return (flowId, optionsJson);
    }

    private Ceremony TakeCeremony(string flowId, out long? userId)
    {
        if (!_ceremonies.TryRemove(flowId, out var ceremony) || ceremony.Expires < DateTimeOffset.UtcNow)
            throw new InvalidOperationException("Passkey ceremony expired or unknown.");
        userId = ceremony.UserId;
        return ceremony;
    }

    private void PruneCeremonies()
    {
        var cutoff = DateTimeOffset.UtcNow;
        foreach (var kv in _ceremonies)
            if (kv.Value.Expires < cutoff) _ceremonies.TryRemove(kv.Key, out _);
    }

    private static List<PubKeyCredParam> DefaultPubKeyCredParams() =>
        new()
        {
            new PubKeyCredParam(COSE.Algorithm.ES256, PublicKeyCredentialType.PublicKey),
            new PubKeyCredParam(COSE.Algorithm.RS256, PublicKeyCredentialType.PublicKey),
            new PubKeyCredParam(COSE.Algorithm.EdDSA, PublicKeyCredentialType.PublicKey)
        };
}

/// <summary>Shared JSON options for deserializing Fido2 wire payloads.</summary>
internal static class Fido2Json
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true
    };
}

/// <summary>High-level orchestration: local login, session claims, TOTP step-up, and user approval.</summary>
public sealed class AuthService
{
    private readonly SqliteWalStore _store;
    private readonly CryptoVault _vault;
    private readonly ILogger<AuthService> _log;
    private readonly ConcurrentDictionary<long, (string Secret, DateTimeOffset Expires)> _pendingTotp = new();
    private readonly ConcurrentDictionary<long, long> _lastTotpStep = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _stepUpUntil = new();

    /// <summary>Validity window for a TOTP step-up confirmation so bulk destructive actions succeed cleanly.</summary>
    public static readonly TimeSpan StepUpWindow = TimeSpan.FromMinutes(2);

    public enum StepUpOutcome { Allowed, Required, InvalidCode }

    public AuthService(SqliteWalStore store, CryptoVault vault, ILogger<AuthService> log)
    {
        _store = store;
        _vault = vault;
        _log = log;
    }

    /// <summary>Stages a new TOTP secret in memory without disabling an active 2FA configuration.</summary>
    public void StageTotpSetup(long userId, string secret)
    {
        _pendingTotp[userId] = (secret, DateTimeOffset.UtcNow.AddMinutes(5));
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _pendingTotp)
            if (kv.Value.Expires < now) _pendingTotp.TryRemove(kv.Key, out _);
    }

    public string? GetStagedTotpSecret(long userId)
        => _pendingTotp.TryGetValue(userId, out var entry) && entry.Expires >= DateTimeOffset.UtcNow
            ? entry.Secret
            : null;

    public void ClearStagedTotp(long userId) => _pendingTotp.TryRemove(userId, out _);

    public void ClearStepUp(long userId) => _stepUpUntil.TryRemove(userId, out _);

    public DateTimeOffset? GetStepUpExpiry(long userId)
        => _stepUpUntil.TryGetValue(userId, out var until) && until > DateTimeOffset.UtcNow ? until : null;

    /// <summary>
    /// Verifies a fresh TOTP code for explicit step-up confirmation (<c>POST /api/auth/totp/step-up</c>).
    /// Users without TOTP enabled are allowed without a code.
    /// </summary>
    public async Task<(StepUpOutcome Outcome, DateTimeOffset? ExpiresAt)> VerifyStepUpAsync(
        long userId, string? totpCode, CancellationToken ct = default)
    {
        var user = await _store.GetUserByIdAsync(userId, ct).ConfigureAwait(false);
        if (user is null) return (StepUpOutcome.InvalidCode, null);
        if (!user.TotpEnabled) return (StepUpOutcome.Allowed, null);
        if (string.IsNullOrWhiteSpace(totpCode)) return (StepUpOutcome.Required, null);
        if (!ValidateTotpWithReplayGuard(user.Id, user.TotpSecret, totpCode.Trim()))
            return (StepUpOutcome.InvalidCode, null);
        var expires = DateTimeOffset.UtcNow.Add(StepUpWindow);
        _stepUpUntil[user.Id] = expires;
        return (StepUpOutcome.Allowed, expires);
    }

    /// <summary>
    /// Enforces TOTP step-up confirmation on destructive WebUI/REST actions. When the user does not have
    /// TOTP enabled, passes immediately. Otherwise requires either a valid fresh <c>X-EHDM-Totp</c> code
    /// (which also opens a short <see cref="StepUpWindow"/> for follow-up bulk items) or an active window.
    /// </summary>
    public async Task<(StepUpOutcome Outcome, bool VerifiedNow)> RequireStepUpAsync(
        long userId, string? suppliedTotpCode, CancellationToken ct = default)
    {
        var user = await _store.GetUserByIdAsync(userId, ct).ConfigureAwait(false);
        if (user is null) return (StepUpOutcome.InvalidCode, false);
        if (!user.TotpEnabled) return (StepUpOutcome.Allowed, false);

        if (!string.IsNullOrWhiteSpace(suppliedTotpCode))
        {
            if (!ValidateTotpWithReplayGuard(user.Id, user.TotpSecret, suppliedTotpCode.Trim()))
                return (StepUpOutcome.InvalidCode, false);
            _stepUpUntil[user.Id] = DateTimeOffset.UtcNow.Add(StepUpWindow);
            return (StepUpOutcome.Allowed, true);
        }

        if (_stepUpUntil.TryGetValue(user.Id, out var until) && until > DateTimeOffset.UtcNow)
            return (StepUpOutcome.Allowed, false);

        return (StepUpOutcome.Required, false);
    }

    /// <summary>Validates a TOTP code and rejects replay of the same or earlier time step.</summary>
    public bool ValidateTotpWithReplayGuard(long userId, string? storedOrPlainSecret, string? code)
    {
        var secret = _vault.UnprotectSecret(storedOrPlainSecret);
        if (string.IsNullOrEmpty(secret)) return false;
        if (!TotpService.ValidateCode(secret, code, out var step)) return false;
        if (_lastTotpStep.TryGetValue(userId, out var prev) && step <= prev) return false;
        _lastTotpStep[userId] = step;
        return true;
    }

    public async Task<User?> EnsureBootstrapAdminAsync(string username, string password, CancellationToken ct = default)
    {
        if (await _store.CountUsersAsync(ct).ConfigureAwait(false) > 0) return null;
        var (hash, salt) = PasswordHasher.Hash(password);
        var admin = new User
        {
            Username = username,
            Email = username.Contains('@') ? username : string.Empty,
            Role = UserRole.Admin,
            Provider = IdentityProvider.Local,
            PasswordHash = hash,
            PasswordSalt = salt,
            Approved = true,
            DisplayName = "Administrator"
        };
        await _store.UpsertUserAsync(admin, ct).ConfigureAwait(false);
        _log.LogWarning("Bootstrapped initial administrator '{User}'. Change the password immediately.", username);
        return admin;
    }

    public enum LoginOutcome { Success, InvalidCredentials, RequiresTotp, Disabled, Pending }

    public async Task<(LoginOutcome Outcome, User? User)> PasswordLoginAsync(string username, string password,
        string? totpCode, CancellationToken ct = default)
    {
        var user = await _store.GetUserByUsernameAsync(username, ct).ConfigureAwait(false);
        if (user is null)
        {
            // Perform a dummy verification to reduce user-enumeration timing signals.
            PasswordHasher.Verify(password, Convert.ToBase64String(new byte[64]), Convert.ToBase64String(new byte[32]));
            return (LoginOutcome.InvalidCredentials, null);
        }
        if (user.Disabled) return (LoginOutcome.Disabled, null);
        if (!PasswordHasher.Verify(password, user.PasswordHash, user.PasswordSalt))
            return (LoginOutcome.InvalidCredentials, null);
        if (user.Role == UserRole.Pending || !user.Approved) return (LoginOutcome.Pending, user);
        if (user.TotpEnabled)
        {
            if (string.IsNullOrEmpty(totpCode)) return (LoginOutcome.RequiresTotp, user);
            if (!ValidateTotpWithReplayGuard(user.Id, user.TotpSecret, totpCode))
                return (LoginOutcome.InvalidCredentials, null);
        }
        user.LastLoginAt = DateTimeOffset.UtcNow;
        await _store.UpsertUserAsync(user, ct).ConfigureAwait(false);
        return (LoginOutcome.Success, user);
    }

    public ClaimsPrincipal BuildPrincipal(User user, string authenticationMethod, string? sessionId = null)
    {
        var claims = new List<Claim>
        {
            new(EhClaims.UserId, user.Id.ToString()),
            new(EhClaims.Username, user.Username),
            new(EhClaims.Email, user.Email ?? string.Empty),
            new(EhClaims.Role, user.Role.ToString()),
            new(EhClaims.Provider, user.Provider.ToString()),
            new(EhClaims.Amr, authenticationMethod),
            new(ClaimTypes.Name, user.DisplayName ?? user.Username),
            new(ClaimTypes.Role, user.Role.ToString())
        };
        if (!string.IsNullOrWhiteSpace(sessionId))
            claims.Add(new Claim(EhClaims.SessionId, sessionId));
        var identity = new ClaimsIdentity(claims, "eh.cookie");
        return new ClaimsPrincipal(identity);
    }

    public async Task<bool> ApproveUserAsync(long userId, UserRole role, CancellationToken ct = default)
    {
        var user = await _store.GetUserByIdAsync(userId, ct).ConfigureAwait(false);
        if (user is null) return false;
        user.Role = role;
        user.Approved = true;
        await _store.UpsertUserAsync(user, ct).ConfigureAwait(false);
        await _store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            Action = "user.approve",
            Target = user.Username,
            Detail = $"Approved as {role}.",
            Timestamp = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);
        return true;
    }
}

/// <summary>Tracks and validates revocable user sessions backed by SQLite.</summary>
public sealed class SessionService
{
    private readonly SqliteWalStore _store;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _revoked = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastTouch = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _userRevokedAfter = new();

    public SessionService(SqliteWalStore store) => _store = store;

    public async Task<string> CreateSessionAsync(User user, string? ipAddress, string? userAgent,
        string authMethod, CancellationToken ct = default)
    {
        var sid = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var now = DateTimeOffset.UtcNow;
        var session = new UserSession
        {
            SessionId = sid,
            UserId = user.Id,
            Username = user.Username,
            IpAddress = ipAddress,
            UserAgent = userAgent is { Length: > 240 } ? userAgent[..240] : userAgent,
            AuthMethod = authMethod,
            CreatedAt = now,
            LastSeenAt = now,
            ExpiresAt = now.AddHours(12)
        };
        await _store.AddUserSessionAsync(session, ct).ConfigureAwait(false);
        return sid;
    }

    public async Task<bool> ValidateSessionAsync(string sessionId, long userId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(sessionId)) return true;
        if (_revoked.ContainsKey(sessionId)) return false;

        var session = await _store.GetUserSessionAsync(sessionId, ct).ConfigureAwait(false);
        if (session is null || session.UserId != userId || session.RevokedAt is not null || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            _revoked[sessionId] = DateTimeOffset.UtcNow;
            return false;
        }
        if (_userRevokedAfter.TryGetValue(userId, out var cut) && session.CreatedAt <= cut)
            return false;

        var user = await _store.GetUserByIdAsync(userId, ct).ConfigureAwait(false);
        if (user is null || user.Disabled || user.Role == UserRole.Pending || !user.Approved)
            return false;

        var now = DateTimeOffset.UtcNow;
        if (!_lastTouch.TryGetValue(sessionId, out var last) || (now - last).TotalSeconds >= 60)
        {
            _lastTouch[sessionId] = now;
            try { await _store.TouchUserSessionAsync(sessionId, now, now.AddHours(12), ct).ConfigureAwait(false); }
            catch { }
        }
        return true;
    }

    public async Task<bool> RevokeSessionAsync(string sessionId, CancellationToken ct = default)
    {
        _revoked[sessionId] = DateTimeOffset.UtcNow;
        _lastTouch.TryRemove(sessionId, out _);
        return await _store.RevokeUserSessionAsync(sessionId, ct).ConfigureAwait(false) > 0;
    }

    public async Task<int> RevokeAllUserSessionsAsync(long userId, string? exceptSessionId = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(exceptSessionId))
            _userRevokedAfter[userId] = DateTimeOffset.UtcNow;
        return await _store.RevokeAllUserSessionsAsync(userId, exceptSessionId, ct).ConfigureAwait(false);
    }
}

/// <summary>Flattened helper for reading claims regardless of which SAML/OIDC dialect produced them.</summary>
public static class ClaimsExtensions
{
    public static string? Get(this ClaimsIdentity identity, string type) =>
        identity.FindFirst(type)?.Value;
}
