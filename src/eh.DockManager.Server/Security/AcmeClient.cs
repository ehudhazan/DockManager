// File: src/eh.DockManager.Server/Security/AcmeClient.cs
using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using eh.DockManager.Server.Ai;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Security;

/// <summary>
/// Holds the in-flight HTTP-01 key authorizations, keyed by challenge token. The
/// <c>/.well-known/acme-challenge/{token}</c> endpoint reads from here while the CA validates.
/// </summary>
public sealed class AcmeChallengeStore
{
    private readonly ConcurrentDictionary<string, string> _tokens = new(StringComparer.Ordinal);

    public void Set(string token, string keyAuthorization) => _tokens[token] = keyAuthorization;

    public void Remove(string token) => _tokens.TryRemove(token, out _);

    public bool TryGet(string token, out string keyAuthorization) => _tokens.TryGetValue(token, out keyAuthorization!);
}

/// <summary>Outcome of one ACME order.</summary>
public sealed record AcmeIssueResult(bool Success, X509Certificate2? Certificate, string? ChainPem,
    List<string> Domains, DateTimeOffset? NotAfter, string? Error);

/// <summary>
/// Minimal ACME v2 (RFC 8555) client: an ECDSA P-256 account key, ES256 JWS, HTTP-01 challenges
/// and a PKCS#10 CSR, all built on <see cref="ECDsa"/>, <see cref="CertificateRequest"/> and
/// <see cref="HttpClient"/>. No external package is used (the repository's NuGet allowlist has no
/// ACME library). It needs the domain to resolve publicly and inbound TCP/80 to reach this server.
/// </summary>
public sealed class AcmeClient
{
    public const string ProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory";
    public const string StagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory";
    private const string Http01Prefix = "/.well-known/acme-challenge/";

    private readonly AcmeChallengeStore _challenges;
    private readonly IHttpClientFactory _http;
    private readonly CryptoVault? _vault;
    private readonly ILogger<AcmeClient> _log;

    public AcmeClient(AcmeChallengeStore challenges, IHttpClientFactory http, ILogger<AcmeClient> log,
        CryptoVault? vault = null)
    {
        _challenges = challenges;
        _http = http;
        _vault = vault;
        _log = log;
    }

    /// <summary>Computes the RFC 8555 DNS-01 TXT record value: base64url(SHA256(token + "." + thumbprint)).</summary>
    public static string ComputeDns01Digest(string keyAuthorization)
        => Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(keyAuthorization)));

    /// <summary>Normalizes a domain (stripping leading wildcard <c>*.</c>) into its <c>_acme-challenge.</c> FQDN.</summary>
    public static string BuildAcmeChallengeFqdn(string domain)
    {
        var clean = (domain ?? string.Empty).Trim().Trim('.').ToLowerInvariant();
        if (clean.StartsWith("*.", StringComparison.Ordinal)) clean = clean[2..];
        return "_acme-challenge." + clean;
    }

    public static string DirectoryFor(AcmeConfig config)
        => config.UseStaging ? StagingDirectory
            : string.IsNullOrWhiteSpace(config.DirectoryUrl) ? ProductionDirectory : config.DirectoryUrl.Trim();

    public async Task<AcmeIssueResult> IssueAsync(AcmeConfig config, IEnumerable<string> domains,
        string accountKeyPath, CancellationToken ct)
    {
        var dnsNames = domains.Select(d => (d ?? string.Empty).Trim().Trim('.').ToLowerInvariant())
            .Where(d => d.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (dnsNames.Count == 0)
            return new AcmeIssueResult(false, null, null, dnsNames, null, "Enter the domain to certify.");
        var primary = dnsNames[0];

        try
        {
            var client = _http.CreateClient("acme");
            var directory = await GetJsonAsync(client, DirectoryFor(config), ct).ConfigureAwait(false);
            var newNonce = directory["newNonce"]!.GetValue<string>();
            var newAccount = directory["newAccount"]!.GetValue<string>();
            var newOrder = directory["newOrder"]!.GetValue<string>();

            using var accountKey = LoadOrCreateAccountKey(accountKeyPath);
            var (jwk, canonical) = BuildJwk(accountKey);
            var thumbprint = Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

            string? nonce = null;
            async Task<string> NextNonceAsync()
            {
                if (nonce is not null) { var n = nonce; nonce = null; return n; }
                using var head = new HttpRequestMessage(HttpMethod.Head, newNonce);
                using var resp = await client.SendAsync(head, ct).ConfigureAwait(false);
                return ReadNonce(resp) ?? throw new InvalidOperationException("ACME server did not return a nonce.");
            }

            async Task<(JsonNode? Json, string Text, HttpResponseMessage Response)> PostAsync(
                string url, string? kid, JsonNode? payload, bool postAsGet = false)
            {
                var attempt = 0;
                while (true)
                {
                    var currentNonce = await NextNonceAsync().ConfigureAwait(false);
                    var header = new JsonObject { ["alg"] = "ES256", ["nonce"] = currentNonce, ["url"] = url };
                    if (kid is null) header["jwk"] = jwk.DeepClone();
                    else header["kid"] = kid;

                    var protectedB64 = Base64Url(Encoding.UTF8.GetBytes(header.ToJsonString()));
                    var payloadB64 = postAsGet ? string.Empty
                        : Base64Url(Encoding.UTF8.GetBytes((payload ?? new JsonObject()).ToJsonString()));
                    var signingInput = Encoding.ASCII.GetBytes(protectedB64 + "." + payloadB64);
                    var signature = accountKey.SignData(signingInput, HashAlgorithmName.SHA256,
                        DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

                    var body = new JsonObject
                    {
                        ["protected"] = protectedB64,
                        ["payload"] = payloadB64,
                        ["signature"] = Base64Url(signature)
                    };
                    using var content = new StringContent(body.ToJsonString());
                    // The CA rejects "application/jose+json; charset=utf-8": the media type must be exact.
                    content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/jose+json");
                    var response = await client.PostAsync(url, content, ct).ConfigureAwait(false);
                    nonce = ReadNonce(response);
                    var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

                    if (response.IsSuccessStatusCode)
                    {
                        var parsed = IsJson(text) ? JsonNode.Parse(text) : null;
                        return (parsed, text, response);
                    }

                    // ACME rotates nonces aggressively; retry once when the server rejects ours.
                    if (attempt++ == 0 && text.Contains("badNonce", StringComparison.OrdinalIgnoreCase))
                    {
                        response.Dispose();
                        continue;
                    }

                    var detail = TryErrorDetail(text) ?? $"{(int)response.StatusCode} {response.ReasonPhrase}";
                    response.Dispose();
                    throw new InvalidOperationException($"ACME request to {url} failed: {detail}");
                }
            }

            // ── Account ─────────────────────────────────────────────────────
            var accountPayload = new JsonObject { ["termsOfServiceAgreed"] = true };
            if (!string.IsNullOrWhiteSpace(config.Email))
                accountPayload["contact"] = new JsonArray { "mailto:" + config.Email.Trim() };
            var accountResponse = (await PostAsync(newAccount, null, accountPayload).ConfigureAwait(false)).Response;
            var accountUrl = accountResponse.Headers.Location?.ToString();
            accountResponse.Dispose();
            if (string.IsNullOrWhiteSpace(accountUrl))
                throw new InvalidOperationException("ACME server did not return an account URL.");

            // ── Order ───────────────────────────────────────────────────────
            var identifiers = new JsonArray(dnsNames
                .Select(d => (JsonNode)new JsonObject { ["type"] = "dns", ["value"] = d }).ToArray());
            var orderPost = await PostAsync(newOrder, accountUrl,
                new JsonObject { ["identifiers"] = identifiers }).ConfigureAwait(false);
            var orderUrl = orderPost.Response.Headers.Location?.ToString()
                ?? throw new InvalidOperationException("ACME server did not return an order URL.");
            orderPost.Response.Dispose();
            var order = orderPost.Json!;

            // ── Challenges (http-01 or optional dns-01) ─────────────────────
            var useDns01 = string.Equals(config.ChallengeType, "dns-01", StringComparison.OrdinalIgnoreCase);
            var dnsSolver = useDns01 ? new AcmeDns01Solver(_http, _vault, _log) : null;
            foreach (var authorizationUrl in order["authorizations"]!.AsArray())
            {
                var authzUrl = authorizationUrl!.GetValue<string>();
                var authz = (await PostAsync(authzUrl, accountUrl, null, postAsGet: true).ConfigureAwait(false)).Json!;
                if (string.Equals(authz["status"]?.GetValue<string>(), "valid", StringComparison.OrdinalIgnoreCase))
                    continue;

                var identifierValue = authz["identifier"]?["value"]?.GetValue<string>() ?? primary;
                var wantType = useDns01 ? "dns-01" : "http-01";
                var challenge = authz["challenges"]!.AsArray()
                    .FirstOrDefault(c => c!["type"]?.GetValue<string>() == wantType)
                    ?? throw new InvalidOperationException(useDns01
                        ? $"The CA offered no dns-01 challenge for {identifierValue}."
                        : $"The CA offered no http-01 challenge for {identifierValue}. (Wildcard domains require dns-01.)");
                var token = challenge["token"]!.GetValue<string>();
                var keyAuth = token + "." + thumbprint;

                if (useDns01)
                {
                    var txtValue = ComputeDns01Digest(keyAuth);
                    var fqdn = BuildAcmeChallengeFqdn(identifierValue);
                    var cleanupHandle = await dnsSolver!.PresentAsync(config, identifierValue, fqdn, txtValue, ct)
                        .ConfigureAwait(false);
                    var waitSec = Math.Clamp(config.DnsPropagationSeconds <= 0 ? 30 : config.DnsPropagationSeconds, 5, 300);
                    _log.LogInformation("ACME dns-01 TXT record published for {Fqdn} via {Provider}; waiting {Seconds}s for propagation.",
                        fqdn, config.DnsProvider, waitSec);
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(waitSec), ct).ConfigureAwait(false);
                        await PostAsync(challenge["url"]!.GetValue<string>(), accountUrl, new JsonObject())
                            .ConfigureAwait(false);
                        var status = await WaitForAuthorizationAsync(PostAsync, authzUrl, accountUrl, ct).ConfigureAwait(false);
                        if (status != "valid")
                            return new AcmeIssueResult(false, null, null, dnsNames, null,
                                $"DNS-01 authorization for {identifierValue} ended '{status}'. " +
                                $"Verify {config.DnsProvider} credentials/zone and increase propagation delay if needed.");
                    }
                    finally
                    {
                        try { await dnsSolver.CleanupAsync(config, identifierValue, fqdn, txtValue, cleanupHandle, ct).ConfigureAwait(false); }
                        catch (Exception ex) { _log.LogWarning(ex, "ACME dns-01 cleanup failed for {Fqdn}.", fqdn); }
                    }
                }
                else
                {
                    _challenges.Set(token, keyAuth);
                    _log.LogInformation("ACME http-01 challenge ready at {Prefix}{Token}.", Http01Prefix, token);
                    try
                    {
                        await PostAsync(challenge["url"]!.GetValue<string>(), accountUrl, new JsonObject())
                            .ConfigureAwait(false);
                        var status = await WaitForAuthorizationAsync(PostAsync, authzUrl, accountUrl, ct).ConfigureAwait(false);
                        if (status != "valid")
                            return new AcmeIssueResult(false, null, null, dnsNames, null,
                                $"Authorization for {identifierValue} ended '{status}'. " +
                                "Check that the domain resolves publicly and port 80 reaches this server.");
                    }
                    finally
                    {
                        _challenges.Remove(token);
                    }
                }
            }

            // ── Finalize ────────────────────────────────────────────────────
            using var certKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr = new CertificateRequest("CN=" + primary, certKey, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            foreach (var d in dnsNames) san.AddDnsName(d);
            csr.CertificateExtensions.Add(san.Build());
            var csrDer = csr.CreateSigningRequest();

            var finalized = (await PostAsync(order["finalize"]!.GetValue<string>(), accountUrl,
                new JsonObject { ["csr"] = Base64Url(csrDer) }).ConfigureAwait(false)).Json!;
            var status2 = finalized["status"]?.GetValue<string>();
            for (var attempt = 0; attempt < 30 && status2 is "processing" or "ready" or null; attempt++)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                finalized = (await PostAsync(orderUrl, accountUrl, null, postAsGet: true).ConfigureAwait(false)).Json!;
                status2 = finalized["status"]?.GetValue<string>();
            }
            if (status2 != "valid")
                return new AcmeIssueResult(false, null, null, dnsNames, null,
                    $"The order ended '{status2 ?? "unknown"}' after finalization.");

            var certificateUrl = finalized["certificate"]?.GetValue<string>()
                ?? throw new InvalidOperationException("The order is valid but carries no certificate URL.");
            var chainPem = (await PostAsync(certificateUrl, accountUrl, null, postAsGet: true).ConfigureAwait(false)).Text;
            var leafPem = FirstCertificatePem(chainPem);
            var keyPem = certKey.ExportECPrivateKeyPem();

            using var combined = X509Certificate2.CreateFromPem(leafPem, keyPem);
            var pfx = combined.Export(X509ContentType.Pfx);
            var certificate = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
            _log.LogInformation("ACME issued {Subject} (expires {Expiry:u}).", certificate.Subject, certificate.NotAfter);
            return new AcmeIssueResult(true, certificate, chainPem, dnsNames, certificate.NotAfter, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "ACME issuance for {Domain} failed.", primary);
            return new AcmeIssueResult(false, null, null, dnsNames, null, ex.Message);
        }
    }

    private static async Task<string> WaitForAuthorizationAsync(
        Func<string, string?, JsonNode?, bool, Task<(JsonNode? Json, string Text, HttpResponseMessage Response)>> post,
        string authzUrl, string accountUrl, CancellationToken ct)
    {
        for (var attempt = 0; attempt < 40; attempt++)
        {
            await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            var authz = (await post(authzUrl, accountUrl, null, true).ConfigureAwait(false)).Json;
            var status = authz?["status"]?.GetValue<string>();
            if (status is "valid" or "invalid") return status;
        }
        return "pending";
    }

    private static ECDsa LoadOrCreateAccountKey(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        if (File.Exists(path))
        {
            var key = ECDsa.Create();
            key.ImportFromPem(File.ReadAllText(path));
            return key;
        }
        var created = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CryptoVault.WriteRestrictedText(path, created.ExportECPrivateKeyPem());
        return created;
    }

    private static (JsonObject Jwk, string Canonical) BuildJwk(ECDsa key)
    {
        var parameters = key.ExportParameters(false);
        var x = Base64Url(parameters.Q.X!);
        var y = Base64Url(parameters.Q.Y!);
        // RFC 7638 thumbprint input: the required members in lexicographic order.
        var canonical = $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}";
        return (new JsonObject { ["crv"] = "P-256", ["kty"] = "EC", ["x"] = x, ["y"] = y }, canonical);
    }

    private static string? ReadNonce(HttpResponseMessage response)
        => response.Headers.TryGetValues("Replay-Nonce", out var values) ? values.FirstOrDefault() : null;

    private static string? TryErrorDetail(string body)
    {
        try
        {
            var json = JsonNode.Parse(body);
            var detail = json?["detail"]?.GetValue<string>();
            var type = json?["type"]?.GetValue<string>();
            if (detail is null) return null;
            return type is null ? detail : $"{type}: {detail}";
        }
        catch
        {
            return body.Length > 300 ? body[..300] : body;
        }
    }

    private static bool IsJson(string text)
    {
        var trimmed = text.TrimStart();
        return trimmed.StartsWith('{') || trimmed.StartsWith('[');
    }

    private static async Task<JsonNode> GetJsonAsync(HttpClient client, string url, CancellationToken ct)
    {
        using var response = await client.GetAsync(url, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return JsonNode.Parse(text) ?? throw new InvalidOperationException($"Empty ACME directory at {url}.");
    }

    private static string FirstCertificatePem(string chainPem)
    {
        const string begin = "-----BEGIN CERTIFICATE-----";
        const string end = "-----END CERTIFICATE-----";
        var start = chainPem.IndexOf(begin, StringComparison.Ordinal);
        var stop = chainPem.IndexOf(end, StringComparison.Ordinal);
        if (start < 0 || stop < 0) throw new InvalidOperationException("The ACME response contained no certificate.");
        return chainPem[start..(stop + end.Length)];
    }

    private static string Base64Url(byte[] bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

}

/// <summary>
/// Renews the ACME certificate in the background. Every six hours it checks the active leaf and,
/// when ACME is enabled, re-issues it once it is within 30 days of expiry (or when ACME is enabled
/// but no ACME certificate is installed yet).
/// </summary>
public sealed class AcmeRenewalWorker : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromHours(6);
    private static readonly TimeSpan RenewBefore = TimeSpan.FromDays(30);

    private readonly SqliteWalStore _store;
    private readonly AcmeClient _acme;
    private readonly CertificateManager _certs;
    private readonly ILogger<AcmeRenewalWorker> _log;

    public AcmeRenewalWorker(SqliteWalStore store, AcmeClient acme, CertificateManager certs,
        ILogger<AcmeRenewalWorker> log)
    {
        _store = store;
        _acme = acme;
        _certs = certs;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            try { await CheckAsync(stoppingToken).ConfigureAwait(false); }
            catch (Exception ex) { _log.LogWarning(ex, "ACME renewal check failed."); }
            try { await Task.Delay(Interval, stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    private async Task CheckAsync(CancellationToken ct)
    {
        var config = await _store.GetConfigObjectAsync("acme", new AcmeConfig(), ct).ConfigureAwait(false);
        if (!config.Enabled || string.IsNullOrWhiteSpace(config.Domain)) return;

        var info = _certs.GetServerCertificateInfo();
        if (_certs.IsAcmeActive && info.NotAfter > DateTimeOffset.UtcNow.Add(RenewBefore)) return;

        var domains = config.Domain.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        _log.LogInformation("Requesting ACME certificate for {Domains}.", string.Join(", ", domains));
        var result = await _acme.IssueAsync(config, domains,
            Path.Combine(EhConstants.CertsDir, "acme-account.pem"), ct).ConfigureAwait(false);
        config.LastError = result.Success ? null : result.Error;
        if (result.Success && result.Certificate is not null)
        {
            _certs.InstallExternalServerCertificate(result.Certificate, result.Domains, result.ChainPem);
            config.LastIssuedAt = DateTimeOffset.UtcNow;
        }
        await _store.SetConfigObjectAsync("acme", config, ct).ConfigureAwait(false);
    }
}

/// <summary>
/// Built-in ACME DNS-01 TXT record solver with zero external NuGet dependencies.
/// Supports Cloudflare, AWS Route 53 (SigV4), DuckDNS, DigitalOcean, Porkbun, and Generic HTTP Webhook.
/// </summary>
public sealed class AcmeDns01Solver
{
    private readonly IHttpClientFactory _http;
    private readonly CryptoVault? _vault;
    private readonly ILogger _log;

    public AcmeDns01Solver(IHttpClientFactory http, CryptoVault? vault, ILogger log)
    {
        _http = http;
        _vault = vault;
        _log = log;
    }

    private string Decrypt(string? encrypted, string? fallbackPlain)
    {
        if (!string.IsNullOrWhiteSpace(fallbackPlain)) return fallbackPlain.Trim();
        if (string.IsNullOrWhiteSpace(encrypted)) return string.Empty;
        if (_vault is null) return string.Empty;
        try { return _vault.UnprotectSecret(encrypted).Trim(); }
        catch { return string.Empty; }
    }

    public async Task<string?> PresentAsync(AcmeConfig config, string domain, string fqdn, string txtValue, CancellationToken ct)
    {
        var provider = (config.DnsProvider ?? "cloudflare").Trim().ToLowerInvariant();
        var apiKey = Decrypt(config.DnsApiKeyEncrypted, config.DnsApiKey);
        var apiSecret = Decrypt(config.DnsApiSecretEncrypted, config.DnsApiSecret);
        var client = _http.CreateClient("acme");

        return provider switch
        {
            "cloudflare" => await PresentCloudflareAsync(client, config, domain, fqdn, txtValue, apiKey, ct).ConfigureAwait(false),
            "route53" => await PresentRoute53Async(client, config, fqdn, txtValue, apiKey, apiSecret, "UPSERT", ct).ConfigureAwait(false),
            "duckdns" => await PresentDuckDnsAsync(client, domain, txtValue, apiKey, clear: false, ct).ConfigureAwait(false),
            "digitalocean" => await PresentDigitalOceanAsync(client, domain, fqdn, txtValue, apiKey, ct).ConfigureAwait(false),
            "porkbun" => await PresentPorkbunAsync(client, domain, fqdn, txtValue, apiKey, apiSecret, ct).ConfigureAwait(false),
            "webhook" => await CallWebhookAsync(client, config, "present", domain, fqdn, txtValue, apiSecret, ct).ConfigureAwait(false),
            _ => throw new InvalidOperationException($"Unsupported ACME DNS-01 provider '{provider}'.")
        };
    }

    public async Task CleanupAsync(AcmeConfig config, string domain, string fqdn, string txtValue, string? handle, CancellationToken ct)
    {
        var provider = (config.DnsProvider ?? "cloudflare").Trim().ToLowerInvariant();
        var apiKey = Decrypt(config.DnsApiKeyEncrypted, config.DnsApiKey);
        var apiSecret = Decrypt(config.DnsApiSecretEncrypted, config.DnsApiSecret);
        var client = _http.CreateClient("acme");

        switch (provider)
        {
            case "cloudflare":
                if (!string.IsNullOrWhiteSpace(handle) && handle.Contains(':'))
                {
                    var parts = handle.Split(':', 2);
                    using var req = new HttpRequestMessage(HttpMethod.Delete,
                        $"https://api.cloudflare.com/client/v4/zones/{parts[0]}/dns_records/{parts[1]}");
                    req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiKey);
                    using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
                }
                break;
            case "route53":
                await PresentRoute53Async(client, config, fqdn, txtValue, apiKey, apiSecret, "DELETE", ct).ConfigureAwait(false);
                break;
            case "duckdns":
                await PresentDuckDnsAsync(client, domain, txtValue, apiKey, clear: true, ct).ConfigureAwait(false);
                break;
            case "digitalocean":
                if (!string.IsNullOrWhiteSpace(handle) && handle.Contains(':'))
                {
                    var parts = handle.Split(':', 2);
                    using var req = new HttpRequestMessage(HttpMethod.Delete,
                        $"https://api.digitalocean.com/v2/domains/{Uri.EscapeDataString(parts[0])}/records/{parts[1]}");
                    req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiKey);
                    using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
                }
                break;
            case "porkbun":
                if (!string.IsNullOrWhiteSpace(handle) && handle.Contains(':'))
                {
                    var parts = handle.Split(':', 2);
                    var payload = new JsonObject { ["apikey"] = apiKey, ["secretapikey"] = apiSecret };
                    using var req = new HttpRequestMessage(HttpMethod.Post,
                        $"https://api.porkbun.com/api/json/v3/dns/delete/{Uri.EscapeDataString(parts[0])}/{parts[1]}")
                    {
                        Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json")
                    };
                    using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
                }
                break;
            case "webhook":
                await CallWebhookAsync(client, config, "cleanup", domain, fqdn, txtValue, apiSecret, ct).ConfigureAwait(false);
                break;
        }
    }

    public static string ExtractRootDomain(string domain)
    {
        var clean = (domain ?? string.Empty).Trim().Trim('.').ToLowerInvariant();
        if (clean.StartsWith("*.", StringComparison.Ordinal)) clean = clean[2..];
        var parts = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length <= 2) return clean;
        return $"{parts[^2]}.{parts[^1]}";
    }

    private static string RelativeRecordName(string fqdn, string rootDomain)
    {
        var suffix = "." + rootDomain;
        return fqdn.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
            ? fqdn[..^suffix.Length]
            : fqdn;
    }

    private async Task<string> PresentCloudflareAsync(HttpClient client, AcmeConfig config, string domain,
        string fqdn, string txtValue, string apiToken, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(apiToken))
            throw new InvalidOperationException("Cloudflare API token is required for DNS-01.");
        var zoneId = config.DnsZoneId?.Trim();
        if (string.IsNullOrWhiteSpace(zoneId))
        {
            var root = ExtractRootDomain(domain);
            using var zReq = new HttpRequestMessage(HttpMethod.Get,
                $"https://api.cloudflare.com/client/v4/zones?name={Uri.EscapeDataString(root)}&status=active");
            zReq.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiToken);
            using var zResp = await client.SendAsync(zReq, ct).ConfigureAwait(false);
            var zBody = await zResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!zResp.IsSuccessStatusCode)
                throw new InvalidOperationException($"Cloudflare zone lookup failed ({(int)zResp.StatusCode}): {zBody}");
            var zJson = JsonNode.Parse(zBody);
            zoneId = zJson?["result"]?.AsArray().FirstOrDefault()?["id"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(zoneId))
                throw new InvalidOperationException($"Could not resolve Cloudflare Zone ID for '{root}'. Specify Zone ID explicitly.");
        }

        var body = new JsonObject
        {
            ["type"] = "TXT",
            ["name"] = fqdn,
            ["content"] = txtValue,
            ["ttl"] = 120
        };
        using var req = new HttpRequestMessage(HttpMethod.Post,
            $"https://api.cloudflare.com/client/v4/zones/{zoneId}/dns_records")
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json")
        };
        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiToken);
        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Cloudflare TXT create failed ({(int)resp.StatusCode}): {text}");
        var recordId = JsonNode.Parse(text)?["result"]?["id"]?.GetValue<string>() ?? string.Empty;
        _log.LogInformation("Cloudflare TXT record {RecordId} created for {Fqdn}.", recordId, fqdn);
        return $"{zoneId}:{recordId}";
    }

    private async Task<string?> PresentRoute53Async(HttpClient client, AcmeConfig config, string fqdn,
        string txtValue, string accessKey, string secretKey, string action, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(accessKey) || string.IsNullOrWhiteSpace(secretKey))
            throw new InvalidOperationException("AWS Access Key ID and Secret Access Key are required for Route 53 DNS-01.");
        var zoneId = (config.DnsZoneId ?? string.Empty).Trim().Replace("/hostedzone/", "", StringComparison.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(zoneId))
            throw new InvalidOperationException("Route 53 Hosted Zone ID is required for DNS-01.");

        var fqdnDot = fqdn.EndsWith('.') ? fqdn : fqdn + ".";
        var xml = $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
              <ChangeBatch>
                <Changes>
                  <Change>
                    <Action>{action}</Action>
                    <ResourceRecordSet>
                      <Name>{System.Security.SecurityElement.Escape(fqdnDot)}</Name>
                      <Type>TXT</Type>
                      <TTL>60</TTL>
                      <ResourceRecords>
                        <ResourceRecord><Value>"{System.Security.SecurityElement.Escape(txtValue)}"</Value></ResourceRecord>
                      </ResourceRecords>
                    </ResourceRecordSet>
                  </Change>
                </Changes>
              </ChangeBatch>
            </ChangeResourceRecordSetsRequest>
            """;
        var bodyBytes = Encoding.UTF8.GetBytes(xml);
        var url = $"https://route53.amazonaws.com/2013-04-01/hostedzone/{Uri.EscapeDataString(zoneId)}/rrset/";
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new ByteArrayContent(bodyBytes)
        };
        req.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/xml");
        AwsSigV4Signer.SignRequest(req, bodyBytes, string.IsNullOrWhiteSpace(config.DnsRegion) ? "us-east-1" : config.DnsRegion.Trim(),
            "route53", accessKey, secretKey);
        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Route 53 {action} failed ({(int)resp.StatusCode}): {text}");
        return zoneId;
    }

    private static async Task<string?> PresentDuckDnsAsync(HttpClient client, string domain, string txtValue,
        string token, bool clear, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token))
            throw new InvalidOperationException("DuckDNS token is required for DNS-01.");
        var clean = domain.Trim().Trim('.').ToLowerInvariant();
        if (clean.StartsWith("*.", StringComparison.Ordinal)) clean = clean[2..];
        var sub = clean.EndsWith(".duckdns.org", StringComparison.OrdinalIgnoreCase)
            ? clean[..^".duckdns.org".Length]
            : clean.Split('.')[0];
        var url = clear
            ? $"https://www.duckdns.org/update?domains={Uri.EscapeDataString(sub)}&token={Uri.EscapeDataString(token)}&txt=removed&clear=true"
            : $"https://www.duckdns.org/update?domains={Uri.EscapeDataString(sub)}&token={Uri.EscapeDataString(token)}&txt={Uri.EscapeDataString(txtValue)}";
        using var resp = await client.GetAsync(url, ct).ConfigureAwait(false);
        var text = (await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false)).Trim();
        if (!resp.IsSuccessStatusCode || !text.StartsWith("OK", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"DuckDNS update failed: {text}");
        return sub;
    }

    private static async Task<string> PresentDigitalOceanAsync(HttpClient client, string domain, string fqdn,
        string txtValue, string token, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token))
            throw new InvalidOperationException("DigitalOcean API token is required for DNS-01.");
        var root = ExtractRootDomain(domain);
        var rel = RelativeRecordName(fqdn, root);
        var body = new JsonObject { ["type"] = "TXT", ["name"] = rel, ["data"] = txtValue, ["ttl"] = 60 };
        using var req = new HttpRequestMessage(HttpMethod.Post,
            $"https://api.digitalocean.com/v2/domains/{Uri.EscapeDataString(root)}/records")
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json")
        };
        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"DigitalOcean TXT create failed ({(int)resp.StatusCode}): {text}");
        var id = JsonNode.Parse(text)?["domain_record"]?["id"]?.ToString() ?? string.Empty;
        return $"{root}:{id}";
    }

    private static async Task<string> PresentPorkbunAsync(HttpClient client, string domain, string fqdn,
        string txtValue, string apiKey, string secretKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(apiKey) || string.IsNullOrWhiteSpace(secretKey))
            throw new InvalidOperationException("Porkbun API Key and Secret API Key are required for DNS-01.");
        var root = ExtractRootDomain(domain);
        var rel = RelativeRecordName(fqdn, root);
        var body = new JsonObject
        {
            ["apikey"] = apiKey,
            ["secretapikey"] = secretKey,
            ["name"] = rel,
            ["type"] = "TXT",
            ["content"] = txtValue,
            ["ttl"] = "600"
        };
        using var req = new HttpRequestMessage(HttpMethod.Post,
            $"https://api.porkbun.com/api/json/v3/dns/create/{Uri.EscapeDataString(root)}")
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json")
        };
        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Porkbun TXT create failed ({(int)resp.StatusCode}): {text}");
        var id = JsonNode.Parse(text)?["id"]?.ToString() ?? string.Empty;
        return $"{root}:{id}";
    }

    private static async Task<string?> CallWebhookAsync(HttpClient client, AcmeConfig config, string action,
        string domain, string fqdn, string txtValue, string bearerSecret, CancellationToken ct)
    {
        var url = config.DnsWebhookUrl?.Trim();
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            throw new InvalidOperationException("A valid http(s) DNS-01 webhook URL is required.");
        var payload = new JsonObject
        {
            ["action"] = action,
            ["domain"] = domain,
            ["fqdn"] = fqdn,
            ["value"] = txtValue
        };
        using var req = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrWhiteSpace(bearerSecret))
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", bearerSecret);
        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new InvalidOperationException($"DNS-01 webhook ({action}) failed ({(int)resp.StatusCode}): {text}");
        }
        return fqdn;
    }
}
