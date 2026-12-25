// File: src/eh.DockManager.Server/Stacks/StackGitOpsService.cs
using System.Security.Cryptography;
using System.Text;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;

namespace eh.DockManager.Server.Stacks;

public sealed record StackGitOpsCheckResult(
    bool Success,
    bool HasDrift,
    string? LocalHash,
    string? RemoteHash,
    string? RemoteYaml,
    string? LocalYaml,
    string? Error);

public sealed record StackGitOpsSyncResult(
    bool Success,
    bool Deployed,
    string? RemoteHash,
    string? Error);

/// <summary>
/// Optional per-stack GitOps sync engine (off by default). Polls or accepts webhooks from GitHub/GitLab/raw
/// HTTPS URLs, detects drift against local <c>compose.yaml</c>, and optionally auto-deploys.
/// </summary>
public sealed class StackGitOpsService
{
    public const string KeyPrefix = "stack.gitops.";

    private readonly SqliteWalStore _store;
    private readonly ComposeStackService _stacks;
    private readonly CryptoVault _crypto;
    private readonly IHttpClientFactory _http;
    private readonly IEventNotifier _notifier;
    private readonly ILogger<StackGitOpsService> _log;

    public StackGitOpsService(
        SqliteWalStore store,
        ComposeStackService stacks,
        CryptoVault crypto,
        IHttpClientFactory http,
        IEventNotifier notifier,
        ILogger<StackGitOpsService> log)
    {
        _store = store;
        _stacks = stacks;
        _crypto = crypto;
        _http = http;
        _notifier = notifier;
        _log = log;
    }

    public Task<StackGitOpsConfig> GetConfigAsync(string stackName, CancellationToken ct = default)
        => _store.GetConfigObjectAsync(KeyPrefix + stackName, new StackGitOpsConfig(), ct);

    public async Task<StackGitOpsConfig> SaveConfigAsync(string stackName, StackGitOpsConfig incoming, CancellationToken ct = default)
    {
        var existing = await GetConfigAsync(stackName, ct).ConfigureAwait(false);
        incoming.RepoUrl = (incoming.RepoUrl ?? string.Empty).Trim();
        incoming.Branch = string.IsNullOrWhiteSpace(incoming.Branch) ? "main" : incoming.Branch.Trim();
        incoming.FilePath = string.IsNullOrWhiteSpace(incoming.FilePath) ? "docker-compose.yml" : incoming.FilePath.Trim().TrimStart('/');
        incoming.PollIntervalMinutes = Math.Clamp(incoming.PollIntervalMinutes <= 0 ? 15 : incoming.PollIntervalMinutes, 1, 1440);

        incoming.AuthTokenEncrypted = !string.IsNullOrWhiteSpace(incoming.AuthToken)
            ? _crypto.ProtectSecret(incoming.AuthToken.Trim())
            : existing.AuthTokenEncrypted;
        incoming.WebhookSecretEncrypted = !string.IsNullOrWhiteSpace(incoming.WebhookSecret)
            ? _crypto.ProtectSecret(incoming.WebhookSecret.Trim())
            : existing.WebhookSecretEncrypted;

        incoming.AuthToken = null;
        incoming.WebhookSecret = null;

        incoming.LastCheckedAt = existing.LastCheckedAt;
        incoming.LastSyncedAt = existing.LastSyncedAt;
        incoming.LastRemoteHash = existing.LastRemoteHash;
        incoming.HasDrift = existing.HasDrift;
        incoming.LastError = existing.LastError;

        await _store.SetConfigObjectAsync(KeyPrefix + stackName, incoming, ct).ConfigureAwait(false);
        return incoming;
    }

    /// <summary>Converts GitHub/GitLab repository URLs + branch + file path into a raw HTTPS fetch URL.</summary>
    public static Uri ResolveRawFileUri(string repoUrl, string branch, string filePath)
    {
        var raw = (repoUrl ?? string.Empty).Trim().TrimEnd('/');
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            throw new InvalidOperationException("GitOps RepoUrl must be a valid http(s) URL.");

        var cleanBranch = string.IsNullOrWhiteSpace(branch) ? "main" : branch.Trim();
        var cleanPath = string.IsNullOrWhiteSpace(filePath) ? "docker-compose.yml" : filePath.Trim().TrimStart('/');

        // Direct raw file URL (already ends with .yml / .yaml)
        if (uri.AbsolutePath.EndsWith(".yml", StringComparison.OrdinalIgnoreCase)
            || uri.AbsolutePath.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase))
        {
            if (uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase)
                && uri.AbsolutePath.Contains("/blob/", StringComparison.OrdinalIgnoreCase))
            {
                var p = uri.AbsolutePath.Replace("/blob/", "/", StringComparison.OrdinalIgnoreCase);
                return new Uri($"https://raw.githubusercontent.com{p}");
            }
            return uri;
        }

        // GitHub repo URL: https://github.com/owner/repo(.git)
        if (uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase))
        {
            var segs = uri.AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length >= 2)
            {
                var owner = segs[0];
                var repo = segs[1].EndsWith(".git", StringComparison.OrdinalIgnoreCase) ? segs[1][..^4] : segs[1];
                return new Uri($"https://raw.githubusercontent.com/{owner}/{repo}/{cleanBranch}/{cleanPath}");
            }
        }

        // GitLab repo URL: https://gitlab.com/owner/repo(.git)
        if (uri.Host.Contains("gitlab", StringComparison.OrdinalIgnoreCase))
        {
            var repoPath = uri.AbsolutePath.Trim('/');
            if (repoPath.EndsWith(".git", StringComparison.OrdinalIgnoreCase)) repoPath = repoPath[..^4];
            return new Uri($"{uri.Scheme}://{uri.Authority}/{repoPath}/-/raw/{cleanBranch}/{cleanPath}");
        }

        return new Uri($"{raw}/{cleanPath}");
    }

    public static bool VerifyWebhookSignature(string? secret, string? githubSigHeader, string? tokenHeader, byte[] bodyBytes)
    {
        if (string.IsNullOrWhiteSpace(secret)) return false;
        if (!string.IsNullOrWhiteSpace(tokenHeader))
            return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(tokenHeader.Trim()), Encoding.UTF8.GetBytes(secret.Trim()));
        if (!string.IsNullOrWhiteSpace(githubSigHeader) && githubSigHeader.StartsWith("sha256=", StringComparison.OrdinalIgnoreCase))
        {
            var expected = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret.Trim()), bodyBytes)).ToLowerInvariant();
            var provided = githubSigHeader["sha256=".Length..].Trim().ToLowerInvariant();
            return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(provided), Encoding.UTF8.GetBytes(expected));
        }
        return false;
    }

    public async Task<StackGitOpsCheckResult> CheckDriftAsync(string stackName, CancellationToken ct = default)
    {
        var cfg = await GetConfigAsync(stackName, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(cfg.RepoUrl))
            return new StackGitOpsCheckResult(false, false, null, null, null, null, "GitOps repository URL is not configured.");

        try
        {
            var remoteYaml = await FetchRemoteYamlAsync(cfg, ct).ConfigureAwait(false);
            var localDoc = await _stacks.LoadAsync(stackName, ct).ConfigureAwait(false);
            var localYaml = localDoc.RawYaml ?? string.Empty;
            var localHash = ComputeSha256(NormalizeLineEndings(localYaml));
            var remoteHash = ComputeSha256(NormalizeLineEndings(remoteYaml));
            var hasDrift = !string.Equals(localHash, remoteHash, StringComparison.OrdinalIgnoreCase);

            cfg.LastCheckedAt = DateTimeOffset.UtcNow;
            cfg.LastRemoteHash = remoteHash;
            cfg.HasDrift = hasDrift;
            cfg.LastError = null;
            await _store.SetConfigObjectAsync(KeyPrefix + stackName, cfg, ct).ConfigureAwait(false);

            return new StackGitOpsCheckResult(true, hasDrift, localHash, remoteHash, remoteYaml, localYaml, null);
        }
        catch (Exception ex)
        {
            cfg.LastCheckedAt = DateTimeOffset.UtcNow;
            cfg.LastError = ex.Message;
            await _store.SetConfigObjectAsync(KeyPrefix + stackName, cfg, ct).ConfigureAwait(false);
            return new StackGitOpsCheckResult(false, cfg.HasDrift, null, cfg.LastRemoteHash, null, null, ex.Message);
        }
    }

    public async Task<StackGitOpsSyncResult> SyncAsync(string stackName, bool deploy, ActorKind actor,
        string? actorDetail, long? hostId = null, CancellationToken ct = default)
    {
        var check = await CheckDriftAsync(stackName, ct).ConfigureAwait(false);
        if (!check.Success || check.RemoteYaml is null)
            return new StackGitOpsSyncResult(false, false, check.RemoteHash, check.Error ?? "Failed to fetch remote YAML.");

        var validation = new ComposeSchemaValidator().Validate(check.RemoteYaml);
        if (!validation.Valid)
            return new StackGitOpsSyncResult(false, false, check.RemoteHash,
                $"Remote compose YAML has validation errors: {validation.Issues.FirstOrDefault()?.Message}");

        await _stacks.SaveAsync(stackName, check.RemoteYaml, ct, actor, actorDetail, source: "gitops",
            changeNote: $"GitOps sync ({check.RemoteHash?[..12]})").ConfigureAwait(false);

        var deployed = false;
        if (deploy)
        {
            await _stacks.DeployAsync(stackName, actor, actorDetail, hostId: hostId, ct: ct).ConfigureAwait(false);
            deployed = true;
        }

        var cfg = await GetConfigAsync(stackName, ct).ConfigureAwait(false);
        cfg.LastSyncedAt = DateTimeOffset.UtcNow;
        cfg.HasDrift = false;
        cfg.LastError = null;
        await _store.SetConfigObjectAsync(KeyPrefix + stackName, cfg, ct).ConfigureAwait(false);

        await _store.AddAuditAsync(new AuditLog
        {
            Actor = actor,
            ActorDetail = actorDetail,
            Action = "stack.gitops.sync",
            Target = stackName,
            Detail = $"hash={check.RemoteHash?[..12]}, deployed={deployed}",
            Success = true,
            Timestamp = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);

        if (deployed)
        {
            await _notifier.NotifyAsync("stack.deploy", $"GitOps synced & deployed '{stackName}'",
                $"Synced compose from {cfg.RepoUrl} ({cfg.Branch}) and deployed.", ct).ConfigureAwait(false);
        }

        return new StackGitOpsSyncResult(true, deployed, check.RemoteHash, null);
    }

    public async Task<bool> ValidateWebhookAsync(string stackName, string? githubSig, string? tokenHeader, byte[] body, CancellationToken ct = default)
    {
        var cfg = await GetConfigAsync(stackName, ct).ConfigureAwait(false);
        if (!cfg.Enabled || string.IsNullOrWhiteSpace(cfg.WebhookSecretEncrypted)) return false;
        string secret;
        try { secret = _crypto.UnprotectSecret(cfg.WebhookSecretEncrypted); }
        catch { return false; }
        return VerifyWebhookSignature(secret, githubSig, tokenHeader, body);
    }

    private async Task<string> FetchRemoteYamlAsync(StackGitOpsConfig cfg, CancellationToken ct)
    {
        var uri = ResolveRawFileUri(cfg.RepoUrl, cfg.Branch, cfg.FilePath);
        if (uri.Host.Equals("169.254.169.254", StringComparison.OrdinalIgnoreCase)
            || uri.Host.Equals("metadata.google.internal", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Blocked metadata endpoint.");

        var client = _http.CreateClient("gitops");
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("eh.DockManager-GitOps/1.0");
        if (!string.IsNullOrWhiteSpace(cfg.AuthTokenEncrypted))
        {
            try
            {
                var token = _crypto.UnprotectSecret(cfg.AuthTokenEncrypted).Trim();
                if (token.Length > 0)
                    req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
            }
            catch { }
        }

        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"GitOps fetch {uri} returned {(int)resp.StatusCode} {resp.ReasonPhrase}.");
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (text.Length > 1024 * 1024)
            throw new InvalidOperationException("Remote compose file exceeds 1 MB limit.");
        return text;
    }

    private static string NormalizeLineEndings(string s) => s.Replace("\r\n", "\n").Trim();
    private static string ComputeSha256(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
}

/// <summary>Background worker that polls GitOps-enabled stacks for drift and optional auto-deploy.</summary>
public sealed class StackGitOpsWorker : BackgroundService
{
    private readonly SqliteWalStore _store;
    private readonly StackGitOpsService _gitOps;
    private readonly ILogger<StackGitOpsWorker> _log;

    public StackGitOpsWorker(SqliteWalStore store, StackGitOpsService gitOps, ILogger<StackGitOpsWorker> log)
    {
        _store = store;
        _gitOps = gitOps;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(45), stoppingToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var stacks = await _store.GetStacksAsync(stoppingToken).ConfigureAwait(false);
                foreach (var s in stacks)
                {
                    var cfg = await _gitOps.GetConfigAsync(s.Name, stoppingToken).ConfigureAwait(false);
                    if (!cfg.Enabled || string.IsNullOrWhiteSpace(cfg.RepoUrl)) continue;
                    var interval = TimeSpan.FromMinutes(Math.Clamp(cfg.PollIntervalMinutes <= 0 ? 15 : cfg.PollIntervalMinutes, 1, 1440));
                    if (cfg.LastCheckedAt is not null && DateTimeOffset.UtcNow - cfg.LastCheckedAt.Value < interval) continue;

                    var check = await _gitOps.CheckDriftAsync(s.Name, stoppingToken).ConfigureAwait(false);
                    if (check.Success && check.HasDrift && cfg.AutoDeploy)
                    {
                        _log.LogInformation("GitOps drift detected on '{Stack}'; auto-deploying.", s.Name);
                        await _gitOps.SyncAsync(s.Name, deploy: true, ActorKind.Updater, "gitops", ct: stoppingToken)
                            .ConfigureAwait(false);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogWarning(ex, "StackGitOpsWorker tick error.");
            }

            try { await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }
}
