// File: src/eh.DockManager.Server/Security/RecommendationsEngine.cs
using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Docker;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Stacks;

namespace eh.DockManager.Server.Security;

/// <summary>
/// Evaluates live security, reliability, performance, and hygiene signals to produce contextual
/// recommendations for the active page or resource (cached briefly to stay sub-millisecond on UI navigation).
/// </summary>
public sealed class RecommendationsEngine
{
    private readonly SqliteWalStore _store;
    private readonly ComposeStackService _compose;
    private readonly DockerClientFactory _docker;
    private readonly HostMetricsCollector _hostMetrics;
    private readonly SelfUpdateService _selfUpdate;
    private readonly CertificateManager _certs;
    private readonly VaultService? _vaultService;
    private readonly ConcurrentDictionary<string, (DateTimeOffset Expires, List<RecommendationItem> Items)> _cache = new();

    private static readonly Regex SecretEnvRegex = new(
        @"(PASSWORD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CLIENT[_-]?SECRET)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public RecommendationsEngine(
        SqliteWalStore store,
        ComposeStackService compose,
        DockerClientFactory docker,
        HostMetricsCollector hostMetrics,
        SelfUpdateService selfUpdate,
        CertificateManager certs,
        VaultService? vaultService = null)
    {
        _store = store;
        _compose = compose;
        _docker = docker;
        _hostMetrics = hostMetrics;
        _selfUpdate = selfUpdate;
        _certs = certs;
        _vaultService = vaultService;
    }

    public async Task<List<RecommendationItem>> GetRecommendationsAsync(
        string? view, long? hostId, string? target, CancellationToken ct = default)
    {
        var normView = (view ?? "dashboard").Trim().ToLowerInvariant();
        var normTarget = target?.Trim() ?? string.Empty;
        var key = $"{normView}|{hostId ?? 0}|{normTarget}";
        if (_cache.TryGetValue(key, out var cached) && cached.Expires > DateTimeOffset.UtcNow)
            return cached.Items;

        var items = new List<RecommendationItem>();
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(4));
            var t = timeoutCts.Token;

            await EvaluateSecuritySignalsAsync(normView, items, t).ConfigureAwait(false);
            await EvaluateUpdateSignalsAsync(normView, items, t).ConfigureAwait(false);

            if (normView is "stacks" or "dashboard" or "updates" || !string.IsNullOrEmpty(normTarget))
                await EvaluateStackSignalsAsync(normView, normTarget, items, t).ConfigureAwait(false);

            if (normView is "containers" or "images" or "dashboard" or "monitor" or "portal")
                await EvaluateDockerSignalsAsync(normView, hostId, normTarget, items, t).ConfigureAwait(false);

            if (normView is "monitor" or "hosts" or "dashboard")
                await EvaluateHostMetricsSignalsAsync(normView, hostId, items, t).ConfigureAwait(false);

            if (normView is "settings" or "portal")
                await EvaluateSettingsSignalsAsync(items, t).ConfigureAwait(false);

            if (normView is "vault" or "dashboard" or "security" or "stacks")
                await EvaluateVaultSignalsAsync(normView, items, t).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch { }

        var deduped = items
            .GroupBy(i => i.Id, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderBy(i => i.Severity switch { "critical" => 0, "warn" => 1, _ => 2 })
            .ThenBy(i => i.Title, StringComparer.Ordinal)
            .Take(8)
            .ToList();

        _cache[key] = (DateTimeOffset.UtcNow.AddSeconds(15), deduped);
        return deduped;
    }

    private async Task EvaluateSecuritySignalsAsync(string view, List<RecommendationItem> items, CancellationToken ct)
    {
        var users = await _store.GetUsersAsync(ct).ConfigureAwait(false);
        var pendingCount = users.Count(u => u.Role == UserRole.Pending || !u.Approved);
        if (pendingCount > 0 && view is "security" or "users" or "dashboard" or "audit")
        {
            items.Add(new RecommendationItem(
                "sec.pending-users", view, null, "warn", "security",
                $"{pendingCount} pending account(s) awaiting approval",
                "External SSO users who signed in are queued as Pending until explicitly approved.",
                "Review in Users", "users",
                "List pending users and summarize what I should check before approving them."));
        }

        var adminsNo2fa = new List<string>();
        foreach (var admin in users.Where(u => u.Role == UserRole.Admin && !u.Disabled))
        {
            if (!admin.TotpEnabled)
            {
                var pks = await _store.GetPasskeysAsync(admin.Id, ct).ConfigureAwait(false);
                if (pks.Count == 0) adminsNo2fa.Add(admin.Username);
            }
        }
        if (adminsNo2fa.Count > 0 && view is "security" or "users" or "dashboard" or "settings")
        {
            items.Add(new RecommendationItem(
                "sec.admin-no-mfa", view, null, "critical", "security",
                $"Admin account(s) without MFA: {string.Join(", ", adminsNo2fa)}",
                "Enable TOTP 2FA (which also unlocks step-up confirmation on destructive actions) or register a hardware Passkey.",
                "Open Security", "security",
                "Explain how to enable TOTP and Passkeys in DockManager and why step-up verification protects destructive operations."));
        }

        var keys = await _store.GetMcpApiKeysAsync(ct).ConfigureAwait(false);
        var wildKeys = keys.Where(k => k.Enabled && (k.Scopes.Trim() is "*:*" or "*")).ToList();
        if (wildKeys.Count > 0 && view is "security" or "audit")
        {
            items.Add(new RecommendationItem(
                "sec.mcp-unrestricted", view, null, "warn", "security",
                $"{wildKeys.Count} unrestricted (*:*) MCP API key(s) active",
                $"Keys [{string.Join(", ", wildKeys.Select(k => k.Name))}] grant full cluster/container/delete access. Prefer resource-scoped keys.",
                "Review MCP keys", "security",
                "Analyze our active MCP API keys and recommend least-privilege scope strings for each."));
        }

        var staleKeys = keys.Where(k => k.Enabled && (k.LastUsedAt ?? k.CreatedAt) < DateTimeOffset.UtcNow.AddDays(-30)).ToList();
        if (staleKeys.Count > 0 && view is "security")
        {
            items.Add(new RecommendationItem(
                "sec.mcp-stale", view, null, "info", "security",
                $"{staleKeys.Count} MCP key(s) unused for 30+ days",
                $"Consider rotating or revoking idle keys ({string.Join(", ", staleKeys.Select(k => k.Name))}).",
                "Rotate / Revoke", "security",
                "Check MCP key usage and recent MCP audit activity."));
        }

        if (!_certs.IsAcmeActive && view is "security" or "settings" or "portal")
        {
            items.Add(new RecommendationItem(
                "sec.internal-ca", view, null, "info", "security",
                "Using internal Root CA certificate",
                "Trust the downloaded ca.crt on client devices or configure Let's Encrypt ACME in Settings so Passkeys and PWA install work everywhere.",
                "TLS Settings", "settings",
                "Compare internal CA trust vs Let's Encrypt ACME setup for my configured portal domain."));
        }
    }

    private async Task EvaluateUpdateSignalsAsync(string view, List<RecommendationItem> items, CancellationToken ct)
    {
        var cfg = await _selfUpdate.GetConfigAsync(ct).ConfigureAwait(false);
        if (cfg.UpdateAvailable && view is "updates" or "dashboard" or "settings")
        {
            items.Add(new RecommendationItem(
                "upd.self-available", view, "eh-dockmanager", "info", "reliability",
                $"DockManager update available ({cfg.LatestVersion ?? "new image"})",
                "Review release/image details and apply the self-update; automatic health verification rolls back on failure.",
                "Open Updates", "updates",
                "Inspect DockManager self-update status, retained rollback images, and update history."));
        }
        if (!cfg.Enabled && view is "updates")
        {
            items.Add(new RecommendationItem(
                "upd.self-disabled", view, "eh-dockmanager", "info", "hygiene",
                "DockManager scheduled self-updates are off",
                "Enable a weekly maintenance schedule with rollback retention (default 2 images) to stay patched automatically.",
                null, null,
                "Recommend a safe weekly self-update and rollback retention policy for DockManager."));
        }
    }

    private async Task EvaluateStackSignalsAsync(string view, string target, List<RecommendationItem> items, CancellationToken ct)
    {
        var metas = await _store.GetStacksAsync(ct).ConfigureAwait(false);
        var names = !string.IsNullOrWhiteSpace(target) && view == "stacks"
            ? new List<string> { target }
            : _compose.ListStackNames();

        foreach (var stackName in names.Take(12))
        {
            var meta = metas.FirstOrDefault(m => string.Equals(m.Name, stackName, StringComparison.OrdinalIgnoreCase));
            ComposeDocument? doc = null;
            try { doc = await _compose.LoadAsync(stackName, ct).ConfigureAwait(false); }
            catch { continue; }

            var usesLatest = doc.Services.Values.Any(s =>
                !string.IsNullOrWhiteSpace(s.Image) && (!s.Image.Contains(':') || s.Image.EndsWith(":latest", StringComparison.OrdinalIgnoreCase)));
            if (usesLatest && meta is { AutoUpdateEnabled: false })
            {
                items.Add(new RecommendationItem(
                    $"stk.latest-no-auto.{stackName}", view, stackName, "info", "reliability",
                    $"Stack '{stackName}' tracks :latest with auto-update disabled",
                    "Enable weekly auto-updates or pin explicit image version tags for reproducible deployments.",
                    "Open Stacks", "stacks",
                    $"Review stack '{stackName}' compose file and recommend update/tag hardening."));
            }

            if (meta is { AutoUpdateEnabled: true, RollbackOnFailure: false })
            {
                items.Add(new RecommendationItem(
                    $"stk.no-rollback.{stackName}", view, stackName, "warn", "reliability",
                    $"Stack '{stackName}' has auto-update without Rollback on failure",
                    "Enable Rollback on failure and keep at least 1–2 rollback images so unhealthy updates self-heal automatically.",
                    "Open Stacks", "stacks",
                    $"Check stack '{stackName}' auto-update settings and update history."));
            }

            if (meta is { AutoUpdateEnabled: true, KeepRollbackImages: 0 })
            {
                items.Add(new RecommendationItem(
                    $"stk.zero-keep.{stackName}", view, stackName, "info", "reliability",
                    $"Stack '{stackName}' keeps 0 rollback images",
                    "Set 'Keep rollback images' to 1–3 so you can revert a bad release in one click.",
                    "Open Stacks", "stacks",
                    $"Explain the rollback retention trade-offs for stack '{stackName}'."));
            }

            var missingHc = doc.Services.Values.Where(s => string.IsNullOrWhiteSpace(s.HealthcheckTest)).Select(s => s.Name).ToList();
            if (missingHc.Count > 0 && view == "stacks" && string.Equals(target, stackName, StringComparison.OrdinalIgnoreCase))
            {
                items.Add(new RecommendationItem(
                    $"stk.no-hc.{stackName}", view, stackName, "info", "reliability",
                    $"No compose healthcheck on: {string.Join(", ", missingHc.Take(4))}",
                    "Adding a healthcheck lets DockManager verify true application readiness during the 25s auto-update guard.",
                    null, null,
                    $"Suggest Docker Compose healthcheck definitions for the services in stack '{stackName}'."));
            }

            var plainSecrets = doc.Services.Values
                .SelectMany(s => s.Environment)
                .Where(kv => SecretEnvRegex.IsMatch(kv.Key) && !kv.Value.StartsWith("${VAULT:", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(kv.Value))
                .Select(kv => kv.Key)
                .Distinct()
                .ToList();
            if (plainSecrets.Count > 0)
            {
                items.Add(new RecommendationItem(
                    $"stk.plain-secrets.{stackName}", view, stackName, "warn", "security",
                    $"Plaintext secret-like env vars in '{stackName}': {string.Join(", ", plainSecrets.Take(3))}",
                    "Use Move Env Vars to Vault to mount credentials securely under RAM /run/secrets instead of Config.Env.",
                    "Open Stacks", "stacks",
                    $"Show how to migrate plaintext credentials in stack '{stackName}' to DockManager Vault secrets."));
            }

            var legacyVaultVars = doc.Services.Values
                .SelectMany(s => s.Environment)
                .Where(kv => kv.Value.StartsWith("${VAULT:", StringComparison.OrdinalIgnoreCase))
                .Select(kv => kv.Key)
                .Distinct()
                .ToList();
            if (legacyVaultVars.Count > 0)
            {
                items.Add(new RecommendationItem(
                    $"stk.legacy-vault-env.{stackName}", view, stackName, "info", "security",
                    $"Legacy ${{VAULT:...}} env injection in '{stackName}': {string.Join(", ", legacyVaultVars.Take(3))}",
                    "Upgrade to /run/secrets file mounts (*_FILE or --vault-exec) so plaintext never appears in docker inspect Env.",
                    "Open Stacks", "stacks",
                    $"Upgrade legacy ${{VAULT:...}} variables in '{stackName}' to Compose secrets mounts."));
            }
        }
    }

    private async Task EvaluateDockerSignalsAsync(
        string view, long? hostId, string target, List<RecommendationItem> items, CancellationToken ct)
    {
        DockerSocketClient client;
        try
        {
            client = hostId.HasValue
                ? await _docker.GetAsync(hostId.Value, ct).ConfigureAwait(false)
                : await _docker.GetDefaultAsync(ct).ConfigureAwait(false);
        }
        catch { return; }

        if (view is "containers" or "dashboard")
        {
            try
            {
                using var doc = await client.ListContainersAsync(all: true, ct).ConfigureAwait(false);
                var usedImgIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var exitedCount = 0;
                foreach (var c in doc.RootElement.EnumerateArray())
                {
                    if (c.TryGetProperty("ImageID", out var iid) && iid.GetString() is { Length: > 0 } s) usedImgIds.Add(s);
                    var st = c.TryGetProperty("State", out var sEl) ? sEl.GetString() : null;
                    if (string.Equals(st, "exited", StringComparison.OrdinalIgnoreCase)) exitedCount++;
                }
                if (exitedCount >= 3)
                {
                    items.Add(new RecommendationItem(
                        "ctr.many-exited", view, null, "info", "hygiene",
                        $"{exitedCount} stopped/exited containers present",
                        "Review exited containers and remove any obsolete leftovers to keep the host tidy.",
                        "Containers", "containers",
                        "List all stopped/exited containers and tell me which ones appear safe to remove."));
                }

                if (!string.IsNullOrWhiteSpace(target) && view == "containers")
                {
                    using var insp = await client.InspectContainerAsync(target, ct).ConfigureAwait(false);
                    if (insp.RootElement.ValueKind == JsonValueKind.Object
                        && insp.RootElement.TryGetProperty("HostConfig", out var hc))
                    {
                        if (hc.TryGetProperty("Privileged", out var priv) && priv.ValueKind == JsonValueKind.True)
                        {
                            items.Add(new RecommendationItem(
                                $"ctr.privileged.{target}", view, target, "critical", "security",
                                "Container runs in privileged mode",
                                "Privileged mode grants near-host-root access. Prefer specific Linux capabilities (cap_add) and device mounts.",
                                null, null,
                                $"Inspect container '{target}' and recommend minimal capabilities to replace privileged mode."));
                        }
                        var memLimit = hc.TryGetProperty("Memory", out var mEl) && mEl.ValueKind == JsonValueKind.Number ? mEl.GetInt64() : 0;
                        if (memLimit == 0)
                        {
                            items.Add(new RecommendationItem(
                                $"ctr.no-mem-limit.{target}", view, target, "info", "performance",
                                "No container memory limit configured",
                                "Setting a memory limit prevents a runaway process from exhausting host RAM and triggering host OOM kills.",
                                null, null,
                                $"Check container '{target}' live memory usage and suggest an appropriate memory limit."));
                        }
                    }
                }
            }
            catch { }
        }

        if (view is "images" or "dashboard")
        {
            try
            {
                using var imgs = await client.ListImagesAsync(ct).ConfigureAwait(false);
                using var ctrs = await client.ListContainersAsync(all: true, ct).ConfigureAwait(false);
                var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var c in ctrs.RootElement.EnumerateArray())
                    if (c.TryGetProperty("ImageID", out var iid) && iid.GetString() is { Length: > 0 } s) used.Add(s);

                long unusedBytes = 0;
                int unusedCount = 0;
                foreach (var img in imgs.RootElement.EnumerateArray())
                {
                    var id = img.TryGetProperty("Id", out var idEl) ? idEl.GetString() : null;
                    if (string.IsNullOrWhiteSpace(id) || used.Contains(id)) continue;
                    unusedCount++;
                    if (img.TryGetProperty("Size", out var szEl) && szEl.ValueKind == JsonValueKind.Number)
                        unusedBytes += szEl.GetInt64();
                }
                if (unusedBytes > 500L * 1024 * 1024 || unusedCount >= 8)
                {
                    var mb = unusedBytes / (1024.0 * 1024.0);
                    items.Add(new RecommendationItem(
                        "img.unused-reclaimable", view, null, "info", "hygiene",
                        $"{unusedCount} unused image(s) consuming {mb:F0} MB",
                        "Prune unused images (while keeping rollback retention configured for managed stacks) to reclaim disk space.",
                        "Open Images", "images",
                        "Inspect unused images on this host and advise which ones are safe to prune."));
                }
            }
            catch { }
        }
    }

    private async Task EvaluateHostMetricsSignalsAsync(
        string view, long? hostId, List<RecommendationItem> items, CancellationToken ct)
    {
        var resolvedId = await _hostMetrics.ResolveTargetHostIdAsync(hostId, ct).ConfigureAwait(false);
        var sample = _hostMetrics.GetLatest(resolvedId);
        if (sample is null) return;

        if (sample.Capabilities.SourceKind == "ContainerFallback" && view == "monitor")
        {
            items.Add(new RecommendationItem(
                "mon.container-fallback", view, null, "warn", "performance",
                "Host metrics running in ContainerFallback mode",
                "Mount host root read-only at /host (EHDM_HOST_ROOT=/host) to see true host mounts, physical NICs, sensors, and host processes.",
                null, null,
                "Explain how to enable HostRoot monitoring safely in docker-compose.yml."));
        }

        var (_, rules) = await _hostMetrics.GetAlertRulesAsync(hostId, ct).ConfigureAwait(false);
        var activeAlerts = _hostMetrics.EvaluateAlertItems(sample, rules);
        if (activeAlerts.Count > 0 && !rules.ForwardToWebhooks)
        {
            items.Add(new RecommendationItem(
                "mon.alerts-no-webhook", view, null, "warn", "reliability",
                $"{activeAlerts.Count} active host alert(s) without webhook forwarding",
                "Enable 'Forward triggered alerts to configured webhooks' in Monitor -> Alerts so spikes notify your team.",
                "Hosts & Webhooks", "hosts",
                "Summarize active host threshold alerts and help diagnose the root cause."));
        }

        if (sample.Mem is { UsedPercent: >= 85 })
        {
            items.Add(new RecommendationItem(
                "mon.high-mem", view, null, "warn", "performance",
                $"Host memory usage is high ({sample.Mem.UsedPercent:F1}%)",
                "Review top memory-consuming processes or containers in the Processes / Containers tabs.",
                null, null,
                "Identify which processes and containers are using the most RAM right now."));
        }
    }

    private async Task EvaluateSettingsSignalsAsync(List<RecommendationItem> items, CancellationToken ct)
    {
        var domain = await _store.GetConfigAsync("portal.domain", ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(domain) || string.Equals(domain, EhConstants.DefaultPortalDomain, StringComparison.OrdinalIgnoreCase))
        {
            items.Add(new RecommendationItem(
                "set.default-domain", "settings", null, "info", "hygiene",
                $"Using default portal domain ({EhConstants.DefaultPortalDomain})",
                "Set your LAN/custom DNS domain in Settings so TLS certificates, Passkeys, and SSO redirect URIs match your real hostname.",
                "Settings", "settings",
                "Explain how portal domain, TLS SANs, and SSO URLs work together in DockManager."));
        }

        var retention = await _store.GetConfigAsync("audit.retentionDays", ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(retention))
        {
            items.Add(new RecommendationItem(
                "set.audit-retention", "settings", null, "info", "hygiene",
                "Audit retention policy using default (90 days)",
                "Configure explicit compliance retention days under Display & Compliance settings.",
                "Settings", "settings",
                null));
        }
    }

    private async Task EvaluateVaultSignalsAsync(string view, List<RecommendationItem> items, CancellationToken ct)
    {
        if (_vaultService is null) return;
        if (_vaultService.IsSealed)
        {
            items.Add(new RecommendationItem(
                "vault.sealed", view, null, "critical", "security",
                "Secret Vault is currently sealed",
                "Unseal the Vault with your passphrase so secret-bound stacks can deploy and synchronize RAM secrets.",
                "Open Vault", "vault",
                null));
            return;
        }

        var secrets = await _vaultService.ListSecretsAsync(ct: ct).ConfigureAwait(false);
        var drifted = secrets.Where(s => s.DriftedBindingCount > 0).ToList();
        if (drifted.Count > 0)
        {
            items.Add(new RecommendationItem(
                "vault.drifted-bindings", view, null, "warn", "security",
                $"{drifted.Count} Vault secret(s) have drifted container bindings",
                $"Secrets ({string.Join(", ", drifted.Take(3).Select(s => s.Name))}) were rotated after the last container sync.",
                "Open Vault", "vault",
                "List Vault secrets with drifted bindings and explain which stacks should be synced."));
        }

        var expired = secrets.Where(s => s.IsExpired).ToList();
        if (expired.Count > 0)
        {
            items.Add(new RecommendationItem(
                "vault.expired-secrets", view, null, "critical", "security",
                $"{expired.Count} expired Vault secret(s)",
                $"Rotate expired secrets: {string.Join(", ", expired.Take(3).Select(s => s.Name))}.",
                "Open Vault", "vault",
                null));
        }
        else
        {
            var soon = secrets.Where(s => s.IsExpiringSoon || s.IsRotationDue).ToList();
            if (soon.Count > 0)
            {
                items.Add(new RecommendationItem(
                    "vault.expiring-secrets", view, null, "warn", "security",
                    $"{soon.Count} Vault secret(s) expiring or due for rotation",
                    $"Review rotation schedule for: {string.Join(", ", soon.Take(3).Select(s => s.Name))}.",
                    "Open Vault", "vault",
                    null));
            }
        }

        var cutoff = DateTimeOffset.UtcNow.AddDays(-30);
        var unusedOld = secrets.Where(s => s.BindingCount == 0 && s.CreatedAt <= cutoff).ToList();
        if (unusedOld.Count > 0)
        {
            items.Add(new RecommendationItem(
                "vault.unused-secrets", view, null, "info", "hygiene",
                $"{unusedOld.Count} unused Vault secret(s) older than 30 days",
                $"Unbound secrets: {string.Join(", ", unusedOld.Take(3).Select(s => s.Name))}. Verify whether they can be archived or removed.",
                "Open Vault", "vault",
                null));
        }
    }
}
