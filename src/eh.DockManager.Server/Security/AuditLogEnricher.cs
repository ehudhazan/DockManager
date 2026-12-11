// File: src/eh.DockManager.Server/Security/AuditLogEnricher.cs
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Security;

/// <summary>Tracks whether the current HTTP request already emitted a specific domain audit entry.</summary>
public static class AuditContext
{
    private static readonly AsyncLocal<bool[]?> CurrentFlag = new();

    public static bool[] BeginRequest()
    {
        var flag = new[] { false };
        CurrentFlag.Value = flag;
        return flag;
    }

    public static void MarkAudited()
    {
        if (CurrentFlag.Value is { Length: > 0 } flag)
            flag[0] = true;
    }

    public static void Clear() => CurrentFlag.Value = null;
}

/// <summary>Self-explained, categorized view of an <see cref="AuditLog"/> returned by audit search &amp; exports.</summary>
public sealed class EnrichedAuditLog
{
    public long Id { get; init; }
    public ActorKind Actor { get; init; }
    public string? ActorDetail { get; init; }
    public string Action { get; init; } = string.Empty;
    public string? Target { get; init; }
    public string DisplayTarget { get; init; } = string.Empty;
    public string? Detail { get; init; }
    public bool Success { get; init; }
    public DateTimeOffset Timestamp { get; init; }
    public string Category { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Explanation { get; init; } = string.Empty;
    public string Severity { get; init; } = "info";
}

/// <summary>Enriches raw <see cref="AuditLog"/> rows with categories, plain-English titles, severity, and self-contained explanations.</summary>
public static class AuditLogEnricher
{
    public sealed record CategoryDefinition(string Name, string[] ActionPrefixes);

    // Order matters: Updates & Rollbacks must match stack.update / system.self_update before generic stack. / system.,
    // and Vault & Secrets must match stack.secret. / vault. before generic stack. / system.
    public static readonly CategoryDefinition[] CategoryDefinitions =
    {
        new("Updates & Rollbacks", new[] { "stack.update.", "system.self_update.", "stack.image.prune", "container.recreate" }),
        new("Vault & Secrets", new[] { "vault.", "stack.secret." }),
        new("Stacks", new[] { "stack." }),
        new("Containers", new[] { "container.", "terminal." }),
        new("Images", new[] { "image." }),
        new("Volumes & Networks", new[] { "volume.", "network." }),
        new("Security & Auth", new[] { "auth.", "session.", "ssl.", "acme.", "security." }),
        new("Users & RBAC", new[] { "user.", "rbac." }),
        new("Kubernetes", new[] { "cluster." }),
        new("Portal & Proxy", new[] { "portal.", "webhook." }),
        new("Hosts & Registries", new[] { "host.", "registry." }),
        new("AI & MCP", new[] { "ai.", "mcp." }),
        new("System & Backup", new[] { "system.", "settings." })
    };

    public static readonly string[] Categories = CategoryDefinitions.Select(c => c.Name).ToArray();

    private static readonly Dictionary<string, (string Title, string Summary)> ActionCatalog = new(StringComparer.OrdinalIgnoreCase)
    {
        ["stack.update.check"] = ("Stack update check", "Checked stack images for newer registry digests"),
        ["stack.update.apply"] = ("Stack auto-update applied", "Pulled newer images and recreated affected stack containers"),
        ["stack.update.deferred"] = ("Stack update deferred (Vault sealed)", "Deferred stack image update while the Secret Vault is sealed"),
        ["stack.update.rollback"] = ("Stack rollback", "Rolled stack services back to a previous retained image"),
        ["stack.image.prune"] = ("Stack old image cleanup", "Evaluated and pruned old stack images beyond the rollback retention limit"),
        ["stack.deploy"] = ("Stack deploy", "Deployed or updated stack services from compose definition"),
        ["stack.save"] = ("Stack compose saved", "Saved Compose YAML/environment changes for stack"),
        ["stack.yaml.restore"] = ("Stack YAML restored", "Restored Compose YAML from a previous change-history revision"),
        ["stack.yaml.history.delete"] = ("Stack YAML history item deleted", "Deleted a saved Compose YAML change-history revision"),
        ["stack.yaml.history.clear"] = ("Stack YAML history cleared", "Deleted all saved Compose YAML change-history revisions for stack"),
        ["stack.delete"] = ("Stack deleted", "Stopped and removed stack files and configuration"),
        ["stack.autoupdate.config"] = ("Stack auto-update policy saved", "Updated stack auto-update schedule, health-guard, and image retention policy"),
        ["stack.settings"] = ("Stack settings updated", "Updated stack startup delay configuration"),
        ["stack.import"] = ("Stack imported", "Imported compose stack from remote URL"),
        ["stack.reboot_start"] = ("Stack boot delayed start", "Started stack automatically after host reboot delay"),
        ["stack.secret.save"] = ("Stack secret saved", "Encrypted and stored stack vault secret"),
        ["stack.secret.delete"] = ("Stack secret deleted", "Removed stack vault secret"),
        ["system.self_update.check"] = ("DockManager update check", "Checked container registry for a newer DockManager image"),
        ["system.self_update.config"] = ("DockManager auto-update policy saved", "Updated self-update schedule and rollback image retention count"),
        ["system.self_update.apply"] = ("DockManager self-update", "Executed container self-update helper with 25s health verification"),
        ["system.self_update.rollback"] = ("DockManager rollback", "Restored DockManager container to a retained previous image"),
        ["system.self_update.prune"] = ("DockManager old image cleanup", "Pruned superseded DockManager images beyond the rollback retention count"),
        ["container.create"] = ("Container created", "Created Docker container"),
        ["container.recreate"] = ("Container recreated", "Recreated Docker container cleanly and removed previous instance"),
        ["container.start"] = ("Container started", "Started Docker container"),
        ["container.stop"] = ("Container stopped", "Stopped Docker container"),
        ["container.restart"] = ("Container restarted", "Restarted Docker container"),
        ["container.pause"] = ("Container paused", "Paused Docker container processes"),
        ["container.unpause"] = ("Container unpaused", "Resumed paused Docker container processes"),
        ["container.kill"] = ("Container killed", "Sent kill signal to Docker container"),
        ["container.remove"] = ("Container removed", "Removed Docker container"),
        ["container.exec"] = ("Container terminal session", "Opened interactive terminal shell inside container (WebSocket)"),
        ["container.archive.upload"] = ("Container file uploaded", "Uploaded archive payload into container filesystem"),
        ["container.cve_scan"] = ("Container CVE scan", "Scanned container OS packages against OSV vulnerability database"),
        ["terminal.session.open"] = ("HTTP fallback terminal opened", "Opened interactive HTTP/SSE/long-poll terminal session"),
        ["terminal.session.close"] = ("HTTP fallback terminal closed", "Closed interactive HTTP fallback terminal session"),
        ["image.pull"] = ("Image pulled", "Pulled container image from registry"),
        ["image.build"] = ("Image built", "Built container image from Dockerfile context"),
        ["image.tag"] = ("Image tagged", "Tagged container image repository/version"),
        ["image.push"] = ("Image pushed", "Pushed container image to registry"),
        ["image.prune"] = ("Unused images pruned", "Removed unused container images from host"),
        ["image.remove"] = ("Image removed", "Deleted container image from host"),
        ["volume.create"] = ("Volume created", "Created Docker volume"),
        ["volume.remove"] = ("Volume removed", "Deleted Docker volume"),
        ["volume.prune"] = ("Unused volumes pruned", "Pruned unreferenced Docker volumes"),
        ["network.create"] = ("Network created", "Created Docker network"),
        ["network.connect"] = ("Container connected to network", "Attached container to Docker network"),
        ["network.disconnect"] = ("Container disconnected from network", "Detached container from Docker network"),
        ["network.remove"] = ("Network removed", "Deleted Docker network"),
        ["auth.login"] = ("User sign-in", "Authenticated user session"),
        ["auth.logout"] = ("User sign-out", "Ended user session and revoked active session cookie"),
        ["auth.password.change"] = ("Password rotated", "Changed account password and revoked other sessions"),
        ["auth.totp.enable"] = ("TOTP 2FA enabled", "Activated two-factor authenticator verification"),
        ["auth.totp.disable"] = ("TOTP 2FA disabled", "Removed two-factor authenticator requirement"),
        ["auth.totp.step_up"] = ("2FA step-up verified", "Confirmed TOTP step-up challenge for sensitive operation"),
        ["auth.passkey.register"] = ("Passkey registered", "Enrolled WebAuthn passkey for account"),
        ["auth.passkey.login"] = ("Passkey sign-in", "Signed in using WebAuthn passkey"),
        ["auth.passkey.delete"] = ("Passkey deleted", "Removed registered WebAuthn passkey"),
        ["session.revoke"] = ("Session revoked", "Revoked an active login session immediately"),
        ["session.revoke_all"] = ("All user sessions revoked", "Force-signed out all active sessions for user"),
        ["user.create"] = ("User created", "Provisioned local user account"),
        ["user.approve"] = ("User approved", "Approved pending account access"),
        ["user.pending"] = ("Pending SSO user queued", "Created pending SSO user awaiting administrator approval"),
        ["user.update"] = ("User updated", "Modified user role, disabled state, custom role, or team membership"),
        ["user.delete"] = ("User deleted", "Removed user account and revoked all active sessions"),
        ["rbac.role.create"] = ("Custom RBAC role created", "Created enterprise RBAC custom role with scoped permissions"),
        ["rbac.role.update"] = ("Custom RBAC role updated", "Updated enterprise RBAC role scope matrix"),
        ["rbac.role.delete"] = ("Custom RBAC role deleted", "Deleted enterprise custom RBAC role"),
        ["rbac.team.create"] = ("Team created", "Created RBAC team with shared permissions and members"),
        ["rbac.team.update"] = ("Team updated", "Updated RBAC team members, role link, or scopes"),
        ["rbac.team.delete"] = ("Team deleted", "Deleted RBAC team"),
        ["mcp.key.create"] = ("MCP API key created", "Issued scoped MCP bearer token"),
        ["mcp.key.update"] = ("MCP API key updated", "Changed MCP key scopes or enabled status"),
        ["mcp.key.rotate"] = ("MCP API key rotated", "Generated new secret token for MCP client"),
        ["mcp.key.revoke"] = ("MCP API key revoked", "Deleted MCP API key"),
        ["ai.provider.save"] = ("AI provider configured", "Saved encrypted BYOK LLM provider settings"),
        ["ai.provider.delete"] = ("AI provider deleted", "Removed BYOK LLM provider configuration"),
        ["ai.provider.test"] = ("AI provider connection tested", "Tested connectivity to configured LLM endpoint"),
        ["ai.tool_call"] = ("AI assistant MCP tool executed", "Executed MCP control-plane tool requested by AI assistant"),
        ["ai.guardrails.update"] = ("AI guardrails & limitations updated", "Updated organization AI safety guardrails, tool restrictions, and prompt limits"),
        ["ai.budget_exceeded"] = ("AI token budget limit reached", "Blocked an AI Assistant request because the configured daily or monthly token budget was exceeded"),
        ["security.oidc.save"] = ("OIDC provider updated", "Updated OAuth2/OIDC enterprise SSO configuration"),
        ["security.saml.sp.save"] = ("SAML SP config updated", "Updated SAML 2.0 Service Provider settings and certificates"),
        ["security.saml.idp.save"] = ("SAML IdP config updated", "Updated built-in SAML 2.0 Identity Provider SP allowlist"),
        ["ssl.regenerate"] = ("TLS certificate regenerated", "Generated and hot-swapped internal CA-signed TLS certificate"),
        ["acme.config"] = ("ACME settings saved", "Updated Let's Encrypt ACME certificate configuration"),
        ["acme.issue"] = ("ACME certificate issued", "Requested/renewed Let's Encrypt certificate"),
        ["settings.update"] = ("System settings updated", "Updated portal domain, LAN IP, audit retention, or default UI preferences"),
        ["system.backup"] = ("System backup downloaded", "Exported encrypted system configuration & SQLite backup archive"),
        ["system.restore"] = ("System backup restored", "Restored configuration/database backup archive and triggered restart"),
        ["portal.app.save"] = ("Portal app saved", "Created or updated Portal reverse-proxy application entry"),
        ["portal.app.delete"] = ("Portal app deleted", "Removed Portal application entry"),
        ["portal.logs.clear"] = ("Portal proxy logs cleared", "Cleared ring buffer proxy logs for Portal app"),
        ["portal.reorder"] = ("Portal apps reordered", "Updated Portal application display sort order"),
        ["portal.refresh"] = ("Portal routes refreshed", "Reconciled Portal auto-discovery and YARP reverse-proxy routes"),
        ["portal.bulk_add"] = ("Portal apps bulk-added", "Added multiple discovered apps to Portal"),
        ["host.save"] = ("Docker host saved", "Created or updated remote/local Docker host configuration"),
        ["host.delete"] = ("Docker host deleted", "Removed remote Docker host entry"),
        ["host.wake"] = ("Wake-on-LAN sent", "Sent UDP Wake-on-LAN magic packet to remote Docker host"),
        ["host.agent.enroll"] = ("Docker agent enrolled", "Issued mTLS client/server certificates for remote Docker host agent"),
        ["host.alert_rules.save"] = ("Host alert thresholds saved", "Updated CPU/memory/disk/temperature monitor alert thresholds"),
        ["host.process.signal"] = ("Host process signaled", "Sent OS signal to process on monitored host"),
        ["registry.save"] = ("Registry saved", "Saved container registry credentials"),
        ["registry.delete"] = ("Registry deleted", "Removed container registry entry"),
        ["cluster.save"] = ("Kubernetes cluster saved", "Saved Kubernetes cluster connection credentials"),
        ["cluster.delete"] = ("Kubernetes cluster deleted", "Removed Kubernetes cluster connection"),
        ["cluster.apply"] = ("Kubernetes manifest applied", "Applied YAML manifest to Kubernetes cluster"),
        ["cluster.namespace.create"] = ("Kubernetes namespace created", "Created namespace in Kubernetes cluster"),
        ["cluster.pod.delete"] = ("Kubernetes pod deleted", "Deleted pod in Kubernetes cluster"),
        ["cluster.pod.exec"] = ("Kubernetes pod terminal opened", "Opened interactive shell session in Kubernetes pod"),
        ["cluster.deployment.delete"] = ("Kubernetes deployment deleted", "Deleted deployment in Kubernetes cluster"),
        ["cluster.deployment.restart"] = ("Kubernetes deployment restarted", "Triggered rolling restart of Kubernetes deployment"),
        ["cluster.deployment.scale"] = ("Kubernetes deployment scaled", "Scaled Kubernetes deployment replica count"),
        ["cluster.deployment.set_image"] = ("Kubernetes deployment image updated", "Updated container image on Kubernetes deployment"),
        ["cluster.statefulset.restart"] = ("Kubernetes StatefulSet restarted", "Triggered rolling restart of Kubernetes StatefulSet"),
        ["webhook.save"] = ("Webhook notifier saved", "Created or updated outbound notification webhook"),
        ["webhook.delete"] = ("Webhook notifier deleted", "Removed outbound notification webhook"),
        ["webhook.test"] = ("Webhook test sent", "Dispatched test notification to webhook endpoint"),

        ["vault.secret.create"] = ("Vault secret created", "Created encrypted Vault secret"),
        ["vault.secret.update"] = ("Vault secret metadata updated", "Updated Vault secret policy or metadata"),
        ["vault.secret.rotate"] = ("Vault secret rotated", "Created new encrypted secret version"),
        ["vault.secret.rollback"] = ("Vault secret rolled back", "Promoted prior Vault secret version as active"),
        ["vault.secret.delete"] = ("Vault secret deleted", "Deleted Vault secret and cleared bindings"),
        ["vault.secret.version_prune"] = ("Vault versions pruned", "Removed older historical Vault secret versions"),
        ["vault.secret.reveal"] = ("Vault secret revealed", "Decrypted and revealed plaintext secret value"),
        ["vault.secret.reveal_denied"] = ("Vault reveal denied", "Denied attempt to reveal plaintext secret"),
        ["vault.secret.copy"] = ("Vault secret copied", "Copied revealed Vault secret value to clipboard"),
        ["vault.stack.analyze"] = ("Stack secrets analyzed", "Scanned compose YAML and .env for plaintext credentials"),
        ["vault.stack.migrate"] = ("Stack env migrated to Vault", "Moved environment variables into encrypted Vault secrets"),
        ["vault.stack.sync"] = ("Stack secrets synced", "Synchronized RAM /run/secrets mounts and hooks"),
        ["vault.binding.save"] = ("Vault binding updated", "Bound Vault secret to service delivery path"),
        ["vault.binding.delete"] = ("Vault binding removed", "Removed Vault secret service binding"),
        ["vault.container.materialize"] = ("Container secrets materialized", "Wrote encrypted secret files into RAM tmpfs"),
        ["vault.container.fetch"] = ("Container fetched Vault secret", "Container read secret via Tier 2 Pull API"),
        ["vault.container.fetch_denied"] = ("Container Vault fetch denied", "Denied container runtime secret fetch or unwrap"),
        ["vault.lease.issue"] = ("Container lease issued", "Issued Tier 2 mTLS certificate or wrapped token lease"),
        ["vault.lease.unwrap"] = ("Container unwrapped token", "Exchanged one-time wrapped token for runtime lease"),
        ["vault.lease.revoke"] = ("Container lease revoked", "Revoked active Tier 2 container certificate or token lease"),
        ["vault.seal"] = ("Vault sealed", "Cleared Vault KEK from memory"),
        ["vault.unseal"] = ("Vault unsealed", "Unlocked Vault KEK in memory"),
        ["vault.kek.rotate"] = ("Vault master KEK rotated", "Re-wrapped all secret DEKs under fresh master KEK"),
        ["vault.ca.rotate"] = ("Root CA rotated (dual-CA)", "Rotated internal Root CA with dual-CA grace window"),
        ["vault.ca.retire"] = ("Previous CA retired", "Retired legacy CA from Dual-CA trust bundle"),
        ["vault.backup.export"] = ("Vault backup exported", "Exported passphrase-encrypted .ehvault backup archive"),
        ["vault.backup.restore"] = ("Vault backup restored", "Restored Vault secrets from encrypted .ehvault archive"),
        ["vault.backup.restore_denied"] = ("Vault backup restore denied", "Rejected invalid or wrong-passphrase .ehvault restore"),
        ["vault.settings.update"] = ("Vault settings updated", "Updated Vault security, webhook, or coalescing policy")
    };

    public static IReadOnlyList<string>? ActionPrefixesForCategory(string? category)
    {
        if (string.IsNullOrWhiteSpace(category)) return null;
        var match = CategoryDefinitions.FirstOrDefault(
            c => string.Equals(c.Name, category.Trim(), StringComparison.OrdinalIgnoreCase));
        return match?.ActionPrefixes;
    }

    public static string CategorizeAction(string action)
    {
        var normalized = (action ?? string.Empty).Trim().ToLowerInvariant();
        foreach (var def in CategoryDefinitions)
        {
            if (def.ActionPrefixes.Any(p => normalized.StartsWith(p, StringComparison.Ordinal)))
                return def.Name;
        }
        return "System & Backup";
    }

    public static EnrichedAuditLog Enrich(AuditLog log) => Enrich(log, null);

    public static EnrichedAuditLog Enrich(AuditLog log, IReadOnlyDictionary<string, string>? nameLookup)
    {
        var action = log.Action ?? string.Empty;
        var category = CategorizeAction(action);
        var (title, summary) = ActionCatalog.TryGetValue(action, out var meta)
            ? meta
            : HumanizeAction(action);

        var actorLabel = FormatActor(log.Actor, log.ActorDetail);
        var displayTarget = FormatReadableTarget(action, log.Target, nameLookup);
        var targetPart = string.IsNullOrWhiteSpace(displayTarget) ? string.Empty : $" on '{displayTarget}'";
        var outcomePart = log.Success ? "succeeded" : "FAILED";
        var detailPart = string.IsNullOrWhiteSpace(log.Detail) ? string.Empty : $" Details: {log.Detail}.";
        var explanation = $"{summary}{targetPart} — triggered by {actorLabel} ({outcomePart}).{detailPart}";

        var severity = DeriveSeverity(action, log.Success);

        return new EnrichedAuditLog
        {
            Id = log.Id,
            Actor = log.Actor,
            ActorDetail = log.ActorDetail,
            Action = action,
            Target = log.Target,
            DisplayTarget = displayTarget,
            Detail = log.Detail,
            Success = log.Success,
            Timestamp = log.Timestamp,
            Category = category,
            Title = title,
            Explanation = explanation,
            Severity = severity
        };
    }

    public static bool LooksLikeRawId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var t = value.Trim();
        if (t.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            t = t["sha256:".Length..];
        if (t.Length < 12) return false;
        foreach (var ch in t)
        {
            if (!Uri.IsHexDigit(ch)) return false;
        }
        return true;
    }

    public static string ShortHash(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var t = value.Trim();
        if (t.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            t = t["sha256:".Length..];
        return t.Length <= 12 ? t : t[..12];
    }

    public static string FormatReadableTarget(string action, string? target, IReadOnlyDictionary<string, string>? nameLookup = null)
    {
        if (string.IsNullOrWhiteSpace(target)) return string.Empty;
        var trimmed = target.Trim();
        if (nameLookup is not null)
        {
            var shortId = ShortHash(trimmed);
            var cleanHex = trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)
                ? trimmed["sha256:".Length..]
                : trimmed;
            if (nameLookup.TryGetValue(trimmed, out var exactHit)
                || nameLookup.TryGetValue(cleanHex, out exactHit)
                || nameLookup.TryGetValue("sha256:" + cleanHex, out exactHit)
                || (shortId.Length >= 12 && nameLookup.TryGetValue(shortId, out exactHit)))
            {
                return LooksLikeRawId(trimmed) && !string.IsNullOrEmpty(shortId)
                    ? $"{exactHit} ({shortId})"
                    : exactHit;
            }
        }
        if (LooksLikeRawId(trimmed))
        {
            var shortId = ShortHash(trimmed);
            var lower = (action ?? string.Empty).ToLowerInvariant();
            if (lower.StartsWith("image.") || lower.StartsWith("stack.image.") || lower.StartsWith("system.self_update."))
                return $"image {shortId}";
            if (lower.StartsWith("container.") || lower.StartsWith("terminal."))
                return $"container {shortId}";
            if (lower.StartsWith("network."))
                return $"network {shortId}";
            return shortId;
        }
        return trimmed;
    }

    private static string FormatActor(ActorKind actor, string? detail)
    {
        var baseLabel = actor switch
        {
            ActorKind.WebUi => "Web UI user",
            ActorKind.Mcp => "MCP agent",
            ActorKind.Cli => "External Docker CLI",
            ActorKind.Updater => "Auto-Updater",
            ActorKind.System => "System",
            ActorKind.Container => "Container",
            _ => actor.ToString()
        };
        return string.IsNullOrWhiteSpace(detail) ? baseLabel : $"{baseLabel} ({detail})";
    }

    private static string DeriveSeverity(string action, bool success)
    {
        if (!success) return "critical";
        var lower = action.ToLowerInvariant();
        if (lower.Contains(".delete") || lower.Contains(".remove") || lower.Contains(".rollback")
            || lower.Contains(".prune") || lower.Contains(".clear") || lower == "stack.yaml.restore"
            || lower == "system.restore" || lower.Contains(".revoke")
            || lower.Contains("_denied") || lower is "vault.kek.rotate" or "vault.ca.rotate"
                or "vault.backup.export" or "vault.backup.restore" or "vault.seal")
            return "warning";
        return "info";
    }

    private static (string Title, string Summary) HumanizeAction(string action)
    {
        if (string.IsNullOrWhiteSpace(action))
            return ("Control-plane operation", "Executed server operation");
        var parts = action.Split('.', '_', '-', '/').Where(p => p.Length > 0).ToArray();
        if (parts.Length == 0)
            return (action, $"Executed {action}");
        var words = parts.Select(p => char.ToUpperInvariant(p[0]) + p[1..]).ToArray();
        var title = string.Join(' ', words);
        return (title, $"Executed {string.Join(' ', parts)}");
    }

    /// <summary>Produces a descriptive fallback action &amp; target for mutating routes without an explicit audit entry.</summary>
    public static (string Action, string Target) DeriveFromHttpRequest(string method, string path, string? detailPrefix = null)
    {
        var segments = (path ?? "/").Split('/', StringSplitOptions.RemoveEmptyEntries);
        var clean = segments.SkipWhile(s => s.Equals("api", StringComparison.OrdinalIgnoreCase)).ToArray();
        var resource = clean.Length > 0 ? clean[0].ToLowerInvariant() : "system";
        var singular = resource.EndsWith("s", StringComparison.Ordinal) && resource.Length > 3 && !resource.EndsWith("ss", StringComparison.Ordinal)
            ? resource[..^1]
            : resource;
        var verb = method.ToUpperInvariant() switch
        {
            "DELETE" => "delete",
            "PUT" or "PATCH" => "update",
            _ => clean.Length >= 3 ? clean[^1].Replace('-', '_').ToLowerInvariant() : "execute"
        };
        var action = $"{singular}.{verb}";
        var target = clean.Length >= 2 ? string.Join('/', clean.Skip(1).Take(2)) : resource;
        if (!string.IsNullOrWhiteSpace(detailPrefix))
            target = $"{detailPrefix}:{target}";
        return (action, target);
    }
}
