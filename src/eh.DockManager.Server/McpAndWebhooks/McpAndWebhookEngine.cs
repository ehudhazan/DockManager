// File: src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Docker;
using eh.DockManager.Server.Kubernetes;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Portal;
using eh.DockManager.Server.Security;
using eh.DockManager.Server.Stacks;

namespace eh.DockManager.Server.McpAndWebhooks;

/// <summary>Creates and validates scoped MCP bearer tokens (<c>ehdm_…</c>).</summary>
public sealed class McpApiKeyService
{
    private readonly SqliteWalStore _store;

    public McpApiKeyService(SqliteWalStore store) => _store = store;

    public async Task<(McpApiKey Key, string Plaintext)> CreateAsync(string name, string scopes,
        CancellationToken ct = default)
    {
        var secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var plaintext = "ehdm_" + secret;
        var key = new McpApiKey
        {
            Name = name,
            Prefix = plaintext[..Math.Min(12, plaintext.Length)],
            TokenHash = Hash(plaintext),
            Scopes = scopes,
            Enabled = true,
            CreatedAt = DateTimeOffset.UtcNow
        };
        await _store.AddMcpApiKeyAsync(key, ct).ConfigureAwait(false);
        return (key, plaintext);
    }

    /// <summary>Issues a fresh secret for an existing key (same id/name/scopes) and returns it once.</summary>
    public async Task<(McpApiKey Key, string Plaintext)?> RotateAsync(long id, CancellationToken ct = default)
    {
        var key = await _store.GetMcpApiKeyByIdAsync(id, ct).ConfigureAwait(false);
        if (key is null) return null;
        var plaintext = "ehdm_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        key.Prefix = plaintext[..Math.Min(12, plaintext.Length)];
        key.TokenHash = Hash(plaintext);
        key.Enabled = true;
        key.LastUsedAt = null;
        await _store.UpsertMcpApiKeyAsync(key, ct).ConfigureAwait(false);
        return (key, plaintext);
    }

    public async Task<McpApiKey?> ValidateAsync(string bearer, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(bearer) || !bearer.StartsWith("ehdm_", StringComparison.Ordinal)) return null;
        var key = await _store.FindMcpApiKeyByHashAsync(Hash(bearer), ct).ConfigureAwait(false);
        // A disabled/revoked key must not authenticate.
        if (key is null || !key.Enabled) return null;
        await _store.TouchMcpApiKeyAsync(key.Id, ct).ConfigureAwait(false);
        return key;
    }

    private static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)))
        .ToLowerInvariant();
}

/// <summary>JSON-RPC 2.0 Streamable HTTP endpoint implementing the Model Context Protocol tools surface.</summary>
/// <summary>
/// Parsed MCP permission scopes. Grants are separated by <c>;</c> and actions within a grant by <c>+</c>:
/// <code>
///   *:*                         everything
///   *:read                      read (and list) on every resource
///   stacks:list+read+write      named actions on one resource
///   containers:read; images:delete
///   stacks:write:nextcloud      limit a grant to a named resource instance (glob allowed)
/// </code>
/// Legacy single tokens (<c>read</c>, <c>write</c>, <c>read,write</c>) are accepted and mean
/// <c>*:read</c> / <c>*:write</c>. Action hierarchy: <c>write</c> implies <c>read</c> implies
/// <c>list</c>; <c>delete</c> is independent and must be granted explicitly.
/// </summary>
public sealed class McpScopes
{
    private readonly record struct Grant(string Resource, string Action, string Target);

    private readonly List<Grant> _grants = new();

    public string Raw { get; }

    private McpScopes(string raw) => Raw = raw;

    public IReadOnlyList<string> Describe()
        => _grants.Select(g => g.Target == "*" ? $"{g.Resource}:{g.Action}" : $"{g.Resource}:{g.Action}:{g.Target}")
            .Distinct().ToList();

    public static McpScopes Parse(string? scopes)
    {
        var parsed = new McpScopes(scopes ?? string.Empty);
        var raw = (scopes ?? string.Empty).Trim();
        if (raw.Length == 0) return parsed;

        var entries = raw.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (entries.Length <= 1 && !raw.Contains(';'))
            entries = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        foreach (var entry in entries)
        {
            var parts = entry.Split(':', 3);
            if (parts.Length == 1)
            {
                parsed._grants.Add(new Grant("*", Normalize(parts[0]), "*"));
                continue;
            }
            var resource = parts[0].Length > 0 ? parts[0].ToLowerInvariant() : "*";
            var target = parts.Length > 2 && parts[2].Length > 0 ? parts[2].ToLowerInvariant() : "*";
            foreach (var action in parts[1].Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                parsed._grants.Add(new Grant(resource, Normalize(action), target));
        }
        return parsed;
    }

    private static string Normalize(string action)
    {
        var value = action.Trim().ToLowerInvariant();
        return value.Length == 0 ? "*" : value;
    }

    /// <summary>True when the key may perform <paramref name="action"/> on <paramref name="resource"/>.</summary>
    public bool Allows(string resource, string action, string? target)
    {
        var normalized = resource.ToLowerInvariant();
        return _grants.Any(g => MatchesResource(g, normalized) && MatchesAction(g.Action, action)
                                && MatchesTarget(g.Target, target));
    }

    /// <summary>True when the key has any grant for the resource+action, ignoring the target (used for tools/list).</summary>
    public bool AllowsResourceAction(string resource, string action)
    {
        var normalized = resource.ToLowerInvariant();
        return _grants.Any(g => MatchesResource(g, normalized) && MatchesAction(g.Action, action));
    }

    /// <summary>True when every grant covering the resource is restricted to named targets.</summary>
    public bool TargetLimited(string resource)
    {
        var normalized = resource.ToLowerInvariant();
        var relevant = _grants.Where(g => MatchesResource(g, normalized)).ToList();
        return relevant.Count > 0 && relevant.TrueForAll(g => g.Target != "*");
    }

    public bool AllowsTarget(string resource, string target)
        => _grants.Any(g => MatchesResource(g, resource.ToLowerInvariant()) && MatchesTarget(g.Target, target));

    private static bool MatchesResource(Grant grant, string resource)
        => grant.Resource == "*" || grant.Resource == resource;

    private static bool MatchesAction(string granted, string requested)
    {
        if (granted == "*" || granted == requested) return true;
        // Security invariant: `reveal`, `delete`, and `backup` are NEVER implied by `list`/`read`/`write`.
        if (requested is "reveal" or "delete" or "backup") return false;
        return requested switch
        {
            "list" => granted is "read" or "write",
            "read" => granted is "write",
            _ => false
        };
    }

    private static bool MatchesTarget(string granted, string? target)
    {
        if (granted == "*") return true;
        if (string.IsNullOrEmpty(target)) return false;
        var pattern = "^" + System.Text.RegularExpressions.Regex.Escape(granted).Replace("\\*", ".*") + "$";
        return System.Text.RegularExpressions.Regex.IsMatch(target.ToLowerInvariant(), pattern,
            System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
    }

    private static readonly string[] CanonicalResources =
    {
        "stack", "container", "exec", "image", "volume", "network",
        "registry", "host", "cluster", "webhook", "portal", "user", "system", "audit", "convert", "vault"
    };

    /// <summary>Computes the effective intersection of two scope sets (used to cap AI tool permissions by both user RBAC and provider policy).</summary>
    public static string IntersectScopes(McpScopes a, McpScopes b)
    {
        if (a._grants.Any(g => g.Resource == "*" && g.Action == "*" && g.Target == "*"))
            return b.Raw;
        if (b._grants.Any(g => g.Resource == "*" && g.Action == "*" && g.Target == "*"))
            return a.Raw;

        var parts = new List<string>();
        foreach (var res in CanonicalResources)
        {
            var candidateActions = res == "vault"
                ? new[] { "list", "read", "reveal", "write", "delete", "backup" }
                : new[] { "list", "read", "write", "delete" };
            var actions = new List<string>();
            foreach (var act in candidateActions)
            {
                if (a.AllowsResourceAction(res, act) && b.AllowsResourceAction(res, act))
                    actions.Add(act);
            }
            if (actions.Count == 0) continue;
            var aTargets = a._grants.Where(g => MatchesResource(g, res)).Select(g => g.Target).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var bTargets = b._grants.Where(g => MatchesResource(g, res)).Select(g => g.Target).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (aTargets.Contains("*") && bTargets.Contains("*"))
            {
                parts.Add($"{res}:{string.Join('+', actions)}");
            }
            else
            {
                var restricted = aTargets.Contains("*") ? bTargets : aTargets;
                foreach (var t in restricted)
                    parts.Add($"{res}:{string.Join('+', actions)}:{t}");
            }
        }
        return string.Join(';', parts);
    }
}

/// <summary>JSON-RPC 2.0 Streamable HTTP endpoint implementing the Model Context Protocol tools surface.</summary>
public sealed class McpServer
{
    private const string ProtocolVersion = "2025-06-18";

    private readonly ComposeStackService _compose;
    private readonly ComposeParser _parser;
    private readonly ComposeSchemaValidator _validator;
    private readonly DockerClientFactory _docker;
    private readonly KubeClusterService _kube;
    private readonly SqliteWalStore _store;
    private readonly Portal.PortalProxyConfigurator _portal;
    private readonly Portal.PortalDiscoveryService _discovery;
    private readonly Security.CertificateManager _certs;
    private readonly Security.CryptoVault _vault;
    private readonly WebhookNotifier _notifier;
    private readonly WakeOnLanService _wol;
    private readonly ILogger<McpServer> _log;
    private readonly IServiceProvider? _services;

    public McpServer(ComposeStackService compose, ComposeParser parser, ComposeSchemaValidator validator,
        DockerClientFactory docker,
        KubeClusterService kube, SqliteWalStore store, Portal.PortalProxyConfigurator portal,
        Portal.PortalDiscoveryService discovery, Security.CertificateManager certs, Security.CryptoVault vault,
        WebhookNotifier notifier, WakeOnLanService wol, ILogger<McpServer> log,
        IServiceProvider? services = null)
    {
        _compose = compose;
        _parser = parser;
        _validator = validator;
        _docker = docker;
        _kube = kube;
        _store = store;
        _portal = portal;
        _discovery = discovery;
        _certs = certs;
        _vault = vault;
        _notifier = notifier;
        _wol = wol;
        _log = log;
        _services = services;
    }

    private T? OptionalService<T>() where T : class => _services?.GetService(typeof(T)) as T;

    /// <summary>Handles one JSON-RPC request. Returns null for notifications.</summary>
    public async Task<JsonNode?> HandleAsync(JsonElement request, McpApiKey key, CancellationToken ct)
    {
        string? id = null;
        JsonNode? idNode = null;
        if (request.TryGetProperty("id", out var idElem) && idElem.ValueKind is not JsonValueKind.Null)
        {
            idNode = JsonNode.Parse(idElem.GetRawText());
            id = idElem.ToString();
        }

        var method = request.TryGetProperty("method", out var m) ? m.GetString() : null;
        var scopes = McpScopes.Parse(key.Scopes);

        try
        {
            switch (method)
            {
                case "initialize":
                    return Result(idNode, new JsonObject
                    {
                        ["protocolVersion"] = ProtocolVersion,
                        ["capabilities"] = new JsonObject { ["tools"] = new JsonObject { ["listChanged"] = false } },
                        ["serverInfo"] = new JsonObject { ["name"] = "eh.DockManager", ["version"] = "1.0.0" },
                        ["_meta"] = new JsonObject
                        {
                            ["key"] = key.Name,
                            ["scopes"] = new JsonArray(scopes.Describe().Select(s => (JsonNode)JsonValue.Create(s)!).ToArray())
                        }
                    });

                case "notifications/initialized":
                case "notifications/cancelled":
                    return null;

                case "ping":
                    return Result(idNode, new JsonObject());

                case "tools/list":
                    return Result(idNode, new JsonObject
                    {
                        ["tools"] = ToolDefinitions(scopes),
                        ["_meta"] = new JsonObject { ["key"] = key.Name, ["scopes"] = scopes.Raw }
                    });

                case "tools/call":
                {
                    var audited = new System.Runtime.CompilerServices.StrongBox<bool>(false);
                    var response = await CallToolAsync(request, idNode, key, scopes, audited, ct).ConfigureAwait(false);
                    await AuditUnloggedToolCallAsync(request, key, response, audited.Value, ct).ConfigureAwait(false);
                    return response;
                }

                default:
                    return Error(idNode, -32601, $"Method '{method}' not found.");
            }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "MCP tool execution failed for {Method}.", method);
            return Error(idNode, -32603, ex.Message);
        }
    }

    /// <summary>
    /// Read/list tools and rejected calls have no bespoke audit row; record them here so every
    /// MCP key's activity (including read-only agents) is visible in the Activity log.
    /// Dry-run previews of destructive tools stay unaudited by design.
    /// </summary>
    private async Task AuditUnloggedToolCallAsync(JsonElement request, McpApiKey key, JsonNode? response,
        bool alreadyAudited, CancellationToken ct)
    {
        try
        {
            if (alreadyAudited) return;
            if (!request.TryGetProperty("params", out var p)) return;
            var toolName = p.TryGetProperty("name", out var n) ? n.GetString() : null;
            if (string.IsNullOrEmpty(toolName) || !Access.TryGetValue(toolName, out var access)) return;
            var error = (response as JsonObject)?["error"] as JsonObject;
            var isRead = access.Action is "read" or "list";
            if (!isRead && error is null) return;

            string? detail = null;
            if (p.TryGetProperty("arguments", out var a) && a.ValueKind == JsonValueKind.Object)
            {
                var raw = a.GetRawText();
                detail = raw.Length > 300 ? raw[..300] + "…" : raw;
            }
            if (error is not null)
                detail = $"error {error["code"]}: {error["message"]}" + (detail is null ? "" : $" | args={detail}");

            string? target = null;
            if (access.TargetArg is not null && p.TryGetProperty("arguments", out var ta)
                && ta.ValueKind == JsonValueKind.Object && ta.TryGetProperty(access.TargetArg, out var tv))
                target = tv.ValueKind == JsonValueKind.String ? tv.GetString() : tv.ToString();

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.Mcp,
                ActorDetail = key.Name,
                Action = $"{access.Resource}.{toolName}",
                Target = target,
                Detail = detail,
                Success = error is null,
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Failed to audit MCP tool call.");
        }
    }

    private async Task<JsonNode?> CallToolAsync(JsonElement request, JsonNode? idNode, McpApiKey key,
        McpScopes scopes, System.Runtime.CompilerServices.StrongBox<bool> audited, CancellationToken ct)
    {
        if (!request.TryGetProperty("params", out var p)) return Error(idNode, -32602, "Missing params.");

        var toolName = p.TryGetProperty("name", out var n) ? n.GetString() : null;
        var args = p.TryGetProperty("arguments", out var a) && a.ValueKind == JsonValueKind.Object ? a : default;

        if (string.IsNullOrEmpty(toolName)) return Error(idNode, -32602, "Missing tool name.");
        if (!Access.TryGetValue(toolName, out var access))
            return Error(idNode, -32602, $"Unknown tool '{toolName}'.");

        string Arg(string name) => args.ValueKind == JsonValueKind.Object && args.TryGetProperty(name, out var v)
            ? (v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.ToString())
            : "";
        int ArgInt(string name) => args.ValueKind == JsonValueKind.Object && args.TryGetProperty(name, out var v)
            && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : 0;
        long? ArgNullableLong(string name)
        {
            if (args.ValueKind != JsonValueKind.Object || !args.TryGetProperty(name, out var v)
                || v.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
                return null;
            if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n)) return n;
            if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), out var parsed)) return parsed;
            return -1;
        }
        bool ArgBool(string name) => args.ValueKind == JsonValueKind.Object && args.TryGetProperty(name, out var v)
            && (v.ValueKind == JsonValueKind.True
                || (v.ValueKind == JsonValueKind.String && bool.TryParse(v.GetString(), out var b) && b));
        string[] ArgArray(string name) => args.ValueKind == JsonValueKind.Object && args.TryGetProperty(name, out var v)
            && v.ValueKind == JsonValueKind.Array
                ? v.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString() ?? "" : x.ToString()).ToArray()
                : Array.Empty<string>();

        var requestedHostId = ArgNullableLong("hostId");

        var resource = access.Resource;
        var action = access.Action;
        var target = access.TargetArg is null ? null : Arg(access.TargetArg);
        // Hard-block MCP & AI access to plaintext secret reveal and Vault key/archive backups, even for '*:*' keys.
        if (IsVaultActionBlockedForMcp(resource, action))
        {
            return Error(idNode, -32003,
                $"Security policy forbids MCP/AI agents from executing 'vault:{action}', even with '*:*' keys.");
        }

        // container_action can also remove a container; that needs the independent `delete` grant.
        if (toolName == "container_action" && string.Equals(Arg("action"), "remove", StringComparison.OrdinalIgnoreCase))
            action = "delete";

        var permitted = scopes.Allows(resource, action, target);
        if (permitted && resource is "container" or "exec" && access.TargetArg == "id"
            && scopes.TargetLimited(resource) && !string.IsNullOrWhiteSpace(target))
        {
            // Canonicalise container IDs/names so passing a hex ID cannot bypass a name-based target scope.
            try
            {
                var (client, _) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is not null)
                {
                    using var inspected = await client.InspectContainerAsync(target, ct).ConfigureAwait(false);
                    if (inspected.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        var canonName = inspected.RootElement.TryGetProperty("Name", out var cn)
                            ? cn.GetString()?.TrimStart('/') : null;
                        var canonId = inspected.RootElement.TryGetProperty("Id", out var ci)
                            ? ci.GetString() : null;
                        permitted = (canonName is not null && scopes.Allows(resource, action, canonName))
                                 || (canonId is not null && scopes.Allows(resource, action, canonId));
                    }
                }
            }
            catch { /* fall back to the raw target check above */ }
        }

        if (!permitted)
        {
            var scopeHint = $"{resource}:{action}" + (access.TargetArg is null ? "" : ":<name>");
            return Error(idNode, -32003,
                $"Key '{key.Name}' is not permitted to {action} {resource}" +
                (access.TargetArg is null ? "." : $" '{target}'.") +
                $" Grant '{scopeHint}' (or '*:*') on the key to allow it.");
        }

        async Task Audit(string actionName, string? targetName, string? detail, bool success = true)
        {
            audited.Value = true;
            await _store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.Mcp,
                ActorDetail = key.Name,
                Action = actionName,
                Target = targetName,
                Detail = detail,
                Success = success,
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);
        }

        switch (toolName)
        {
            // ── Stacks ───────────────────────────────────────────────────────
            case "list_stacks":
            {
                var stacks = await _store.GetStacksAsync(ct).ConfigureAwait(false);
                var names = _compose.ListStackNames();
                var containersByProject = new Dictionary<string, List<(string Name, string State, string Status)>>(StringComparer.OrdinalIgnoreCase);
                var containersByName = new Dictionary<string, (string State, string Status)>(StringComparer.OrdinalIgnoreCase);
                var dockerReachable = false;
                try
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(TimeSpan.FromMilliseconds(1500));
                    var (client, _) = await ResolveDockerAsync(requestedHostId, timeout.Token).ConfigureAwait(false);
                    if (client is not null)
                    {
                        using var cdoc = await client.ListContainersAsync(true, timeout.Token).ConfigureAwait(false);
                        dockerReachable = true;
                        if (cdoc.RootElement.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var item in cdoc.RootElement.EnumerateArray())
                            {
                                var cState = item.TryGetProperty("State", out var st) ? st.GetString() ?? "" : "";
                                var cStatus = item.TryGetProperty("Status", out var stx) ? stx.GetString() ?? "" : "";
                                string? primaryName = null;
                                if (item.TryGetProperty("Names", out var namesEl) && namesEl.ValueKind == JsonValueKind.Array)
                                {
                                    foreach (var nameItem in namesEl.EnumerateArray())
                                    {
                                        var clean = nameItem.GetString()?.TrimStart('/');
                                        if (string.IsNullOrEmpty(clean)) continue;
                                        primaryName ??= clean;
                                        containersByName[clean] = (cState, cStatus);
                                    }
                                }
                                if (item.TryGetProperty("Labels", out var labelsEl) && labelsEl.ValueKind == JsonValueKind.Object
                                    && labelsEl.TryGetProperty(EhConstants.ComposeProjectLabel, out var projEl)
                                    && projEl.GetString() is { Length: > 0 } proj)
                                {
                                    if (!containersByProject.TryGetValue(proj, out var list))
                                    {
                                        list = new List<(string, string, string)>();
                                        containersByProject[proj] = list;
                                    }
                                    list.Add((primaryName ?? proj, cState, cStatus));
                                }
                            }
                        }
                    }
                }
                catch { /* best effort: fall back to stored state */ }

                var array = new JsonArray();
                foreach (var name in names)
                {
                    var meta = stacks.FirstOrDefault(s => s.Name == name);
                    var effectiveState = meta?.State ?? StackState.Unknown;
                    if (dockerReachable)
                    {
                        var matched = new List<(string State, string Status)>();
                        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        if (containersByProject.TryGetValue(name, out var projList))
                        {
                            foreach (var (cn, cs, cst) in projList)
                                if (seen.Add(cn)) matched.Add((cs, cst));
                        }
                        int serviceCount = 0;
                        try
                        {
                            var doc = await _compose.LoadAsync(name, ct).ConfigureAwait(false);
                            serviceCount = doc.Services.Count;
                            foreach (var svc in doc.Services.Values)
                            {
                                var explicitName = svc.ContainerName ?? $"{name}-{svc.Name}";
                                if (containersByName.TryGetValue(explicitName, out var info) && seen.Add(explicitName))
                                    matched.Add(info);
                                else if (containersByName.TryGetValue($"{name}-{svc.Name}-1", out var info1) && seen.Add($"{name}-{svc.Name}-1"))
                                    matched.Add(info1);
                            }
                        }
                        catch { }

                        if (matched.Count > 0)
                        {
                            var runningCount = matched.Count(x => x.State.Equals("running", StringComparison.OrdinalIgnoreCase));
                            var badCount = matched.Count(x =>
                                x.Status.Contains("(unhealthy)", StringComparison.OrdinalIgnoreCase)
                                || x.State.Equals("restarting", StringComparison.OrdinalIgnoreCase)
                                || x.State.Equals("dead", StringComparison.OrdinalIgnoreCase));
                            var expectedTotal = Math.Max(serviceCount, matched.Count);
                            effectiveState = runningCount == 0 && badCount == 0
                                ? StackState.Stopped
                                : badCount > 0
                                    ? StackState.Degraded
                                    : runningCount < expectedTotal
                                        ? StackState.Partial
                                        : StackState.Running;
                        }
                        else if (effectiveState is StackState.Running or StackState.Partial or StackState.Degraded)
                        {
                            effectiveState = StackState.Stopped;
                        }
                    }
                    array.Add(new JsonObject
                    {
                        ["name"] = name,
                        ["state"] = effectiveState.ToString(),
                        ["autoUpdate"] = meta?.AutoUpdateEnabled ?? false,
                        ["updateCount"] = meta?.UpdateCount ?? 0
                    });
                }
                var filtered = FilterTargets(scopes, "stack", array, "name");
                return TextResult(idNode, PaginateList(filtered, args, 500, ["name"], ["state"]).ToJsonString());
            }

            case "list_app_templates":
            {
                var httpFactory = OptionalService<IHttpClientFactory>();
                var templates = httpFactory is not null
                    ? await AppTemplateCatalog.ListAllAsync(_store, httpFactory, ct).ConfigureAwait(false)
                    : AppTemplateCatalog.BuiltIn.ToList();
                var catFilter = Arg("category")?.Trim();
                var qFilter = Arg("filter")?.Trim();
                var arr = new JsonArray();
                foreach (var t in templates)
                {
                    if (!string.IsNullOrEmpty(catFilter) && !t.Category.Equals(catFilter, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (!string.IsNullOrEmpty(qFilter)
                        && !t.Id.Contains(qFilter, StringComparison.OrdinalIgnoreCase)
                        && !t.Name.Contains(qFilter, StringComparison.OrdinalIgnoreCase)
                        && !t.Category.Contains(qFilter, StringComparison.OrdinalIgnoreCase)
                        && !t.Description.Contains(qFilter, StringComparison.OrdinalIgnoreCase))
                        continue;
                    var vars = new JsonArray();
                    foreach (var v in t.Variables)
                    {
                        vars.Add(new JsonObject
                        {
                            ["key"] = v.Key,
                            ["label"] = v.Label,
                            ["defaultValue"] = v.DefaultValue,
                            ["isSecret"] = v.IsSecret,
                            ["hint"] = v.Hint
                        });
                    }
                    arr.Add(new JsonObject
                    {
                        ["id"] = t.Id,
                        ["name"] = t.Name,
                        ["category"] = t.Category,
                        ["description"] = t.Description,
                        ["defaultStackName"] = t.DefaultStackName,
                        ["variables"] = vars
                    });
                }
                return TextResult(idNode, new JsonObject { ["count"] = arr.Count, ["templates"] = arr }.ToJsonString());
            }

            case "render_app_template":
            {
                var templateId = Arg("id")?.Trim();
                if (string.IsNullOrWhiteSpace(templateId))
                    return Error(idNode, -32602, "Template 'id' is required (call list_app_templates to browse available IDs).");
                var httpFactory = OptionalService<IHttpClientFactory>();
                var templates = httpFactory is not null
                    ? await AppTemplateCatalog.ListAllAsync(_store, httpFactory, ct).ConfigureAwait(false)
                    : AppTemplateCatalog.BuiltIn.ToList();
                var tpl = templates.FirstOrDefault(t => t.Id.Equals(templateId, StringComparison.OrdinalIgnoreCase));
                if (tpl is null)
                    return Error(idNode, -32602, $"Unknown app template '{templateId}'.");
                var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (args.ValueKind == JsonValueKind.Object
                    && args.TryGetProperty("variables", out var varsEl)
                    && varsEl.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in varsEl.EnumerateObject())
                        values[prop.Name] = prop.Value.ValueKind == JsonValueKind.String ? (prop.Value.GetString() ?? "") : prop.Value.ToString();
                }
                var renderedYaml = AppTemplateCatalog.Render(tpl, values);
                return TextResult(idNode, new JsonObject
                {
                    ["id"] = tpl.Id,
                    ["name"] = tpl.Name,
                    ["defaultStackName"] = tpl.DefaultStackName,
                    ["yaml"] = renderedYaml
                }.ToJsonString());
            }

            case "get_stack":
            {
                var name = Arg("name");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var path = _compose.ComposePath(name);
                var yaml = File.Exists(path) ? await File.ReadAllTextAsync(path, ct).ConfigureAwait(false) : "";
                var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false);
                var revision = ComputeContentRevision(yaml);
                var obj = new JsonObject
                {
                    ["name"] = name,
                    ["yaml"] = yaml,
                    ["revision"] = revision,
                    ["meta"] = meta?.ToString()
                };
                if (requestedHostId.HasValue) obj["hostId"] = requestedHostId.Value;
                return TextResult(idNode, obj.ToJsonString());
            }

            case "validate_stack":
            {
                var yaml = Arg("yaml");
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(yaml) && !string.IsNullOrWhiteSpace(name))
                {
                    var path = _compose.ComposePath(name);
                    if (!File.Exists(path)) return Error(idNode, -32602, $"Stack '{name}' not found.");
                    yaml = await File.ReadAllTextAsync(path, ct).ConfigureAwait(false);
                }
                if (string.IsNullOrWhiteSpace(yaml))
                    return Error(idNode, -32602, "Provide 'yaml' to validate, or a saved stack 'name'.");

                var validation = _validator.Validate(yaml);
                var issues = new JsonArray(validation.Issues.Select(issue => (JsonNode)new JsonObject
                {
                    ["line"] = issue.Line,
                    ["column"] = issue.Column,
                    ["message"] = issue.Message,
                    ["severity"] = issue.Severity,
                    ["path"] = issue.Path
                }).ToArray());
                return TextResult(idNode, new JsonObject
                {
                    ["valid"] = validation.Valid,
                    ["name"] = validation.Name is null ? null : JsonValue.Create(validation.Name),
                    ["serviceCount"] = validation.ServiceCount,
                    ["issues"] = issues
                }.ToJsonString(), !validation.Valid);
            }

            case "deploy_stack":
            {
                var name = Arg("name");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var result = await _compose.DeployAsync(name, ActorKind.Mcp, key.Name, hostId: requestedHostId, ct: ct).ConfigureAwait(false);
                await _notifier.NotifyAsync("stack.deploy", $"Stack '{name}' deployed",
                    result.Success ? "Deploy succeeded." : result.Error!, result, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(result), !result.Success);
            }

            case "save_stack":
            {
                var name = Arg("name");
                var yaml = Arg("yaml");
                if (string.IsNullOrWhiteSpace(yaml)) return Error(idNode, -32602, "yaml is required.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var expectedRevision = Arg("expectedRevision");
                if (!string.IsNullOrWhiteSpace(expectedRevision))
                {
                    var path = _compose.ComposePath(name);
                    var currentYaml = File.Exists(path) ? await File.ReadAllTextAsync(path, ct).ConfigureAwait(false) : "";
                    var actualRevision = ComputeContentRevision(currentYaml);
                    if (!string.Equals(expectedRevision.Trim(), actualRevision, StringComparison.OrdinalIgnoreCase))
                        return Error(idNode, -32602, $"Conflict: stack '{name}' was modified concurrently (expectedRevision={expectedRevision}, actualRevision={actualRevision}).");
                }
                var doc = await _compose.SaveAsync(name, yaml, ct, ActorKind.Mcp, key.Name, "save").ConfigureAwait(false);
                var newRevision = ComputeContentRevision(yaml);
                await Audit("stack.save", name, requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, new JsonObject
                {
                    ["saved"] = true,
                    ["revision"] = newRevision,
                    ["services"] = new JsonArray(doc.Services.Keys.Select(s => (JsonNode)JsonValue.Create(s)!).ToArray())
                }.ToJsonString());
            }

            case "delete_stack":
            {
                var name = Arg("name");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                if (!ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "delete_stack",
                        name,
                        hostId = requestedHostId,
                        message = $"Dry run: pass confirm: true to delete stack '{name}' and its files."
                    }));
                }
                await _compose.DeleteAsync(name, ct).ConfigureAwait(false);
                await Audit("stack.delete", name, requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, $"Stack '{name}' deleted.");
            }

            case "stack_action":
            {
                var name = Arg("name");
                var actionName = Arg("action");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                switch (actionName)
                {
                    case "start": await _compose.StartStackAsync(name, ActorKind.Mcp, ct, requestedHostId).ConfigureAwait(false); break;
                    case "stop": await _compose.StopStackAsync(name, ActorKind.Mcp, ct, requestedHostId).ConfigureAwait(false); break;
                    case "restart": await _compose.RestartStackAsync(name, ActorKind.Mcp, ct, requestedHostId).ConfigureAwait(false); break;
                    case "down": await _compose.DownStackAsync(name, ActorKind.Mcp, ct, requestedHostId).ConfigureAwait(false); break;
                    case "update":
                        var updated = await _compose.AutoUpdateAsync(name, ct, requestedHostId, ActorKind.Mcp, key.Name).ConfigureAwait(false);
                        await Audit("stack.update", name, null, updated.Success);
                        return TextResult(idNode, JsonSerializer.Serialize(updated), !updated.Success);
                    default: return Error(idNode, -32602, $"Unknown stack action '{actionName}'.");
                }
                await Audit("stack." + actionName, name, null);
                return TextResult(idNode, $"Stack '{name}' {actionName} completed.");
            }

            case "set_stack_settings":
            {
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                var settingsEl = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("settings", out var se) && se.ValueKind == JsonValueKind.Object
                    ? se
                    : args;
                var delay = 0;
                if (settingsEl.ValueKind == JsonValueKind.Object
                    && settingsEl.TryGetProperty("startDelayAfterRebootSeconds", out var dEl)
                    && dEl.ValueKind == JsonValueKind.Number)
                    delay = Math.Clamp(dEl.GetInt32(), 0, 86400);
                var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? new StackMeta { Name = name };
                meta.StartDelayAfterRebootSeconds = delay;
                await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
                await Audit("stack.settings", name, $"startDelayAfterRebootSeconds={delay}");
                return TextResult(idNode, JsonSerializer.Serialize(new { saved = true, name, startDelayAfterRebootSeconds = delay }));
            }

            case "set_stack_autoupdate":
            {
                var name = Arg("name");
                var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? new StackMeta { Name = name };
                meta.AutoUpdateEnabled = ArgBool("enabled");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("intervalMinutes", out _))
                    meta.AutoUpdateIntervalMinutes = ArgInt("intervalMinutes");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("pruneOldImages", out _))
                    meta.PruneOldImages = ArgBool("pruneOldImages");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("keepRollbackImages", out _))
                    meta.KeepRollbackImages = Math.Clamp(ArgInt("keepRollbackImages"), 0, 10);
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("rollbackOnFailure", out _))
                    meta.RollbackOnFailure = ArgBool("rollbackOnFailure");
                if (meta.AutoUpdateEnabled && meta.ScheduleBaselineAt is null)
                    meta.ScheduleBaselineAt = DateTimeOffset.UtcNow;
                await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
                await Audit("stack.autoupdate", name, meta.AutoUpdateEnabled ? $"enabled (keepRollback={meta.KeepRollbackImages})" : "disabled");
                return TextResult(idNode, JsonSerializer.Serialize(new { saved = true, name, meta.AutoUpdateEnabled, meta.KeepRollbackImages }));
            }

            case "check_stack_updates":
            {
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var check = await _compose.CheckUpdatesAsync(name, ActorKind.Mcp, key.Name, requestedHostId, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(check), check.Error is not null);
            }

            case "get_stack_update_history":
            {
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                var limit = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("limit", out _)
                    ? Math.Clamp(ArgInt("limit"), 1, 200) : 50;
                var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false);
                var history = await _store.QueryUpdateHistoryAsync("stack", name, null, limit, ct).ConfigureAwait(false);
                var rollbackImages = await _compose.GetRetainedRollbackImagesAsync(name, requestedHostId, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new { name, meta, rollbackImages, history }));
            }

            case "rollback_stack":
            {
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var imageId = string.IsNullOrWhiteSpace(Arg("imageId")) ? null : Arg("imageId");
                var serviceName = string.IsNullOrWhiteSpace(Arg("serviceName")) ? null : Arg("serviceName");
                if (!ArgBool("confirm"))
                {
                    var available = await _compose.GetRetainedRollbackImagesAsync(name, requestedHostId, ct).ConfigureAwait(false);
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "rollback_stack",
                        name,
                        imageId,
                        serviceName,
                        availableRollbackImages = available,
                        message = $"Dry run: pass confirm: true to roll back stack '{name}'."
                    }));
                }
                var ok = await _compose.RollbackAsync(name, ct, requestedHostId, imageId, serviceName, ActorKind.Mcp, key.Name).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new { ok, name, imageId, serviceName }), !ok);
            }

            // ── Converters ───────────────────────────────────────────────────
            case "convert_docker_run":
            {
                var doc = new DockerRunConverter().Convert(Arg("command"));
                return TextResult(idNode, _parser.Serialize(doc));
            }

            case "convert_compose_to_k8s":
            {
                var yaml = Arg("yaml");
                if (string.IsNullOrWhiteSpace(yaml))
                {
                    var doc = await _compose.LoadAsync(Arg("stack"), ct).ConfigureAwait(false);
                    return TextResult(idNode, new K8sConverter().ToYaml(doc));
                }
                return TextResult(idNode, new K8sConverter().ToYaml(_parser.Parse(yaml, "converted")));
            }

            // ── Vault (strictly metadata-only & sync; never plaintext) ──────
            case "list_vault_secrets":
            {
                var vaultSvc = OptionalService<Security.VaultService>();
                if (vaultSvc is null) return Error(idNode, -32603, "Vault service is unavailable.");
                var scopeFilter = Arg("scope");
                var stackFilter = Arg("stack");
                var healthFilter = Arg("health");
                var list = await vaultSvc.ListSecretsAsync(
                    string.IsNullOrWhiteSpace(scopeFilter) ? null : scopeFilter,
                    string.IsNullOrWhiteSpace(stackFilter) ? null : stackFilter,
                    null,
                    string.IsNullOrWhiteSpace(healthFilter) ? null : healthFilter,
                    Arg("query"),
                    ct).ConfigureAwait(false);
                if (scopes.TargetLimited("vault"))
                {
                    list = list.Where(s =>
                    {
                        var t = Security.RbacService.VaultTarget(s.Scope, s.StackName, s.Name);
                        return scopes.Allows("vault", "list", t);
                    }).ToList();
                }
                return TextResult(idNode, JsonSerializer.Serialize(list));
            }

            case "sync_stack_secrets":
            {
                var vaultSvc = OptionalService<Security.VaultService>();
                if (vaultSvc is null) return Error(idNode, -32603, "Vault service is unavailable.");
                var stack = Arg("stack");
                if (string.IsNullOrWhiteSpace(stack))
                    return Error(idNode, -32602, "Argument 'stack' is required.");
                var res = await vaultSvc.SyncStackAsync(stack, ActorKind.Mcp, key.Name, requestedHostId,
                    runHooks: true, ct: ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(res));
            }

            // ── Containers ───────────────────────────────────────────────────
            case "list_containers":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                using var doc = await client.ListContainersAsync(true, ct).ConfigureAwait(false);
                var array = new JsonArray(doc.RootElement.EnumerateArray()
                    .Select(e => (JsonNode)JsonNode.Parse(e.GetRawText())!).ToArray());
                var filtered = FilterTargets(scopes, "container", array, "Names", "Id");
                return TextResult(idNode, PaginateList(filtered, args, 500, ["Names", "Id", "Image"], ["State", "Status"]).ToJsonString());
            }

            case "get_container":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                using var doc = await client.InspectContainerAsync(Arg("id"), ct).ConfigureAwait(false);
                return TextResult(idNode, doc.RootElement.GetRawText());
            }

            case "container_action":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var containerAction = Arg("action");
                if (containerAction == "remove" && !ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "container_action.remove",
                        id,
                        hostId = requestedHostId,
                        message = $"Dry run: pass confirm: true to remove container '{id}'."
                    }));
                }
                switch (containerAction)
                {
                    case "start":
                        if (OptionalService<Security.VaultService>() is { } vsStart)
                            await vsStart.EnsureContainerMaterializedAsync(client, id, requestedHostId, ActorKind.Mcp, key.Name, ct).ConfigureAwait(false);
                        await client.StartContainerAsync(id, ct).ConfigureAwait(false);
                        break;
                    case "stop": await client.StopContainerAsync(id, 10, ct).ConfigureAwait(false); break;
                    case "restart":
                        if (OptionalService<Security.VaultService>() is { } vsRestart)
                            await vsRestart.EnsureContainerMaterializedAsync(client, id, requestedHostId, ActorKind.Mcp, key.Name, ct).ConfigureAwait(false);
                        await client.RestartContainerAsync(id, 10, ct).ConfigureAwait(false);
                        break;
                    case "remove": await client.RemoveContainerAsync(id, true, true, ct).ConfigureAwait(false); break;
                    case "pause": await client.PauseContainerAsync(id, ct).ConfigureAwait(false); break;
                    case "unpause": await client.UnpauseContainerAsync(id, ct).ConfigureAwait(false); break;
                    default: return Error(idNode, -32602, "Unknown container action.");
                }
                await Audit("container." + containerAction, id, requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, $"Container '{id}' {containerAction} completed.");
            }

            case "get_container_logs":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var tail = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("tail", out _) ? ArgInt("tail") : 200;
                var timestamps = args.ValueKind != JsonValueKind.Object || !args.TryGetProperty("timestamps", out _) || ArgBool("timestamps");
                long? sinceUnix = ParseUnixSeconds(Arg("since"));
                long? untilUnix = ParseUnixSeconds(Arg("until"));
                var grep = Arg("grep");

                await using var stream = await client.GetLogsStreamAsync(id, false, tail, timestamps, ct, sinceUnix, untilUnix).ConfigureAwait(false);
                var sb = new StringBuilder();
                await foreach (var (_, data) in DockerStreamDemuxer.DemuxAsync(stream, ct).ConfigureAwait(false))
                    sb.Append(Encoding.UTF8.GetString(data));
                var text = sb.ToString();
                if (text.Length == 0)
                {
                    await using var raw = await client.GetLogsStreamAsync(id, false, tail, timestamps, ct, sinceUnix, untilUnix).ConfigureAwait(false);
                    using var reader = new StreamReader(raw);
                    text = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                }
                if (!string.IsNullOrEmpty(grep))
                {
                    var lines = text.Split('\n')
                        .Where(l => l.Contains(grep, StringComparison.OrdinalIgnoreCase));
                    text = string.Join('\n', lines);
                }
                const int maxLogBytes = 64 * 1024;
                var bytes = Encoding.UTF8.GetBytes(text);
                if (bytes.Length > maxLogBytes)
                {
                    text = Encoding.UTF8.GetString(bytes, bytes.Length - maxLogBytes, maxLogBytes)
                         + "\n[truncated: true — log output capped at 64 KB]";
                }
                return TextResult(idNode, text);
            }

            case "exec_command":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var command = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("command", out var cmd)
                    && cmd.ValueKind == JsonValueKind.Array
                        ? cmd.EnumerateArray().Select(x => x.GetString() ?? "").ToList()
                        : new List<string> { "sh", "-c", Arg("command") };
                var env = ArgArray("env");
                var workdir = Arg("workdir");
                var user = Arg("user");
                int? timeoutSeconds = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("timeoutSeconds", out _)
                    ? ArgInt("timeoutSeconds")
                    : null;
                string? stdin = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("stdin", out var stdinProp)
                    && stdinProp.ValueKind != JsonValueKind.Null
                    ? (stdinProp.ValueKind == JsonValueKind.String ? stdinProp.GetString() : stdinProp.ToString())
                    : null;

                var result = await client.RunCommandDetailedAsync(id, command, env, workdir, user, stdin, timeoutSeconds, ct)
                    .ConfigureAwait(false);
                await Audit("container.exec", id, string.Join(' ', command), result.ExitCode == 0 && !result.TimedOut);
                return TextResult(idNode, new JsonObject
                {
                    ["exitCode"] = result.ExitCode,
                    ["stdout"] = result.Stdout,
                    ["stderr"] = result.Stderr,
                    ["output"] = result.Output,
                    ["timedOut"] = result.TimedOut,
                    ["truncated"] = result.Truncated
                }.ToJsonString(), isError: false);
            }

            // ── Images & registries ──────────────────────────────────────────
            case "list_images":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                using var doc = await client.ListImagesAsync(ct).ConfigureAwait(false);
                var array = new JsonArray(doc.RootElement.EnumerateArray()
                    .Select(e => (JsonNode)JsonNode.Parse(e.GetRawText())!).ToArray());
                var filtered = FilterTargets(scopes, "image", array, "RepoTags", "Id");
                return TextResult(idNode, PaginateList(filtered, args, 500, ["RepoTags", "Id"]).ToJsonString());
            }

            case "pull_image":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var image = Arg("image");
                var tag = string.IsNullOrEmpty(Arg("tag")) ? "latest" : Arg("tag");
                Registry? registry = null;
                var registryId = ArgInt("registryId");
                if (registryId > 0) registry = await _store.GetRegistryByIdAsync(registryId, ct).ConfigureAwait(false);
                await using var stream = await client.PullImageAsync(image, tag, registry, ct).ConfigureAwait(false);
                using var reader = new StreamReader(stream);
                var output = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                await Audit("image.pull", image + ":" + tag, requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, output);
            }

            case "remove_image":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var imageLabel = id;
                try
                {
                    using var insp = await client.InspectImageAsync(id, ct).ConfigureAwait(false);
                    if (insp.RootElement.ValueKind == JsonValueKind.Object
                        && insp.RootElement.TryGetProperty("RepoTags", out var rt)
                        && rt.ValueKind == JsonValueKind.Array)
                    {
                        var tag = rt.EnumerateArray().Select(x => x.GetString()).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x) && x != "<none>:<none>");
                        if (!string.IsNullOrWhiteSpace(tag)) imageLabel = tag!;
                    }
                }
                catch { }
                if (!ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "remove_image",
                        id,
                        name = imageLabel,
                        hostId = requestedHostId,
                        message = $"Dry run: pass confirm: true to remove image '{imageLabel}'."
                    }));
                }
                await client.RemoveImageAsync(id, true, ct).ConfigureAwait(false);
                await Audit("image.remove", imageLabel, requestedHostId.HasValue ? $"host={requestedHostId.Value}; id={id}" : $"id={id}");
                return TextResult(idNode, $"Image '{imageLabel}' removed.");
            }

            case "prune_unused_images":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                if (!ArgBool("confirm"))
                {
                    using var imgsDoc = await client.ListImagesAsync(ct).ConfigureAwait(false);
                    var count = imgsDoc.RootElement.ValueKind == JsonValueKind.Array ? imgsDoc.RootElement.GetArrayLength() : 0;
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "prune_unused_images",
                        hostId = requestedHostId,
                        totalImages = count,
                        message = "Dry run: pass confirm: true to prune all unused images."
                    }));
                }
                using var doc = await client.PruneImagesAsync(danglingOnly: false, ct).ConfigureAwait(false);
                await Audit("image.prune", null, requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, doc.RootElement.GetRawText());
            }

            case "list_registries":
            {
                var list = await _store.GetRegistriesAsync(ct).ConfigureAwait(false);
                var array = new JsonArray(list.Select(r => (JsonNode)new JsonObject
                {
                    ["id"] = r.Id,
                    ["name"] = r.Name,
                    ["url"] = r.Url,
                    ["username"] = r.Username,
                    ["ignoreSslErrors"] = r.IgnoreSslErrors,
                    ["isDefault"] = r.IsDefault,
                    ["hasPassword"] = !string.IsNullOrEmpty(r.EncryptedPassword)
                }).ToArray());
                return TextResult(idNode, FilterTargets(scopes, "registry", array, "name").ToJsonString());
            }

            case "save_registry":
            {
                var id = ArgInt("id");
                var registry = new Registry
                {
                    Id = id,
                    Name = Arg("name"),
                    Url = string.IsNullOrEmpty(Arg("url")) ? "https://index.docker.io/v1/" : Arg("url"),
                    Username = Arg("username"),
                    IgnoreSslErrors = ArgBool("ignoreSslErrors"),
                    IsDefault = ArgBool("isDefault")
                };
                var password = Arg("password");
                if (!string.IsNullOrEmpty(password)) registry.EncryptedPassword = _vault.EncryptString(password);
                else if (id > 0)
                {
                    var existing = await _store.GetRegistryByIdAsync(id, ct).ConfigureAwait(false);
                    registry.EncryptedPassword = existing?.EncryptedPassword;
                }
                await _store.UpsertRegistryAsync(registry, ct).ConfigureAwait(false);
                await Audit("registry.save", registry.Name, null);
                return TextResult(idNode, $"Registry '{registry.Name}' saved (id {registry.Id}).");
            }

            case "delete_registry":
            {
                var id = ArgInt("id");
                if (!ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "delete_registry",
                        id,
                        message = $"Dry run: pass confirm: true to delete registry {id}."
                    }));
                }
                await _store.DeleteRegistryAsync(id, ct).ConfigureAwait(false);
                await Audit("registry.delete", id.ToString(), null);
                return TextResult(idNode, $"Registry {id} deleted.");
            }

            // ── Docker hosts ─────────────────────────────────────────────────
            case "list_hosts":
            {
                var list = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false);
                var array = new JsonArray(list.Select(h => (JsonNode)new JsonObject
                {
                    ["id"] = h.Id,
                    ["name"] = h.Name,
                    ["kind"] = h.Kind.ToString(),
                    ["endpoint"] = h.Endpoint,
                    ["enabled"] = h.Enabled,
                    ["lastSeenAt"] = h.LastSeenAt?.ToString("o"),
                    ["lastError"] = h.LastError
                }).ToArray());
                return TextResult(idNode, FilterTargets(scopes, "host", array, "name").ToJsonString());
            }

            case "test_host":
            {
                var client = await _docker.GetAsync(ArgInt("id"), ct).ConfigureAwait(false);
                var online = await client.PingAsync(ct).ConfigureAwait(false);
                return TextResult(idNode, new JsonObject { ["online"] = online }.ToJsonString());
            }

            case "wake_host":
            {
                var host = await _store.GetDockerHostByIdAsync(ArgInt("id"), ct).ConfigureAwait(false);
                if (host?.WakeOnLanMac is null) return Error(idNode, -32602, "No Wake-on-LAN MAC configured for that host.");
                var sent = await _wol.WakeAsync(host.WakeOnLanMac, host.WakeOnLanBroadcast ?? "255.255.255.255",
                    host.WakeOnLanPort, ct).ConfigureAwait(false);
                await Audit("host.wake", host.Name, null, sent);
                return TextResult(idNode, new JsonObject { ["sent"] = sent }.ToJsonString());
            }

            // ── Kubernetes ───────────────────────────────────────────────────
            case "list_clusters":
            {
                var list = await _store.GetKubeClustersAsync(ct).ConfigureAwait(false);
                var array = new JsonArray(list.Select(c => (JsonNode)new JsonObject
                {
                    ["id"] = c.Id,
                    ["name"] = c.Name,
                    ["enabled"] = c.Enabled,
                    ["serverUrl"] = c.ServerUrl,
                    ["lastSeenAt"] = c.LastSeenAt?.ToString("o"),
                    ["lastError"] = c.LastError
                }).ToArray());
                return TextResult(idNode, FilterTargets(scopes, "cluster", array, "name").ToJsonString());
            }

            case "list_k8s_namespaces":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var ns = await _kube.ListNamespacesAsync(cluster, ct).ConfigureAwait(false);
                return TextResult(idNode, PaginateList(ns.AsArray(), args, 500, ["name"], ["status", "phase"]).ToJsonString());
            }

            case "list_k8s_pods":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var ns = Arg("namespace");
                var pods = await _kube.ListPodsAsync(cluster, string.IsNullOrEmpty(ns) ? "*" : ns, ct).ConfigureAwait(false);
                return TextResult(idNode, PaginateList(pods.AsArray(), args, 500, ["name", "namespace"], ["phase", "status"]).ToJsonString());
            }

            case "list_k8s_deployments":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var ns = Arg("namespace");
                var deployments = await _kube.ListDeploymentsAsync(cluster, string.IsNullOrEmpty(ns) ? "*" : ns, ct)
                    .ConfigureAwait(false);
                return TextResult(idNode, PaginateList(deployments.AsArray(), args, 500, ["name", "namespace"], ["status"]).ToJsonString());
            }

            case "list_k8s_services":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var ns = Arg("namespace");
                var services = await _kube.ListServicesAsync(cluster, string.IsNullOrEmpty(ns) ? "*" : ns, ct)
                    .ConfigureAwait(false);
                return TextResult(idNode, PaginateList(services.AsArray(), args, 500, ["name", "namespace"], ["type"]).ToJsonString());
            }

            case "restart_k8s_deployment":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var ns = string.IsNullOrEmpty(Arg("namespace")) ? "default" : Arg("namespace");
                var ok = await _kube.RestartDeploymentAsync(cluster, Arg("name"), ns, ct).ConfigureAwait(false);
                await Audit("cluster.deployment.restart", $"{cluster.Name}/{ns}/{Arg("name")}", null, ok);
                return TextResult(idNode, new JsonObject { ["ok"] = ok }.ToJsonString(), !ok);
            }

            case "scale_k8s_deployment":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var ns = string.IsNullOrEmpty(Arg("namespace")) ? "default" : Arg("namespace");
                var ok = await _kube.ScaleDeploymentAsync(cluster, Arg("name"), ns, ArgInt("replicas"), ct)
                    .ConfigureAwait(false);
                await Audit("cluster.deployment.scale", $"{cluster.Name}/{ns}/{Arg("name")}", ArgInt("replicas").ToString(), ok);
                return TextResult(idNode, new JsonObject { ["ok"] = ok }.ToJsonString(), !ok);
            }

            case "apply_k8s_manifest":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var yaml = Arg("yaml");
                if (string.IsNullOrWhiteSpace(yaml)) return Error(idNode, -32602, "yaml is required.");
                var ns = string.IsNullOrEmpty(Arg("namespace")) ? "default" : Arg("namespace");
                var applied = await _kube.ApplyManifestAsync(cluster, yaml, ns, ct).ConfigureAwait(false);
                await Audit("cluster.apply", cluster.Name, string.Join(',', applied));
                return TextResult(idNode, new JsonObject
                {
                    ["applied"] = new JsonArray(applied.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray())
                }.ToJsonString());
            }

            // ── Webhooks ─────────────────────────────────────────────────────
            case "list_webhooks":
            {
                var list = await _store.GetWebhooksAsync(ct).ConfigureAwait(false);
                var array = new JsonArray(list.Select(w => (JsonNode)new JsonObject
                {
                    ["id"] = w.Id,
                    ["name"] = w.Name,
                    ["kind"] = w.Kind.ToString(),
                    ["url"] = w.Url,
                    ["events"] = w.Events,
                    ["enabled"] = w.Enabled,
                    ["lastStatus"] = w.LastStatus
                }).ToArray());
                return TextResult(idNode, FilterTargets(scopes, "webhook", array, "name").ToJsonString());
            }

            case "save_webhook":
            {
                var id = ArgInt("id");
                var existingHooks = id > 0 ? await _store.GetWebhooksAsync(ct).ConfigureAwait(false) : new List<Webhook>();
                var hook = existingHooks.FirstOrDefault(w => w.Id == id) ?? new Webhook();
                var webhookUrl = Arg("url");
                var (urlOk, urlErr) = await UrlSecurity.ValidateOutboundUrlAsync(webhookUrl, allowPrivateNetworks: true, ct)
                    .ConfigureAwait(false);
                if (!urlOk) return Error(idNode, -32602, urlErr ?? "Invalid webhook URL.");
                hook.Id = id;
                hook.Name = Arg("name");
                hook.Kind = Enum.TryParse<WebhookKind>(Arg("kind"), true, out var kind) ? kind : WebhookKind.GenericHmac;
                hook.Url = webhookUrl;
                hook.ChatId = Arg("chatId");
                hook.Events = string.IsNullOrEmpty(Arg("events")) ? hook.Events : Arg("events");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("enabled", out _)) hook.Enabled = ArgBool("enabled");
                var secret = Arg("secret");
                if (!string.IsNullOrEmpty(secret)) hook.Secret = _vault.ProtectSecret(secret);
                await _store.UpsertWebhookAsync(hook, ct).ConfigureAwait(false);
                await Audit("webhook.save", hook.Name, null);
                return TextResult(idNode, $"Webhook '{hook.Name}' saved (id {hook.Id}).");
            }

            case "delete_webhook":
            {
                var id = ArgInt("id");
                if (!ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "delete_webhook",
                        id,
                        message = $"Dry run: pass confirm: true to delete webhook {id}."
                    }));
                }
                await _store.DeleteWebhookAsync(id, ct).ConfigureAwait(false);
                await Audit("webhook.delete", id.ToString(), null);
                return TextResult(idNode, $"Webhook {id} deleted.");
            }

            case "test_webhook":
            {
                var id = ArgInt("id");
                var hooks = await _store.GetWebhooksAsync(ct).ConfigureAwait(false);
                var hook = hooks.FirstOrDefault(w => w.Id == id);
                if (hook is null) return Error(idNode, -32602, $"Webhook {id} not found.");
                var tested = await _notifier.TestAsync(hook, ct).ConfigureAwait(false);
                await _store.UpsertWebhookAsync(tested, ct).ConfigureAwait(false);
                return TextResult(idNode, new JsonObject { ["lastStatus"] = tested.LastStatus }.ToJsonString(),
                    tested.LastStatus != "ok");
            }

            // ── Users (all non-admin users managed; Admin accounts are protected) ──
            case "list_pending_users":
            {
                var list = (await _store.GetUsersAsync(ct).ConfigureAwait(false))
                    .Where(u => u.Role == UserRole.Pending || !u.Approved)
                    .ToList();
                var array = new JsonArray(list.Select(u => (JsonNode)new JsonObject
                {
                    ["id"] = u.Id,
                    ["username"] = u.Username,
                    ["email"] = u.Email,
                    ["role"] = u.Role.ToString(),
                    ["provider"] = u.Provider.ToString(),
                    ["approved"] = u.Approved,
                    ["createdAt"] = u.CreatedAt.ToString("o")
                }).ToArray());
                return TextResult(idNode, FilterTargets(scopes, "user", array, "username").ToJsonString());
            }

            case "list_users":
            {
                var list = await _store.GetUsersAsync(ct).ConfigureAwait(false);
                var array = new JsonArray(list.Select(u => (JsonNode)new JsonObject
                {
                    ["id"] = u.Id,
                    ["username"] = u.Username,
                    ["email"] = u.Email,
                    ["role"] = u.Role.ToString(),
                    ["provider"] = u.Provider.ToString(),
                    ["approved"] = u.Approved,
                    ["disabled"] = u.Disabled,
                    ["totpEnabled"] = u.TotpEnabled,
                    ["protected"] = u.Role == UserRole.Admin,
                    ["createdAt"] = u.CreatedAt.ToString("o"),
                    ["lastLoginAt"] = u.LastLoginAt?.ToString("o")
                }).ToArray());
                return TextResult(idNode, FilterTargets(scopes, "user", array, "username").ToJsonString());
            }

            case "get_user":
            {
                var username = Arg("username");
                var uid = ArgInt("id");
                var user = !string.IsNullOrWhiteSpace(username)
                    ? await _store.GetUserByUsernameAsync(username.Trim(), ct).ConfigureAwait(false)
                    : uid > 0 ? await _store.GetUserByIdAsync(uid, ct).ConfigureAwait(false) : null;
                if (user is null) return Error(idNode, -32602, "User not found.");
                if (user.Role == UserRole.Admin)
                    return Error(idNode, -32003, "Admin accounts cannot be accessed or modified via MCP.");
                return TextResult(idNode, new JsonObject
                {
                    ["id"] = user.Id,
                    ["username"] = user.Username,
                    ["email"] = user.Email,
                    ["role"] = user.Role.ToString(),
                    ["provider"] = user.Provider.ToString(),
                    ["approved"] = user.Approved,
                    ["disabled"] = user.Disabled,
                    ["totpEnabled"] = user.TotpEnabled,
                    ["createdAt"] = user.CreatedAt.ToString("o"),
                    ["lastLoginAt"] = user.LastLoginAt?.ToString("o")
                }.ToJsonString());
            }

            case "create_user":
            {
                var username = Arg("username").Trim();
                var password = Arg("password");
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                    return Error(idNode, -32602, "username and password are required.");
                if (password.Length < 8)
                    return Error(idNode, -32602, "password must be at least 8 characters.");
                var roleArg = Arg("role");
                var role = string.IsNullOrWhiteSpace(roleArg)
                    ? UserRole.Viewer
                    : Enum.TryParse<UserRole>(roleArg, true, out var parsed)
                        ? parsed
                        : throw new InvalidOperationException($"Invalid role '{roleArg}'.");
                if (role == UserRole.Admin)
                    return Error(idNode, -32003, "MCP cannot create Admin users. Only Viewer or Pending roles are permitted.");
                if (await _store.GetUserByUsernameAsync(username, ct).ConfigureAwait(false) is not null)
                    return Error(idNode, -32602, $"User '{username}' already exists.");

                var (hash, salt) = PasswordHasher.Hash(password);
                var user = new User
                {
                    Username = username,
                    Email = Arg("email").Trim(),
                    Role = role,
                    Provider = IdentityProvider.Local,
                    PasswordHash = hash,
                    PasswordSalt = salt,
                    Approved = role != UserRole.Pending,
                    Disabled = false
                };
                await _store.UpsertUserAsync(user, ct).ConfigureAwait(false);
                await Audit("user.create", user.Username, $"role={user.Role}");
                return TextResult(idNode, new JsonObject
                {
                    ["id"] = user.Id,
                    ["username"] = user.Username,
                    ["role"] = user.Role.ToString(),
                    ["approved"] = user.Approved
                }.ToJsonString());
            }

            case "update_user":
            {
                var username = Arg("username").Trim();
                var uid = ArgInt("id");
                var user = !string.IsNullOrWhiteSpace(username)
                    ? await _store.GetUserByUsernameAsync(username, ct).ConfigureAwait(false)
                    : uid > 0 ? await _store.GetUserByIdAsync(uid, ct).ConfigureAwait(false) : null;
                if (user is null) return Error(idNode, -32602, "User not found.");
                if (user.Role == UserRole.Admin)
                    return Error(idNode, -32003, "MCP cannot modify Admin users.");

                var roleArg = Arg("role");
                if (!string.IsNullOrWhiteSpace(roleArg))
                {
                    if (!Enum.TryParse<UserRole>(roleArg, true, out var parsed))
                        return Error(idNode, -32602, $"Invalid role '{roleArg}'.");
                    if (parsed == UserRole.Admin)
                        return Error(idNode, -32003, "MCP cannot promote users to Admin.");
                    if (!user.Approved && parsed != UserRole.Pending)
                        return Error(idNode, -32003, "MCP cannot activate or approve users.");
                    user.Role = parsed;
                }
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("disabled", out _))
                {
                    var reqDisabled = ArgBool("disabled");
                    if (!reqDisabled)
                        return Error(idNode, -32003, "MCP cannot activate/enable users; only disabling non-admin users is permitted.");
                    user.Disabled = true;
                }
                else if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("enabled", out _))
                {
                    var reqEnabled = ArgBool("enabled");
                    if (reqEnabled)
                        return Error(idNode, -32003, "MCP cannot activate/enable users; only disabling non-admin users is permitted.");
                    user.Disabled = true;
                }
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("approved", out _))
                {
                    if (ArgBool("approved"))
                        return Error(idNode, -32003, "MCP cannot activate or approve users.");
                    user.Approved = false;
                }
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("email", out _))
                    user.Email = Arg("email").Trim();
                var newPassword = Arg("password");
                if (!string.IsNullOrWhiteSpace(newPassword))
                {
                    if (newPassword.Length < 8)
                        return Error(idNode, -32602, "password must be at least 8 characters.");
                    var (hash, salt) = PasswordHasher.Hash(newPassword);
                    user.PasswordHash = hash;
                    user.PasswordSalt = salt;
                }
                await _store.UpsertUserAsync(user, ct).ConfigureAwait(false);
                await Audit("user.update", user.Username, $"role={user.Role}, disabled={user.Disabled}");
                return TextResult(idNode, new JsonObject
                {
                    ["updated"] = true,
                    ["id"] = user.Id,
                    ["username"] = user.Username,
                    ["role"] = user.Role.ToString(),
                    ["disabled"] = user.Disabled,
                    ["approved"] = user.Approved
                }.ToJsonString());
            }

            // ── Portal ───────────────────────────────────────────────────────
            case "list_portal_apps":
            {
                var list = await _store.GetPortalAppsAsync(ct).ConfigureAwait(false);
                var array = new JsonArray(list.Select(a => (JsonNode)new JsonObject
                {
                    ["id"] = a.Id,
                    ["subdomain"] = a.Subdomain,
                    ["name"] = a.Name,
                    ["category"] = a.Category,
                    ["icon"] = a.Icon,
                    ["auth"] = a.Auth.ToString(),
                    ["autoscale"] = a.Autoscale.ToString(),
                    ["targetPort"] = a.TargetPort,
                    ["targetScheme"] = a.TargetScheme,
                    ["expectedHost"] = a.ExpectedHost,
                    ["ignoreSslErrors"] = a.IgnoreSslErrors,
                    ["containerName"] = a.ContainerName,
                    ["externalUrl"] = a.ExternalUrl,
                    ["hidden"] = a.Hidden,
                    ["disableOpen"] = a.DisableOpen,
                    ["sortOrder"] = a.SortOrder,
                    ["manual"] = a.Manual,
                    ["autoDiscovered"] = a.AutoDiscovered,
                    ["createdAt"] = a.CreatedAt.ToString("O"),
                    ["updatedAt"] = a.UpdatedAt?.ToString("O")
                }).ToArray());
                var filtered = FilterTargets(scopes, "portal", array, "subdomain", "name");
                return TextResult(idNode, PaginateList(filtered, args, 500, ["subdomain", "name", "category"], ["auth"]).ToJsonString());
            }

            case "save_portal_app":
            {
                var subdomain = Arg("subdomain");
                if (string.IsNullOrWhiteSpace(subdomain)) return Error(idNode, -32602, "subdomain is required.");
                var existing = await _store.GetPortalAppBySubdomainAsync(subdomain, ct).ConfigureAwait(false);
                var app = existing ?? new PortalApp { Subdomain = subdomain };
                app.Name = string.IsNullOrEmpty(Arg("name")) ? app.Name : Arg("name");
                if (!string.IsNullOrEmpty(Arg("category"))) app.Category = Arg("category");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("icon", out _))
                {
                    var icon = Arg("icon").Trim();
                    if (icon.Length > 0 && !UrlSecurity.IsSafeHttpUrl(icon) && !icon.StartsWith('/'))
                        return Error(idNode, -32602, "icon must be an http(s) URL or a relative path.");
                    app.Icon = icon.Length == 0 ? null : icon;
                }
                if (Enum.TryParse<PortalAuthMode>(Arg("auth"), true, out var auth)) app.Auth = auth;
                if (Enum.TryParse<AutoscaleMode>(Arg("autoscale"), true, out var autoscale)) app.Autoscale = autoscale;
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("targetPort", out _))
                    app.TargetPort = ArgInt("targetPort");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("targetScheme", out _))
                    app.TargetScheme = string.Equals(Arg("targetScheme").Trim(), "https", StringComparison.OrdinalIgnoreCase) ? "https" : "http";
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("ignoreSslErrors", out _))
                    app.IgnoreSslErrors = ArgBool("ignoreSslErrors");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("expectedHost", out _))
                {
                    var eh = Arg("expectedHost").Trim();
                    if (eh.Length > 0 && (eh.Any(char.IsWhiteSpace) || eh.Contains('/') || eh.Contains("://", StringComparison.Ordinal)))
                        return Error(idNode, -32602, "expectedHost must be a hostname (optionally with :port), without scheme or path.");
                    app.ExpectedHost = eh.Length == 0 ? null : eh;
                }
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("externalUrl", out _))
                {
                    var extUrl = Arg("externalUrl").Trim();
                    if (extUrl.Length > 0 && !UrlSecurity.IsSafeHttpUrl(extUrl))
                        return Error(idNode, -32602, "externalUrl must use http:// or https://.");
                    app.ExternalUrl = extUrl.Length == 0 ? null : extUrl;
                }
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("hidden", out _)) app.Hidden = ArgBool("hidden");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("disableOpen", out _)) app.DisableOpen = ArgBool("disableOpen");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("sortOrder", out _)) app.SortOrder = ArgInt("sortOrder");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("containerName", out _))
                {
                    var cn = Arg("containerName").Trim();
                    app.ContainerName = cn.Length == 0 ? null : cn;
                }
                app.Manual = true;
                await _store.UpsertPortalAppAsync(app, ct).ConfigureAwait(false);
                await _portal.RebuildAsync(ct).ConfigureAwait(false);
                await Audit("portal.save", subdomain, null);
                return TextResult(idNode, $"Portal app '{subdomain}' saved.");
            }

            case "delete_portal_app":
            {
                var subdomain = Arg("subdomain");
                var existing = await _store.GetPortalAppBySubdomainAsync(subdomain, ct).ConfigureAwait(false);
                if (existing is not null && PortalSelf.IsSelf(existing))
                    return Error(idNode, -32003, "DockManager's own portal app cannot be deleted via MCP.");
                if (!ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "delete_portal_app",
                        subdomain,
                        exists = existing is not null,
                        message = $"Dry run: pass confirm: true to delete portal app '{subdomain}'."
                    }));
                }
                await _store.DeletePortalAppAsync(subdomain, ct).ConfigureAwait(false);
                await _portal.RebuildAsync(ct).ConfigureAwait(false);
                await Audit("portal.delete", subdomain, null);
                return TextResult(idNode, $"Portal app '{subdomain}' deleted.");
            }

            case "refresh_portal":
            {
                await _discovery.ReconcileAsync(ct).ConfigureAwait(false);
                await Audit("portal.refresh", null, null);
                return TextResult(idNode, "Portal discovery refreshed.");
            }

            // ── System settings & audit ──────────────────────────────────────
            // Deprecated flat alias delegating to the shared system-settings implementation (P12.7).
            case "get_settings":
            {
                var s = await ReadSystemSettingsSnapshotAsync(ct).ConfigureAwait(false);
                return TextResult(idNode, new JsonObject
                {
                    ["portalDomain"] = s.PortalDomain,
                    ["lanIp"] = s.LanIp,
                    ["dataDirectory"] = s.DataDirectory,
                    ["certificateSubject"] = s.Certificate.Subject,
                    ["certificateThumbprint"] = s.Certificate.Thumbprint,
                    ["certificateDnsNames"] = new JsonArray(s.Certificate.DnsNames.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray()),
                    ["certificateIpAddresses"] = new JsonArray(s.Certificate.IpAddresses.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray())
                }.ToJsonString());
            }

            case "update_settings":
            {
                var (err, _, _, _) = await ApplySystemSettingsAsync(args, Audit, ct).ConfigureAwait(false);
                if (err is not null) return Error(idNode, -32602, err);
                return TextResult(idNode, "Settings updated.");
            }

            case "get_system_settings":
            {
                var s = await ReadSystemSettingsSnapshotAsync(ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    portalDomain = s.PortalDomain,
                    portalDomainSource = s.PortalDomainSource,
                    portalDomainFromEnv = s.PortalDomainFromEnv,
                    lanIp = s.LanIp,
                    dataDirectory = s.DataDirectory,
                    version = s.Version,
                    certificate = new { s.Certificate.Subject, s.Certificate.Thumbprint, s.Certificate.NotAfter, s.Certificate.DnsNames, s.Certificate.IpAddresses }
                }));
            }

            case "update_system_settings":
            {
                var (err, domain, lanIp, cert) = await ApplySystemSettingsAsync(args, Audit, ct).ConfigureAwait(false);
                if (err is not null) return Error(idNode, -32602, err);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    ok = true,
                    portalDomain = domain,
                    lanIp,
                    certificate = new { cert!.Subject, cert.Thumbprint, cert.NotAfter, cert.DnsNames, cert.IpAddresses }
                }));
            }

            case "create_backup":
            {
                var pin = ArgBool("pin");
                var backup = await SystemBackupService.CreateManagedBackupAsync(_store, pin, ct).ConfigureAwait(false);
                await Audit("system.backup", Path.GetFileName(backup.Path), $"{backup.Bytes} bytes sha256={backup.Sha256[..12]}");
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    path = backup.Path,
                    bytes = backup.Bytes,
                    sha256 = backup.Sha256,
                    pinned = backup.Pinned,
                    retention = backup.Retention
                }));
            }

            case "restore_backup":
            {
                var pathArg = Arg("path");
                var b64Arg = Arg("contentBase64");
                if (string.IsNullOrWhiteSpace(pathArg) && string.IsNullOrWhiteSpace(b64Arg))
                    return Error(idNode, -32602, "Provide either path (inside EHDM_BACKUP_DIR) or contentBase64.");

                string? tempZip = null;
                string zipPath;
                try
                {
                    if (!string.IsNullOrWhiteSpace(pathArg))
                    {
                        var resolved = SystemBackupService.ResolveBackupPath(pathArg);
                        if (resolved is null)
                            return Error(idNode, -32602, $"Backup path must reside inside {SystemBackupService.BackupDirectory}.");
                        zipPath = resolved;
                    }
                    else
                    {
                        byte[] rawBytes;
                        try { rawBytes = Convert.FromBase64String(b64Arg); }
                        catch (FormatException) { return Error(idNode, -32602, "contentBase64 is not valid base64."); }
                        if (rawBytes.Length > 64 * 1024 * 1024)
                            return Error(idNode, -32602, "Backup payload exceeds the 64 MB limit.");
                        tempZip = Path.Combine(Path.GetTempPath(), $"ehdm-mcp-restore-{Guid.NewGuid():N}.zip");
                        await File.WriteAllBytesAsync(tempZip, rawBytes, ct).ConfigureAwait(false);
                        zipPath = tempZip;
                    }

                    var validation = await SystemBackupService.ValidateBackupZipAsync(zipPath, ct).ConfigureAwait(false);
                    if (!validation.Valid)
                        return Error(idNode, -32602, validation.Error ?? "Invalid backup archive.");

                    if (!ArgBool("confirm"))
                    {
                        return TextResult(idNode, JsonSerializer.Serialize(new
                        {
                            dryRun = true,
                            action = "restore_backup",
                            hasDatabase = validation.HasDatabase,
                            hasConfig = validation.HasConfig,
                            entryCount = validation.EntryCount,
                            entries = validation.Entries,
                            message = "Pass confirm: true to restore this backup, snapshot a pre-restore copy, and restart DockManager."
                        }));
                    }

                    var restored = await SystemBackupService.RestoreBackupZipAsync(_store, zipPath, ct).ConfigureAwait(false);
                    await Audit("system.restore", Path.GetFileName(zipPath), $"preRestore={restored.PreRestoreBackup}");

                    var lifetime = OptionalService<Microsoft.Extensions.Hosting.IHostApplicationLifetime>();
                    if (lifetime is not null)
                    {
                        _ = Task.Run(async () =>
                        {
                            await Task.Delay(750, CancellationToken.None);
                            lifetime.StopApplication();
                        });
                    }

                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        restored = true,
                        preRestoreBackup = restored.PreRestoreBackup,
                        entryCount = restored.EntryCount,
                        restarting = lifetime is not null
                    }));
                }
                finally
                {
                    if (tempZip is not null) { try { File.Delete(tempZip); } catch { } }
                }
            }

            case "list_audit":
            {
                var hasLimit = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("limit", out _);
                var limit = hasLimit ? Math.Clamp(ArgInt("limit"), 1, 200) : 50;
                var hasOffset = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("offset", out _);
                var cursorRaw = Arg("cursor");
                var offset = hasOffset ? Math.Max(0, ArgInt("offset"))
                    : int.TryParse(cursorRaw, out var cOff) ? Math.Max(0, cOff) : 0;
                var actorFilter = Arg("actor");
                var actionFilter = Arg("action");
                var filter = Arg("filter");
                DateTimeOffset? fromDto = DateTimeOffset.TryParse(Arg("from"), out var fd) ? fd : null;
                DateTimeOffset? toDto = DateTimeOffset.TryParse(Arg("to"), out var td) ? td : null;

                var (logs, total) = await _store.QueryAuditLogsAsync(limit, offset, actorFilter, actionFilter, fromDto, toDto, filter, ct)
                    .ConfigureAwait(false);
                var array = new JsonArray(logs.Select(l => (JsonNode)new JsonObject
                {
                    ["id"] = l.Id,
                    ["actor"] = l.Actor.ToString(),
                    ["actorDetail"] = l.ActorDetail,
                    ["action"] = l.Action,
                    ["target"] = l.Target,
                    ["detail"] = l.Detail,
                    ["success"] = l.Success,
                    ["timestamp"] = l.Timestamp.ToString("o")
                }).ToArray());
                var explicitPage = hasLimit || hasOffset || !string.IsNullOrWhiteSpace(cursorRaw);
                if (!explicitPage && total <= limit)
                    return TextResult(idNode, array.ToJsonString());
                var nextOffset = offset + array.Count;
                var hasMore = nextOffset < total;
                return TextResult(idNode, new JsonObject
                {
                    ["items"] = array,
                    ["total"] = total,
                    ["limit"] = limit,
                    ["offset"] = offset,
                    ["nextCursor"] = hasMore ? JsonValue.Create(nextOffset.ToString()) : null,
                    ["truncated"] = hasMore
                }.ToJsonString());
            }

            case "get_events":
            {
                var sinceId = ArgNullableLong("sinceId");
                var limit = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("limit", out _)
                    ? Math.Clamp(ArgInt("limit"), 1, EventRingBuffer.Capacity)
                    : 100;
                var kind = Arg("kind");
                var level = Arg("level");
                var ring = OptionalService<EventRingBuffer>();
                IReadOnlyList<PersistedEvent> events;
                long latestId;
                bool truncated;
                if (ring is not null)
                {
                    await ring.EnsureSeededAsync(ct).ConfigureAwait(false);
                    (events, latestId, truncated) = ring.GetRecent(sinceId, limit, kind, level);
                }
                else
                {
                    var (logs, total) = await _store.QueryAuditLogsAsync(Math.Min(limit, 200), 0, null, kind, null, null, null, ct)
                        .ConfigureAwait(false);
                    var filtered = sinceId.HasValue
                        ? logs.Where(e => e.Id > sinceId.Value).OrderBy(e => e.Id).ToList()
                        : logs;
                    events = filtered.Select(e => new PersistedEvent(e.Id, e.Success ? "info" : "error",
                        e.Action.Split('.')[0], e.Actor, e.ActorDetail, e.Action, e.Target, e.Detail, e.Success, e.Timestamp)).ToList();
                    latestId = logs.Count > 0 ? logs.Max(e => e.Id) : 0;
                    truncated = total > filtered.Count;
                }
                var arr = new JsonArray(events.Select(e => (JsonNode)new JsonObject
                {
                    ["id"] = e.Id,
                    ["level"] = e.Level,
                    ["kind"] = e.Kind,
                    ["actor"] = e.Actor.ToString(),
                    ["actorDetail"] = e.ActorDetail,
                    ["action"] = e.Action,
                    ["target"] = e.Target,
                    ["detail"] = e.Detail,
                    ["success"] = e.Success,
                    ["timestamp"] = e.Timestamp.ToString("o")
                }).ToArray());
                return TextResult(idNode, new JsonObject
                {
                    ["latestId"] = latestId,
                    ["truncated"] = truncated,
                    ["events"] = arr
                }.ToJsonString());
            }

            // ── Containers (create / files) ─────────────────────────────────
            case "create_container":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var image = Arg("image");
                if (string.IsNullOrWhiteSpace(image)) return Error(idNode, -32602, "image is required.");
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) name = "app-" + Guid.NewGuid().ToString("n")[..8];

                var exposed = new JsonObject();
                var bindings = new JsonObject();
                foreach (var spec in ArgArray("ports"))
                {
                    var raw = spec.Trim();
                    if (raw.Length == 0) continue;
                    var protocol = "tcp";
                    var slash = raw.LastIndexOf('/');
                    if (slash >= 0) { protocol = raw[(slash + 1)..].ToLowerInvariant(); raw = raw[..slash]; }
                    string hostPort, containerPort;
                    var colon = raw.IndexOf(':');
                    if (colon >= 0) { hostPort = raw[..colon].Trim(); containerPort = raw[(colon + 1)..].Trim(); }
                    else { hostPort = string.Empty; containerPort = raw; }
                    if (!int.TryParse(containerPort, out var parsedContainer) || parsedContainer <= 0)
                        return Error(idNode, -32602, $"Invalid port mapping: {spec}");
                    if (hostPort.Length > 0 && !int.TryParse(hostPort, out _))
                        return Error(idNode, -32602, $"Invalid host port: {spec}");
                    var portKey = $"{parsedContainer}/{protocol}";
                    exposed[portKey] = new JsonObject();
                    bindings[portKey] = new JsonArray(new JsonObject { ["HostIp"] = string.Empty, ["HostPort"] = hostPort });
                }

                var environment = ArgArray("env").Select(e => e.Trim()).Where(e => e.Length > 0).ToArray();
                if (environment.Any(e => !e.Contains('=')))
                    return Error(idNode, -32602, "Environment entries must be KEY=VALUE.");
                var restart = Arg("restartPolicy");
                if (restart is not ("no" or "always" or "unless-stopped" or "on-failure")) restart = "unless-stopped";
                var start = !(args.ValueKind == JsonValueKind.Object && args.TryGetProperty("start", out var startElem)
                    && startElem.ValueKind == JsonValueKind.False);

                // P12.3: accept command / entrypoint as either string (shell-split) or string[] (argv preserved 1:1).
                string[]? ParseArgvField(string fieldName)
                {
                    if (args.ValueKind != JsonValueKind.Object || !args.TryGetProperty(fieldName, out var el))
                        return null;
                    if (el.ValueKind == JsonValueKind.Array)
                    {
                        var list = el.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString() ?? "" : x.ToString()).ToArray();
                        return list.Length > 0 ? list : null;
                    }
                    if (el.ValueKind == JsonValueKind.String)
                    {
                        var s = el.GetString();
                        return string.IsNullOrWhiteSpace(s) ? null : ComposeStackService.ShellSplit(s).ToArray();
                    }
                    return null;
                }

                var cmdArr = ParseArgvField("command");
                var entryArr = ParseArgvField("entrypoint");

                var createObj = new JsonObject
                {
                    ["Image"] = image,
                    ["Tty"] = false,
                    ["OpenStdin"] = false,
                    ["AttachStdout"] = false,
                    ["AttachStderr"] = false
                };
                if (cmdArr is not null)
                    createObj["Cmd"] = new JsonArray(cmdArr.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray());
                if (entryArr is not null)
                    createObj["Entrypoint"] = new JsonArray(entryArr.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray());
                if (environment.Length > 0)
                    createObj["Env"] = new JsonArray(environment.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray());
                if (exposed.Count > 0)
                    createObj["ExposedPorts"] = exposed;

                var workdir = Arg("workingDir");
                if (!string.IsNullOrWhiteSpace(workdir)) createObj["WorkingDir"] = workdir;
                var user = Arg("user");
                if (!string.IsNullOrWhiteSpace(user)) createObj["User"] = user;

                // Labels: object {k: v} or array ["k=v"].
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("labels", out var labelsEl))
                {
                    var labelsObj = new JsonObject();
                    if (labelsEl.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in labelsEl.EnumerateObject())
                            labelsObj[prop.Name] = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() ?? "" : prop.Value.ToString();
                    }
                    else if (labelsEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in labelsEl.EnumerateArray())
                        {
                            var s = item.GetString() ?? "";
                            var eq = s.IndexOf('=');
                            if (eq > 0) labelsObj[s[..eq]] = s[(eq + 1)..];
                            else if (s.Length > 0) labelsObj[s] = "";
                        }
                    }
                    if (labelsObj.Count > 0) createObj["Labels"] = labelsObj;
                }

                // Healthcheck: { test: string[], intervalSeconds?, timeoutSeconds?, retries?, startPeriodSeconds? }
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("healthcheck", out var hcEl) && hcEl.ValueKind == JsonValueKind.Object)
                {
                    var hcObj = new JsonObject();
                    if (hcEl.TryGetProperty("test", out var testEl) && testEl.ValueKind == JsonValueKind.Array)
                        hcObj["Test"] = new JsonArray(testEl.EnumerateArray().Select(x => (JsonNode)JsonValue.Create(x.GetString() ?? "")!).ToArray());
                    if (hcEl.TryGetProperty("intervalSeconds", out var ivEl) && ivEl.TryGetDouble(out var iv) && iv > 0)
                        hcObj["Interval"] = (long)(iv * 1_000_000_000L);
                    if (hcEl.TryGetProperty("timeoutSeconds", out var toEl) && toEl.TryGetDouble(out var to) && to > 0)
                        hcObj["Timeout"] = (long)(to * 1_000_000_000L);
                    if (hcEl.TryGetProperty("startPeriodSeconds", out var spEl) && spEl.TryGetDouble(out var sp) && sp > 0)
                        hcObj["StartPeriod"] = (long)(sp * 1_000_000_000L);
                    if (hcEl.TryGetProperty("retries", out var rtEl) && rtEl.TryGetInt32(out var rt) && rt > 0)
                        hcObj["Retries"] = rt;
                    if (hcObj.Count > 0) createObj["Healthcheck"] = hcObj;
                }

                var hostCfg = new JsonObject
                {
                    ["RestartPolicy"] = new JsonObject { ["Name"] = restart }
                };
                if (bindings.Count > 0) hostCfg["PortBindings"] = bindings;

                var volumes = ArgArray("volumes").Select(v => v.Trim()).Where(v => v.Length > 0).ToArray();
                if (volumes.Length > 0)
                    hostCfg["Binds"] = new JsonArray(volumes.Select(v => (JsonNode)JsonValue.Create(v)!).ToArray());

                var devices = ArgArray("devices").Select(d => d.Trim()).Where(d => d.Length > 0).ToArray();
                if (devices.Length > 0)
                {
                    var devArr = new JsonArray();
                    foreach (var d in devices)
                    {
                        var parts = d.Split(':', StringSplitOptions.None);
                        var pathOnHost = parts[0].Trim();
                        var pathInContainer = parts.Length >= 2 && !string.IsNullOrWhiteSpace(parts[1]) ? parts[1].Trim() : pathOnHost;
                        var perms = parts.Length >= 3 && !string.IsNullOrWhiteSpace(parts[2]) ? parts[2].Trim() : "rwm";
                        if (pathOnHost.Length > 0)
                        {
                            devArr.Add(new JsonObject
                            {
                                ["PathOnHost"] = pathOnHost,
                                ["PathInContainer"] = pathInContainer,
                                ["CgroupPermissions"] = perms
                            });
                        }
                    }
                    if (devArr.Count > 0) hostCfg["Devices"] = devArr;
                }

                if (ArgBool("privileged")) hostCfg["Privileged"] = true;
                var capAdd = ArgArray("capAdd").Where(c => !string.IsNullOrWhiteSpace(c)).ToArray();
                if (capAdd.Length > 0) hostCfg["CapAdd"] = new JsonArray(capAdd.Select(c => (JsonNode)JsonValue.Create(c.Trim())!).ToArray());
                var capDrop = ArgArray("capDrop").Where(c => !string.IsNullOrWhiteSpace(c)).ToArray();
                if (capDrop.Length > 0) hostCfg["CapDrop"] = new JsonArray(capDrop.Select(c => (JsonNode)JsonValue.Create(c.Trim())!).ToArray());

                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("memoryLimitMb", out var memEl) && memEl.TryGetDouble(out var memMb) && memMb > 0)
                    hostCfg["Memory"] = (long)(memMb * 1024 * 1024);
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("cpuLimit", out var cpuEl) && cpuEl.TryGetDouble(out var cpus) && cpus > 0)
                    hostCfg["NanoCpus"] = (long)(cpus * 1_000_000_000L);

                var networkMode = Arg("networkMode");
                if (!string.IsNullOrWhiteSpace(networkMode)) hostCfg["NetworkMode"] = networkMode.Trim();

                createObj["HostConfig"] = hostCfg;

                var networks = ArgArray("networks").Select(n => n.Trim()).Where(n => n.Length > 0).ToArray();
                if (networks.Length > 0)
                {
                    var endpoints = new JsonObject();
                    foreach (var net in networks) endpoints[net] = new JsonObject();
                    createObj["NetworkingConfig"] = new JsonObject { ["EndpointsConfig"] = endpoints };
                }

                var config = createObj.ToJsonString();
                try
                {
                    var createdId = await client.CreateContainerAsync(name, config, ct).ConfigureAwait(false);
                    if (start) await client.StartContainerAsync(createdId, ct).ConfigureAwait(false);
                    await Audit("container.create", name, requestedHostId.HasValue ? $"{image} host={requestedHostId.Value}" : image);
                    return TextResult(idNode, new JsonObject { ["id"] = createdId, ["name"] = name }.ToJsonString());
                }
                catch (DockerApiException ex)
                {
                    return Error(idNode, -32603, ex.Message);
                }
            }

            case "list_container_files":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var path = Arg("path");
                if (path.Length == 0) path = "/";
                var entries = await client.ListArchiveAsync(id, path, ct).ConfigureAwait(false);
                var array = new JsonArray(entries.Select(e => (JsonNode)new JsonObject
                {
                    ["name"] = e.Name,
                    ["isDirectory"] = e.IsDirectory,
                    ["size"] = e.Size,
                    ["modified"] = e.Modified.ToString("o"),
                    ["mode"] = e.Mode
                }).ToArray());
                return TextResult(idNode, array.ToJsonString());
            }

            case "read_container_file":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var path = Arg("path");
                if (string.IsNullOrWhiteSpace(path)) return Error(idNode, -32602, "path is required.");
                var bytes = await client.ReadArchiveFileAsync(id, path, ct).ConfigureAwait(false);
                if (bytes.Length > 128 * 1024)
                    return Error(idNode, -32602, $"File is {bytes.Length} bytes; the 128 KB MCP limit was exceeded.");
                var binary = Array.IndexOf(bytes, (byte)0) >= 0;
                await Audit("container.file.read", id, path);
                return TextResult(idNode, new JsonObject
                {
                    ["path"] = path,
                    ["encoding"] = binary ? "base64" : "utf8",
                    ["size"] = bytes.Length,
                    ["content"] = binary ? Convert.ToBase64String(bytes) : Encoding.UTF8.GetString(bytes)
                }.ToJsonString());
            }

            case "get_container_stats":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                var resolvedKey = await ResolveContainerKeyAsync(client, id, ct).ConfigureAwait(false);
                await using var stream = await client.GetStatsStreamAsync(id, stream: false, ct).ConfigureAwait(false);
                using var reader = new StreamReader(stream);
                var payload = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                var metric = NetworkMetricsTracker.ParseExtendedMetric(resolvedKey, payload);
                if (metric is null)
                    return Error(idNode, -32603, "Unable to parse container stats (container may be stopped).");
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    containerId = metric.ContainerId,
                    cpuPercent = metric.CpuPercent,
                    cpuCores = metric.CpuCores,
                    memoryMb = metric.MemoryMb,
                    memoryLimitMb = metric.MemoryLimitMb,
                    memoryPeakMb = metric.MemoryPeakMb,
                    pidsCurrent = metric.PidsCurrent,
                    pidsLimit = metric.PidsLimit,
                    blockReadBytes = metric.BlockReadBytes,
                    blockWriteBytes = metric.BlockWriteBytes,
                    networkRxBytes = metric.NetworkRxBytes,
                    networkTxBytes = metric.NetworkTxBytes,
                    networkRxPackets = metric.NetworkRxPackets,
                    networkTxPackets = metric.NetworkTxPackets,
                    timestamp = DateTimeOffset.UtcNow
                }));
            }

            case "get_container_metrics":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                var resolvedKey = await ResolveContainerKeyAsync(client, id, ct).ConfigureAwait(false);
                string? payload = null;
                try
                {
                    await using var stream = await client.GetStatsStreamAsync(id, stream: false, ct).ConfigureAwait(false);
                    using var reader = new StreamReader(stream);
                    payload = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                }
                catch { /* stopped container may not report stats */ }
                var stats = payload is null ? null : NetworkMetricsTracker.ParseExtendedMetric(resolvedKey, payload);
                var tracker = OptionalService<NetworkMetricsTracker>();
                var network = tracker?.GetContainerNetworkHistory(resolvedKey);
                DateTimeOffset? sinceFilter = null;
                var sinceRaw = Arg("since");
                if (!string.IsNullOrWhiteSpace(sinceRaw))
                {
                    if (long.TryParse(sinceRaw, out var unixSec))
                        sinceFilter = DateTimeOffset.FromUnixTimeSeconds(unixSec);
                    else if (DateTimeOffset.TryParse(sinceRaw, out var dto))
                        sinceFilter = dto;
                }
                if (network is not null && sinceFilter.HasValue)
                {
                    var filteredHistory = network.History
                        .Where(s => s.Timestamp >= sinceFilter.Value)
                        .ToList();
                    network = network with { History = filteredHistory };
                }
                return TextResult(idNode, JsonSerializer.Serialize(new { stats, network }));
            }

            case "get_container_network":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                var resolvedKey = await ResolveContainerKeyAsync(client, id, ct).ConfigureAwait(false);
                var tracker = OptionalService<NetworkMetricsTracker>();
                if (tracker is null) return Error(idNode, -32603, "NetworkMetricsTracker is unavailable.");
                return TextResult(idNode, JsonSerializer.Serialize(tracker.GetContainerNetworkHistory(resolvedKey)));
            }

            case "scan_container_cves":
            {
                var scanner = OptionalService<DockerCveScanner>();
                if (scanner is null) return Error(idNode, -32603, "DockerCveScanner is unavailable.");
                var id = Arg("id");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var result = await scanner.ScanDetailedAsync(id, ct, requestedHostId).ConfigureAwait(false);
                if (result.Findings.Count > 0 && _notifier is not null)
                    await _notifier.NotifyAsync("cve.alert", "Vulnerabilities detected",
                        $"{result.Findings.Count} findings for container {id}.", new { container = id, count = result.Findings.Count }, ct).ConfigureAwait(false);
                await Audit("container.cve_scan", id,
                    result.InventoryFound
                        ? $"packages={result.PackagesScanned} findings={result.Findings.Count}"
                        : $"not_scannable reason={result.Reason}");
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    container = id,
                    inventoryFound = result.InventoryFound,
                    packagesScanned = result.PackagesScanned,
                    ecosystem = result.Ecosystem,
                    reason = result.Reason,
                    count = result.Findings.Count,
                    findings = result.Findings
                }));
            }

            case "export_container_compose":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                using var doc = await client.InspectContainerAsync(id, ct).ConfigureAwait(false);
                if (doc.RootElement.ValueKind == JsonValueKind.Null)
                    return Error(idNode, -32602, $"Container '{id}' not found.");
                var exporter = new ContainerToComposeExporter();
                var composeDoc = exporter.ToDocument(doc.RootElement, null, null);
                return TextResult(idNode, JsonSerializer.Serialize(new { name = composeDoc.Name, yaml = _parser.Serialize(composeDoc) }));
            }

            case "write_container_file":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var path = Arg("path");
                var contentBase64 = Arg("contentBase64");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                if (string.IsNullOrWhiteSpace(path)) return Error(idNode, -32602, "path is required.");
                if (string.IsNullOrEmpty(contentBase64)) return Error(idNode, -32602, "contentBase64 is required.");
                byte[] bytes;
                try { bytes = Convert.FromBase64String(contentBase64); }
                catch (FormatException) { return Error(idNode, -32602, "contentBase64 is not valid base64."); }
                if (bytes.Length > 1024 * 1024)
                    return Error(idNode, -32602, $"Payload is {bytes.Length} bytes; the 1 MB write cap was exceeded.");
                var normalized = path.Replace('\\', '/');
                var lastSlash = normalized.LastIndexOf('/');
                var dir = lastSlash <= 0 ? "/" : normalized[..lastSlash];
                var fileName = lastSlash >= 0 ? normalized[(lastSlash + 1)..] : normalized;
                if (string.IsNullOrWhiteSpace(fileName))
                    return Error(idNode, -32602, "path must include a file name.");
                await using var ms = new MemoryStream(bytes);
                await client.PutArchiveAsync(id, dir, fileName, ms, ct).ConfigureAwait(false);
                await Audit("container.file.write", id, $"{path} ({bytes.Length} bytes)");
                return TextResult(idNode, JsonSerializer.Serialize(new { uploaded = true, path, size = bytes.Length }));
            }

            case "download_container_file":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var path = Arg("path");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                if (string.IsNullOrWhiteSpace(path)) return Error(idNode, -32602, "path is required.");
                var bytes = await client.ReadArchiveFileAsync(id, path, ct).ConfigureAwait(false);
                if (bytes.Length > 1024 * 1024)
                    return Error(idNode, -32602, $"File is {bytes.Length} bytes; the 1 MB download cap was exceeded.");
                await Audit("container.file.download", id, path);
                return TextResult(idNode, new JsonObject
                {
                    ["path"] = path,
                    ["size"] = bytes.Length,
                    ["contentBase64"] = Convert.ToBase64String(bytes)
                }.ToJsonString());
            }

            case "import_stack":
            {
                var name = Arg("name");
                var url = Arg("url");
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(url))
                    return Error(idNode, -32602, "name and url are required.");
                var httpFactory = OptionalService<IHttpClientFactory>();
                if (httpFactory is null) return Error(idNode, -32603, "HttpClientFactory is unavailable.");
                var httpClient = httpFactory.CreateClient("import");
                HttpResponseMessage? response = null;
                string? lastImportError = null;
                foreach (var candidateUrl in UrlSecurity.ResolveComposeImportCandidates(url.Trim()))
                {
                    var (allowed, urlError) = await UrlSecurity.ValidateOutboundUrlAsync(candidateUrl, allowPrivateNetworks: false, ct).ConfigureAwait(false);
                    if (!allowed) { lastImportError = urlError ?? "Invalid import URL."; continue; }
                    var resp = await httpClient.GetAsync(candidateUrl, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                    if (resp.IsSuccessStatusCode) { response = resp; url = candidateUrl; break; }
                    lastImportError = $"Remote server returned {(int)resp.StatusCode}.";
                    resp.Dispose();
                }
                if (response is null) return Error(idNode, -32602, lastImportError ?? "Unable to fetch compose file from URL.");
                using var ownedResponse = response;
                const int maxImportBytes = 1024 * 1024;
                if (response.Content.Headers.ContentLength > maxImportBytes)
                    return Error(idNode, -32602, "Remote compose file exceeds 1 MB limit.");
                await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                using var ms = new MemoryStream();
                var buf = new byte[8192];
                int totalBytes = 0;
                while (true)
                {
                    var read = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
                    if (read <= 0) break;
                    totalBytes += read;
                    if (totalBytes > maxImportBytes)
                        return Error(idNode, -32602, "Remote compose file exceeds 1 MB limit.");
                    ms.Write(buf, 0, read);
                }
                var yaml = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
                var isNewStack = !_compose.ListStackNames().Contains(name, StringComparer.OrdinalIgnoreCase)
                    && await _store.GetStackAsync(name, ct).ConfigureAwait(false) is null;
                await _compose.SaveAsync(name, yaml, ct, ActorKind.Mcp, key.Name, "import", url).ConfigureAwait(false);
                if (isNewStack)
                {
                    await _store.UpsertStackAsync(new StackMeta
                    {
                        Name = name,
                        State = StackState.Stopped,
                        AutoUpdateEnabled = true,
                        AutoUpdateIntervalMinutes = 10080,
                        AutoUpdateSchedule = [new WeeklyScheduleSlot { Day = (int)DayOfWeek.Friday, Time = "04:00" }],
                        LastUpdateCheckAt = DateTimeOffset.UtcNow,
                        PruneOldImages = true,
                        RollbackOnFailure = true
                    }, ct).ConfigureAwait(false);
                }
                await Audit("stack.import", name, url);
                return TextResult(idNode, JsonSerializer.Serialize(new { imported = true, name }));
            }

            case "get_stack_stats":
            {
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                ComposeDocument doc;
                try { doc = await _compose.LoadAsync(name, ct).ConfigureAwait(false); }
                catch (FileNotFoundException) { return Error(idNode, -32602, $"Stack '{name}' not found."); }
                catch (ArgumentException ex) { return Error(idNode, -32602, ex.Message); }
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false);
                var servicesList = new List<object>();
                int running = 0, total = 0;
                double cpuTotal = 0, memTotal = 0, memLimitTotal = 0;
                long rxTotal = 0, txTotal = 0, sizeTotal = 0, restarts = 0;
                foreach (var svc in doc.Services.Values)
                {
                    var containerName = svc.ContainerName ?? $"{name}-{svc.Name}";
                    total++;
                    var state = "missing";
                    var status = "not created";
                    var health = "none";
                    DateTimeOffset? startedAt = null;
                    long restartCount = 0;
                    double cpuPercent = 0, memoryMb = 0, memoryLimitMb = 0;
                    double? memoryPeakMb = null;
                    long sizeRwBytes = 0;
                    long rx = 0, tx = 0, rxErr = 0, txErr = 0, rxDrop = 0, txDrop = 0, pids = 0;
                    int cores = 1;
                    try
                    {
                        using var inspect = await client.InspectContainerAsync(containerName, ct).ConfigureAwait(false);
                        if (inspect.RootElement.ValueKind == JsonValueKind.Object)
                        {
                            if (inspect.RootElement.TryGetProperty("State", out var st))
                            {
                                if (st.TryGetProperty("Status", out var stx)) state = stx.GetString() ?? state;
                                if (st.TryGetProperty("RestartCount", out var rc) && rc.ValueKind == JsonValueKind.Number)
                                    restartCount = rc.GetInt64();
                                if (st.TryGetProperty("StartedAt", out var sa) && sa.ValueKind == JsonValueKind.String
                                    && DateTimeOffset.TryParse(sa.GetString(), out var parsedStart))
                                    startedAt = parsedStart;
                                if (st.TryGetProperty("Health", out var h) && h.ValueKind == JsonValueKind.Object
                                    && h.TryGetProperty("Status", out var hst) && hst.ValueKind == JsonValueKind.String)
                                    health = hst.GetString() ?? health;
                            }
                            if (inspect.RootElement.TryGetProperty("SizeRw", out var srw) && srw.ValueKind == JsonValueKind.Number)
                                sizeRwBytes = srw.GetInt64();
                        }
                    }
                    catch { /* container not created yet */ }
                    if (string.Equals(state, "running", StringComparison.OrdinalIgnoreCase))
                    {
                        running++;
                        status = state;
                        try
                        {
                            await using var stream = await client.GetStatsStreamAsync(containerName, stream: false, ct).ConfigureAwait(false);
                            using var reader = new StreamReader(stream);
                            var payload = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                            if (NetworkMetricsTracker.ParseExtendedMetric(containerName, payload) is { } m)
                            {
                                cpuPercent = m.CpuPercent;
                                cores = m.CpuCores;
                                memoryMb = m.MemoryMb;
                                memoryLimitMb = m.MemoryLimitMb;
                                memoryPeakMb = m.MemoryPeakMb;
                                pids = m.PidsCurrent;
                                rx = m.NetworkRxBytes; tx = m.NetworkTxBytes;
                                rxErr = m.NetworkRxErrors; txErr = m.NetworkTxErrors;
                                rxDrop = m.NetworkRxDropped; txDrop = m.NetworkTxDropped;
                            }
                        }
                        catch { /* stats unavailable */ }
                    }
                    else if (state != "missing") status = state;
                    cpuTotal += cpuPercent; memTotal += memoryMb; memLimitTotal += memoryLimitMb;
                    rxTotal += rx; txTotal += tx; sizeTotal += sizeRwBytes; restarts += restartCount;
                    servicesList.Add(new
                    {
                        name = svc.Name, container = containerName, image = svc.Image,
                        state, status, health, startedAt, restartCount,
                        cpuPercent, cpuCores = cores, memoryMb, memoryLimitMb, memoryPeakMb,
                        pidsCurrent = pids, sizeRwBytes,
                        networkRxBytes = rx, networkTxBytes = tx,
                        networkRxErrors = rxErr, networkTxErrors = txErr,
                        networkRxDropped = rxDrop, networkTxDropped = txDrop,
                        ports = svc.Ports
                    });
                }
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    name,
                    state = (meta?.State ?? StackState.Unknown).ToString(),
                    services = servicesList,
                    totals = new
                    {
                        servicesTotal = total,
                        servicesRunning = running,
                        cpuPercent = Math.Round(cpuTotal, 2),
                        memoryMb = Math.Round(memTotal, 1),
                        memoryLimitMb = Math.Round(memLimitTotal, 1),
                        networkRxBytes = rxTotal,
                        networkTxBytes = txTotal,
                        sizeRwBytes = sizeTotal,
                        restartCount = restarts
                    }
                }));
            }

            case "list_stack_secrets":
            {
                var stack = Arg("stack");
                var list = await _compose.ListSecretMetadataAsync(string.IsNullOrWhiteSpace(stack) ? null : stack, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(list));
            }

            case "delete_stack_secret":
            {
                var name = Arg("name");
                var stack = Arg("stack");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                if (!ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "delete_stack_secret",
                        name,
                        stack = string.IsNullOrWhiteSpace(stack) ? null : stack,
                        hostId = requestedHostId,
                        message = $"Dry run: pass confirm: true to delete stack secret '{name}'."
                    }));
                }
                var deleted = await _compose.DeleteSecretAsync(name, string.IsNullOrWhiteSpace(stack) ? null : stack, ct).ConfigureAwait(false);
                var targetLabel = string.IsNullOrWhiteSpace(stack) ? name : $"{stack}:{name}";
                await Audit("stack.secret.delete", targetLabel, requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null, deleted);
                return TextResult(idNode, JsonSerializer.Serialize(new { deleted, name, stack = string.IsNullOrWhiteSpace(stack) ? null : stack }));
            }

            case "list_portal_candidates":
            {
                var candidates = OptionalService<Portal.PortalCandidateService>();
                if (candidates is null) return Error(idNode, -32603, "PortalCandidateService is unavailable.");
                var hostId = ArgNullableLong("hostId");
                var clusterId = ArgNullableLong("clusterId");
                if (hostId.HasValue)
                {
                    if (hostId.Value <= 0) return Error(idNode, -32602, "hostId must be a positive integer.");
                    var result = await candidates.ForDockerHostAsync(hostId.Value, ct).ConfigureAwait(false);
                    return result is null
                        ? Error(idNode, -32602, $"Docker host {hostId.Value} not found.")
                        : TextResult(idNode, JsonSerializer.Serialize(result));
                }
                if (clusterId.HasValue)
                {
                    if (clusterId.Value <= 0) return Error(idNode, -32602, "clusterId must be a positive integer.");
                    var result = await candidates.ForClusterAsync(clusterId.Value, ct).ConfigureAwait(false);
                    return result is null
                        ? Error(idNode, -32602, $"Cluster {clusterId.Value} not found.")
                        : TextResult(idNode, JsonSerializer.Serialize(result));
                }
                return Error(idNode, -32602, "Either hostId or clusterId is required.");
            }

            case "bulk_add_portal_apps":
            {
                var candidates = OptionalService<Portal.PortalCandidateService>();
                if (candidates is null) return Error(idNode, -32603, "PortalCandidateService is unavailable.");
                if (args.ValueKind != JsonValueKind.Object || !args.TryGetProperty("apps", out var appsElem)
                    || appsElem.ValueKind != JsonValueKind.Array)
                    return Error(idNode, -32602, "apps array is required.");
                var apps = JsonSerializer.Deserialize<List<Portal.BulkPortalAppItem>>(appsElem.GetRawText(),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web));
                if (apps is null || apps.Count == 0)
                    return Error(idNode, -32602, "apps must contain at least one item.");
                var result = await candidates.AddBulkAsync(apps, ct).ConfigureAwait(false);
                if (result.Conflicts.Count > 0)
                    return Error(idNode, -32602, $"Subdomain already in use or invalid: {string.Join(", ", result.Conflicts)}");
                await _portal.RebuildAsync(ct).ConfigureAwait(false);
                await Audit("portal.bulk_add", string.Join(",", apps.Select(a => Portal.PortalDiscoveryService.Slug(a.Subdomain ?? "")).Where(s => s.Length > 0)), null);
                return TextResult(idNode, JsonSerializer.Serialize(new { added = result.Added }));
            }

            case "reorder_portal_apps":
            {
                var order = ArgArray("order");
                if (order.Length == 0) return Error(idNode, -32602, "order array is required.");
                var updated = 0;
                for (var index = 0; index < order.Length; index++)
                {
                    var app = await _store.GetPortalAppBySubdomainAsync(order[index], ct).ConfigureAwait(false);
                    if (app is null) continue;
                    app.SortOrder = index;
                    await _store.UpsertPortalAppAsync(app, ct).ConfigureAwait(false);
                    updated++;
                }
                await _portal.RebuildAsync(ct).ConfigureAwait(false);
                await Audit("portal.reorder", null, $"reordered={updated}");
                return TextResult(idNode, JsonSerializer.Serialize(new { reordered = updated }));
            }

            case "get_portal_app_logs":
            {
                var proxyLogs = OptionalService<Portal.PortalProxyLogService>();
                if (proxyLogs is null) return Error(idNode, -32603, "PortalProxyLogService is unavailable.");
                var subdomain = Arg("subdomain");
                if (string.IsNullOrWhiteSpace(subdomain)) return Error(idNode, -32602, "subdomain is required.");
                var limit = ArgInt("limit");
                limit = limit <= 0 ? 100 : Math.Clamp(limit, 1, 250);
                return TextResult(idNode, JsonSerializer.Serialize(proxyLogs.GetLogs(subdomain, limit)));
            }

            case "get_portal_landing":
            {
                var includeHidden = ArgBool("includeHidden");
                var apps = (await _store.GetPortalAppsAsync(ct).ConfigureAwait(false))
                    .Where(a => includeHidden || !a.Hidden)
                    .ToList();
                var result = apps.Select(a => new
                {
                    a.Id,
                    a.Subdomain,
                    a.Name,
                    a.Icon,
                    a.Category,
                    Auth = a.Auth.ToString(),
                    a.Hidden,
                    a.SortOrder,
                    a.DisableOpen,
                    IsSelf = Portal.PortalSelf.IsSelf(a),
                    Url = !string.IsNullOrWhiteSpace(a.ExternalUrl)
                        ? a.ExternalUrl
                        : Portal.PortalSelf.IsSelf(a)
                            ? $"https://{_portal.PortalDomain}"
                            : $"https://{_portal.PortalDomain}/{a.Subdomain}/"
                });
                return TextResult(idNode, JsonSerializer.Serialize(new { domain = _portal.PortalDomain, apps = result }));
            }

            case "enroll_host_agent":
            {
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                var host = Arg("host");
                var port = ArgInt("port");
                if (port <= 0) port = 2376;
                var (cert, certPem, keyPem) = _certs.IssueClientCertificate(name);
                var (_, serverCertPem, serverKeyPem) = _certs.IssueAgentServerCertificate(
                    name, dnsNames: string.IsNullOrWhiteSpace(host) ? null : new[] { host.Trim() });
                var composeSnippet = EhAgent.BuildAgentCompose(name, serverCertPem, serverKeyPem,
                    _certs.CaCertificatePem, port);
                var endpoint = $"https://{(string.IsNullOrWhiteSpace(host) ? "agent-host" : host.Trim())}:{port}";
                await Audit("host.agent.enroll", name, endpoint);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    commonName = name,
                    thumbprint = cert.Thumbprint,
                    clientCertificatePem = certPem,
                    clientKeyPem = keyPem,
                    serverCertificatePem = serverCertPem,
                    serverKeyPem = serverKeyPem,
                    caCertificatePem = _certs.CaCertificatePem,
                    endpoint,
                    compose = composeSnippet
                }));
            }

            case "test_cluster":
            {
                var id = ArgNullableLong("id");
                if (!id.HasValue || id.Value <= 0) return Error(idNode, -32602, "id must be a positive integer.");
                var cluster = await _store.GetKubeClusterByIdAsync(id.Value, ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, $"Cluster {id.Value} not found.");
                var online = await _kube.TestAsync(cluster, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new { id = id.Value, name = cluster.Name, online }));
            }

            // ── System & Security (Phase 1.21–1.34) ──────────────────────────
            case "get_system_info":
            {
                var hosts = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false);
                var clusters = await _store.GetKubeClustersAsync(ct).ConfigureAwait(false);
                var samlSp = OptionalService<SamlSpService>();
                var samlIdp = OptionalService<SamlIdpService>();
                var proxyCfg = OptionalService<Portal.DynamicProxyConfigProvider>();
                var version = CurrentBuildVersion();
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    version,
                    portalDomain = _portal.PortalDomain,
                    dataDirectory = EhConstants.DataDir,
                    uptimeSeconds = Environment.TickCount64 / 1000,
                    routes = proxyCfg?.RouteCount ?? 0,
                    dockerHosts = hosts.Count,
                    kubeClusters = clusters.Count,
                    samlSpEnabled = samlSp?.IsEnabled ?? false,
                    samlIdpEnabled = samlIdp?.Config.Enabled ?? false
                }));
            }

            case "get_system_health":
            {
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    status = "ok",
                    time = DateTimeOffset.UtcNow,
                    version = CurrentBuildVersion()
                }));
            }

            case "get_system_dashboard":
            {
                var tracker = OptionalService<NetworkMetricsTracker>();
                if (tracker is null) return Error(idNode, -32603, "NetworkMetricsTracker is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var fresh = ArgBool("fresh");
                var json = await DashboardAggregator.BuildAsync(_docker, _store, tracker, requestedHostId, fresh, ct).ConfigureAwait(false);
                return TextResult(idNode, json);
            }

            case "get_system_network":
            {
                var tracker = OptionalService<NetworkMetricsTracker>();
                if (tracker is null) return Error(idNode, -32603, "NetworkMetricsTracker is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                return TextResult(idNode, JsonSerializer.Serialize(tracker.GetHostNetworkSummary(requestedHostId)));
            }

            case "regenerate_certificate":
            {
                var dnsNames = ArgArray("dnsNames");
                var ipAddresses = ArgArray("ipAddresses");
                var cert = _certs.RegenerateServerCertificate(
                    dnsNames.Length > 0 ? dnsNames : null,
                    ipAddresses.Length > 0 ? ipAddresses : null);
                await Audit("ssl.regenerate", cert.Subject, null);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    ok = true,
                    subject = cert.Subject,
                    thumbprint = cert.Thumbprint,
                    expires = cert.NotAfter
                }));
            }

            case "get_certificate_download":
            {
                var rawDomain = (_portal.PortalDomain ?? string.Empty).Trim().ToLowerInvariant();
                var safeDomain = new string(rawDomain.Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' ? c : '-').ToArray()).Trim('.', '-');
                if (string.IsNullOrEmpty(safeDomain)) safeDomain = "dock.lan";
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    fileName = $"{safeDomain}-ca.crt",
                    contentType = "application/x-pem-file",
                    pem = _certs.CaCertificatePem
                }));
            }

            case "get_acme_settings":
            {
                var config = await _store.GetConfigObjectAsync("acme", new AcmeConfig(), ct).ConfigureAwait(false);
                var cert = _certs.GetServerCertificateInfo();
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    config,
                    directory = AcmeClient.DirectoryFor(config),
                    active = _certs.IsAcmeActive,
                    certificate = new { cert.Subject, cert.NotAfter, cert.DnsNames, cert.IpAddresses }
                }));
            }

            case "update_acme_settings":
            {
                var existing = await _store.GetConfigObjectAsync("acme", new AcmeConfig(), ct).ConfigureAwait(false);
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("enabled", out _))
                    existing.Enabled = ArgBool("enabled");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("domain", out _))
                    existing.Domain = Arg("domain");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("email", out _))
                    existing.Email = Arg("email");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("useStaging", out _))
                    existing.UseStaging = ArgBool("useStaging");
                else if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("staging", out _))
                    existing.UseStaging = ArgBool("staging");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("directoryUrl", out _))
                    existing.DirectoryUrl = Arg("directoryUrl");
                await _store.SetConfigObjectAsync("acme", existing, ct).ConfigureAwait(false);
                await Audit("acme.config", existing.Domain, null);
                return TextResult(idNode, JsonSerializer.Serialize(new { saved = true, directory = AcmeClient.DirectoryFor(existing) }));
            }

            case "issue_acme_certificate":
            {
                var acme = OptionalService<AcmeClient>();
                if (acme is null) return Error(idNode, -32603, "AcmeClient is unavailable.");
                var config = await _store.GetConfigObjectAsync("acme", new AcmeConfig(), ct).ConfigureAwait(false);
                var domains = (config.Domain ?? string.Empty)
                    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (domains.Length == 0) return Error(idNode, -32602, "Set the ACME domain first.");
                var result = await acme.IssueAsync(config, domains,
                    Path.Combine(EhConstants.CertsDir, "acme-account.pem"), ct).ConfigureAwait(false);
                config.LastError = result.Success ? null : result.Error;
                if (result.Success) config.LastIssuedAt = DateTimeOffset.UtcNow;
                await _store.SetConfigObjectAsync("acme", config, ct).ConfigureAwait(false);
                if (result.Success && result.Certificate is not null)
                    _certs.InstallExternalServerCertificate(result.Certificate, result.Domains, result.ChainPem);
                await Audit("acme.issue", config.Domain, result.Success ? "issued" : result.Error, result.Success);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    ok = result.Success,
                    domains = result.Domains,
                    notAfter = result.NotAfter,
                    error = result.Error
                }));
            }

            case "get_self_update":
            {
                var su = OptionalService<SelfUpdateService>();
                if (su is null) return Error(idNode, -32603, "SelfUpdateService is unavailable.");
                return TextResult(idNode, JsonSerializer.Serialize(await su.GetStatusAsync(CurrentBuildVersion(), ct).ConfigureAwait(false)));
            }

            case "update_self_update":
            {
                var su = OptionalService<SelfUpdateService>();
                if (su is null) return Error(idNode, -32603, "SelfUpdateService is unavailable.");
                var cfg = await su.GetConfigAsync(ct).ConfigureAwait(false);
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("enabled", out _))
                    cfg.Enabled = ArgBool("enabled");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("intervalMinutes", out _))
                    cfg.IntervalMinutes = Math.Max(1, ArgInt("intervalMinutes"));
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("dailyTime", out _))
                {
                    var dt = Arg("dailyTime").Trim();
                    cfg.DailyTime = string.IsNullOrWhiteSpace(dt) ? "04:00" : dt;
                }
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("pruneOldImages", out _))
                    cfg.PruneOldImages = ArgBool("pruneOldImages");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("keepRollbackImages", out _))
                    cfg.KeepRollbackImages = Math.Clamp(ArgInt("keepRollbackImages"), 0, 10);
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("schedule", out var schedElem)
                    && schedElem.ValueKind == JsonValueKind.Array)
                {
                    var parsed = JsonSerializer.Deserialize<List<WeeklyScheduleSlot>>(schedElem.GetRawText(),
                        new JsonSerializerOptions(JsonSerializerDefaults.Web));
                    if (parsed is not null) cfg.Schedule = parsed;
                }
                if (cfg.Enabled && cfg.ScheduleBaselineAt is null && (cfg.IntervalMinutes == 1440 || cfg.IntervalMinutes == 10080))
                    cfg.ScheduleBaselineAt = DateTimeOffset.UtcNow;
                await su.SaveConfigAsync(cfg, ct).ConfigureAwait(false);
                await Audit("system.self_update.config", "eh-dockmanager", cfg.Enabled ? $"enabled ({cfg.IntervalMinutes}m, keep={cfg.KeepRollbackImages})" : "disabled");
                return TextResult(idNode, JsonSerializer.Serialize(await su.GetStatusAsync(CurrentBuildVersion(), ct).ConfigureAwait(false)));
            }

            case "check_self_update":
            {
                var su = OptionalService<SelfUpdateService>();
                if (su is null) return Error(idNode, -32603, "SelfUpdateService is unavailable.");
                return TextResult(idNode, JsonSerializer.Serialize(await su.CheckAsync(CurrentBuildVersion(), ct, ActorKind.Mcp, key.Name).ConfigureAwait(false)));
            }

            case "apply_self_update":
            {
                var su = OptionalService<SelfUpdateService>();
                if (su is null) return Error(idNode, -32603, "SelfUpdateService is unavailable.");
                var res = await su.ApplyUpdateAsync(CurrentBuildVersion(), ActorKind.Mcp, key.Name, ct).ConfigureAwait(false);
                return res.Started
                    ? TextResult(idNode, JsonSerializer.Serialize(res))
                    : Error(idNode, -32603, res.Message ?? "Self-update failed to start.");
            }

            case "get_self_update_history":
            {
                var su = OptionalService<SelfUpdateService>();
                if (su is null) return Error(idNode, -32603, "SelfUpdateService is unavailable.");
                var limit = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("limit", out _)
                    ? Math.Clamp(ArgInt("limit"), 1, 200) : 50;
                var history = await _store.QueryUpdateHistoryAsync("self", null, null, limit, ct).ConfigureAwait(false);
                var rollbackImages = await su.GetRollbackImagesAsync(ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new { history, rollbackImages }));
            }

            case "rollback_self_update":
            {
                var su = OptionalService<SelfUpdateService>();
                if (su is null) return Error(idNode, -32603, "SelfUpdateService is unavailable.");
                var imageId = Arg("imageId");
                if (string.IsNullOrWhiteSpace(imageId)) return Error(idNode, -32602, "imageId is required.");
                if (!ArgBool("confirm"))
                {
                    var available = await su.GetRollbackImagesAsync(ct).ConfigureAwait(false);
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "rollback_self_update",
                        imageId,
                        availableRollbackImages = available,
                        message = $"Dry run: pass confirm: true to roll back DockManager to '{imageId}'."
                    }));
                }
                var res = await su.RollbackAsync(imageId, CurrentBuildVersion(), ActorKind.Mcp, key.Name, ct).ConfigureAwait(false);
                return res.Started
                    ? TextResult(idNode, JsonSerializer.Serialize(res))
                    : Error(idNode, -32603, res.Message);
            }

            case "list_update_history":
            {
                var targetKind = string.IsNullOrWhiteSpace(Arg("targetKind")) ? null : Arg("targetKind");
                var targetName = string.IsNullOrWhiteSpace(Arg("targetName")) ? null : Arg("targetName");
                var eventKind = string.IsNullOrWhiteSpace(Arg("eventKind")) ? null : Arg("eventKind");
                var limit = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("limit", out _)
                    ? Math.Clamp(ArgInt("limit"), 1, 200) : 100;
                var items = await _store.QueryUpdateHistoryAsync(targetKind, targetName, eventKind, limit, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(items));
            }

            case "get_recommendations":
            {
                var engine = OptionalService<Security.RecommendationsEngine>();
                if (engine is null) return Error(idNode, -32603, "RecommendationsEngine is unavailable.");
                var view = string.IsNullOrWhiteSpace(Arg("view")) ? "dashboard" : Arg("view");
                var targetArg = string.IsNullOrWhiteSpace(Arg("target")) ? null : Arg("target");
                var recs = await engine.GetRecommendationsAsync(view, requestedHostId, targetArg, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(recs));
            }

            case "list_rbac_roles":
            {
                var roles = await _store.GetCustomRolesAsync(ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(roles));
            }

            case "list_rbac_teams":
            {
                var teams = await _store.GetTeamsAsync(ct).ConfigureAwait(false);
                var detailed = new List<object>(teams.Count);
                foreach (var t in teams)
                {
                    var members = await _store.GetTeamMemberIdsAsync(t.Id, ct).ConfigureAwait(false);
                    detailed.Add(new { t.Id, t.Name, t.Description, t.RoleId, t.Scopes, t.ExternalGroup, t.CreatedAt, memberIds = members });
                }
                return TextResult(idNode, JsonSerializer.Serialize(detailed));
            }

            case "get_oidc_provider":
            {
                var provider = Arg("provider");
                if (string.IsNullOrWhiteSpace(provider)) return Error(idNode, -32602, "provider is required.");
                var cfg = await _store.GetConfigObjectAsync("oidc." + provider, new OidcProviderConfig { Provider = provider }, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    cfg.Provider,
                    cfg.Enabled,
                    cfg.ClientId,
                    cfg.Authority,
                    cfg.TenantId,
                    cfg.DisplayName,
                    hasSecret = !string.IsNullOrEmpty(cfg.ClientSecret)
                }));
            }

            case "save_oidc_provider":
            {
                var provider = Arg("provider");
                if (string.IsNullOrWhiteSpace(provider)) return Error(idNode, -32602, "provider is required.");
                var existing = await _store.GetConfigObjectAsync("oidc." + provider, new OidcProviderConfig { Provider = provider }, ct).ConfigureAwait(false);
                var cfg = new OidcProviderConfig
                {
                    Provider = provider,
                    Enabled = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("enabled", out _) ? ArgBool("enabled") : existing.Enabled,
                    ClientId = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("clientId", out _) ? Arg("clientId") : existing.ClientId,
                    Authority = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("authority", out _) ? Arg("authority") : existing.Authority,
                    TenantId = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("tenantId", out _) ? Arg("tenantId") : existing.TenantId,
                    DisplayName = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("displayName", out _) ? Arg("displayName") : existing.DisplayName,
                    ClientSecret = string.IsNullOrEmpty(Arg("clientSecret"))
                        ? existing.ClientSecret
                        : _vault.ProtectSecret(Arg("clientSecret"))
                };
                await _store.SetConfigObjectAsync("oidc." + provider, cfg, ct).ConfigureAwait(false);
                await Audit("security.oidc.save", provider, null);
                return TextResult(idNode, JsonSerializer.Serialize(new { saved = true, restartRequired = true }));
            }

            case "get_saml_sp":
            {
                var cfg = await _store.GetConfigObjectAsync("saml.sp", new SamlSpConfig(), ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    cfg.Enabled,
                    cfg.EntityId,
                    cfg.IdpMetadataUrl,
                    cfg.IdpMetadataXml,
                    cfg.IdpEntityId,
                    cfg.IdpSsoUrl,
                    cfg.WantAssertionsSigned,
                    hasSpSigningCert = !string.IsNullOrEmpty(cfg.SpSigningCertPfxBase64),
                    cfg.AttributeEmail,
                    cfg.AttributeName,
                    cfg.AttributeGroups,
                    cfg.AdminGroup,
                    cfg.ViewerGroup
                }));
            }

            case "save_saml_sp":
            {
                var existing = await _store.GetConfigObjectAsync("saml.sp", new SamlSpConfig(), ct).ConfigureAwait(false);
                var body = JsonSerializer.Deserialize<SamlSpConfig>(args.GetRawText(),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)) ?? new SamlSpConfig();
                body.SpSigningCertPfxBase64 = string.IsNullOrEmpty(body.SpSigningCertPfxBase64)
                    ? existing.SpSigningCertPfxBase64
                    : _vault.ProtectSecret(body.SpSigningCertPfxBase64);
                body.SpSigningCertPassword = string.IsNullOrEmpty(body.SpSigningCertPassword)
                    ? existing.SpSigningCertPassword
                    : _vault.ProtectSecret(body.SpSigningCertPassword);
                await _store.SetConfigObjectAsync("saml.sp", body, ct).ConfigureAwait(false);
                if (OptionalService<SamlSpService>() is { } samlSp)
                    await samlSp.ReloadAsync(ct).ConfigureAwait(false);
                await Audit("security.saml_sp.save", body.EntityId, null);
                return TextResult(idNode, JsonSerializer.Serialize(new { saved = true }));
            }

            case "get_saml_idp":
            {
                var cfg = await _store.GetConfigObjectAsync("saml.idp", new SamlIdpConfig(), ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(cfg));
            }

            case "save_saml_idp":
            {
                var body = JsonSerializer.Deserialize<SamlIdpConfig>(args.GetRawText(),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)) ?? new SamlIdpConfig();
                foreach (var sp in body.AllowedSps ?? new List<SamlAllowedSp>())
                {
                    if (string.IsNullOrWhiteSpace(sp.EntityId) || !UrlSecurity.IsSafeHttpUrl(sp.AcsUrl, requireHttps: true))
                        return Error(idNode, -32602, "Every allowed SAML SP must have an EntityId and an https:// AcsUrl.");
                }
                await _store.SetConfigObjectAsync("saml.idp", body, ct).ConfigureAwait(false);
                if (OptionalService<SamlIdpService>() is { } samlIdp)
                    await samlIdp.ReloadAsync(ct).ConfigureAwait(false);
                await Audit("security.saml_idp.save", body.EntityId, null);
                return TextResult(idNode, JsonSerializer.Serialize(new { saved = true }));
            }

            // ── Volumes (P4.1) ───────────────────────────────────────────────
            case "list_volumes":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                using var doc = await client.ListVolumesAsync(ct).ConfigureAwait(false);
                var usageMap = new Dictionary<string, (long Size, long RefCount)>(StringComparer.Ordinal);
                try
                {
                    using var df = await client.SystemDfAsync(ct).ConfigureAwait(false);
                    if (df.RootElement.TryGetProperty("Volumes", out var dfVols) && dfVols.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var v in dfVols.EnumerateArray())
                        {
                            var vName = v.TryGetProperty("Name", out var np) ? np.GetString() : null;
                            if (string.IsNullOrEmpty(vName) || !v.TryGetProperty("UsageData", out var ud) || ud.ValueKind != JsonValueKind.Object)
                                continue;
                            var sz = ud.TryGetProperty("Size", out var sp) && sp.ValueKind == JsonValueKind.Number ? sp.GetInt64() : -1;
                            var refs = ud.TryGetProperty("RefCount", out var rp) && rp.ValueKind == JsonValueKind.Number ? rp.GetInt64() : -1;
                            usageMap[vName] = (sz, refs);
                        }
                    }
                }
                catch { }
                var arr = new JsonArray();
                if (doc.RootElement.TryGetProperty("Volumes", out var volsEl) && volsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var v in volsEl.EnumerateArray())
                    {
                        var vName = v.TryGetProperty("Name", out var np) ? np.GetString() ?? "" : "";
                        usageMap.TryGetValue(vName, out var usage);
                        var labelsObj = new JsonObject();
                        if (v.TryGetProperty("Labels", out var lp) && lp.ValueKind == JsonValueKind.Object)
                        {
                            foreach (var prop in lp.EnumerateObject())
                                labelsObj[prop.Name] = prop.Value.GetString();
                        }
                        arr.Add(new JsonObject
                        {
                            ["name"] = vName,
                            ["driver"] = v.TryGetProperty("Driver", out var dp) ? dp.GetString() ?? "" : "",
                            ["mountpoint"] = v.TryGetProperty("Mountpoint", out var mp) ? mp.GetString() ?? "" : "",
                            ["scope"] = v.TryGetProperty("Scope", out var scp) ? scp.GetString() : null,
                            ["sizeBytes"] = usage.Size,
                            ["refCount"] = usage.RefCount,
                            ["labels"] = labelsObj
                        });
                    }
                }
                return TextResult(idNode, PaginateList(arr, args, 500, ["name", "driver"]).ToJsonString());
            }

            case "inspect_volume":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                using var doc = await client.InspectVolumeAsync(name, ct).ConfigureAwait(false);
                return doc.RootElement.ValueKind == JsonValueKind.Null
                    ? Error(idNode, -32602, $"Volume '{name}' not found.")
                    : TextResult(idNode, doc.RootElement.GetRawText());
            }

            case "create_volume":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                var driver = Arg("driver");
                Dictionary<string, string>? labels = null;
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("labels", out var lblEl) && lblEl.ValueKind == JsonValueKind.Object)
                {
                    labels = new Dictionary<string, string>(StringComparer.Ordinal);
                    foreach (var prop in lblEl.EnumerateObject())
                        labels[prop.Name] = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() ?? "" : prop.Value.ToString();
                }
                using var doc = await client.CreateVolumeAsync(name.Trim(), string.IsNullOrWhiteSpace(driver) ? null : driver,
                    labels: labels, ct: ct).ConfigureAwait(false);
                await Audit("volume.create", name.Trim(), requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, doc.RootElement.GetRawText());
            }

            case "remove_volume":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                var force = ArgBool("force");
                long refCount = -1;
                try
                {
                    using var df = await client.SystemDfAsync(ct).ConfigureAwait(false);
                    if (df.RootElement.TryGetProperty("Volumes", out var dfVols) && dfVols.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var v in dfVols.EnumerateArray())
                        {
                            if (v.TryGetProperty("Name", out var np) && string.Equals(np.GetString(), name, StringComparison.Ordinal)
                                && v.TryGetProperty("UsageData", out var ud) && ud.ValueKind == JsonValueKind.Object
                                && ud.TryGetProperty("RefCount", out var rp) && rp.ValueKind == JsonValueKind.Number)
                            {
                                refCount = rp.GetInt64();
                                break;
                            }
                        }
                    }
                }
                catch { }

                if (refCount > 0 && !force)
                    return Error(idNode, -32602, $"Volume '{name}' is in use by {refCount} container(s). Pass force: true or stop/remove referencing containers first.");

                if (!ArgBool("confirm"))
                {
                    using var doc = await client.InspectVolumeAsync(name, ct).ConfigureAwait(false);
                    if (doc.RootElement.ValueKind == JsonValueKind.Null)
                        return Error(idNode, -32602, $"Volume '{name}' not found.");
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "remove_volume",
                        name,
                        refCount,
                        force,
                        message = "Pass confirm: true to remove this volume."
                    }));
                }
                await client.RemoveVolumeAsync(name, force, ct).ConfigureAwait(false);
                await Audit("volume.remove", name, requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, JsonSerializer.Serialize(new { removed = true, name }));
            }

            case "prune_volumes":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var filterSub = Arg("filter");
                if (!ArgBool("confirm"))
                {
                    var unused = new List<object>();
                    long totalBytes = 0;
                    try
                    {
                        using var df = await client.SystemDfAsync(ct).ConfigureAwait(false);
                        if (df.RootElement.TryGetProperty("Volumes", out var dfVols) && dfVols.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var v in dfVols.EnumerateArray())
                            {
                                if (!v.TryGetProperty("UsageData", out var ud) || ud.ValueKind != JsonValueKind.Object) continue;
                                var refs = ud.TryGetProperty("RefCount", out var rp) && rp.ValueKind == JsonValueKind.Number ? rp.GetInt64() : -1;
                                if (refs == 0)
                                {
                                    var vName = v.TryGetProperty("Name", out var np) ? np.GetString() ?? "" : "";
                                    if (!string.IsNullOrWhiteSpace(filterSub) && !vName.Contains(filterSub, StringComparison.OrdinalIgnoreCase))
                                        continue;
                                    var sz = ud.TryGetProperty("Size", out var sp) && sp.ValueKind == JsonValueKind.Number ? sp.GetInt64() : 0;
                                    if (sz > 0) totalBytes += sz;
                                    unused.Add(new { name = vName, sizeBytes = sz });
                                }
                            }
                        }
                    }
                    catch { }
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        danglingOnly = true,
                        filter = string.IsNullOrWhiteSpace(filterSub) ? null : filterSub,
                        count = unused.Count,
                        reclaimableBytes = totalBytes,
                        volumes = unused,
                        message = "Pass confirm: true to prune dangling volumes."
                    }));
                }
                using var doc = await client.PruneVolumesAsync(danglingOnly: true, ct).ConfigureAwait(false);
                await Audit("volume.prune", "dangling", requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, doc.RootElement.GetRawText());
            }

            // ── Networks (P4.2) ──────────────────────────────────────────────
            case "list_networks":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                using var doc = await client.ListNetworksAsync(ct).ConfigureAwait(false);
                var arr = new JsonArray(doc.RootElement.EnumerateArray()
                    .Select(e => (JsonNode)JsonNode.Parse(e.GetRawText())!).ToArray());
                return TextResult(idNode, PaginateList(arr, args, 500, ["Name", "Id", "Driver"], ["Scope"]).ToJsonString());
            }

            case "inspect_network":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                using var doc = await client.InspectNetworkAsync(id, ct).ConfigureAwait(false);
                return doc.RootElement.ValueKind == JsonValueKind.Null
                    ? Error(idNode, -32602, $"Network '{id}' not found.")
                    : TextResult(idNode, doc.RootElement.GetRawText());
            }

            case "create_network":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                var driver = Arg("driver");
                var isInternal = ArgBool("internal");
                var attachable = args.ValueKind != JsonValueKind.Object || !args.TryGetProperty("attachable", out _) || ArgBool("attachable");
                var subnet = Arg("subnet");
                var gateway = Arg("gateway");
                Dictionary<string, string>? labels = null;
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("labels", out var lblEl) && lblEl.ValueKind == JsonValueKind.Object)
                {
                    labels = new Dictionary<string, string>(StringComparer.Ordinal);
                    foreach (var prop in lblEl.EnumerateObject())
                        labels[prop.Name] = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() ?? "" : prop.Value.ToString();
                }
                using var doc = await client.CreateNetworkAsync(name.Trim(), string.IsNullOrWhiteSpace(driver) ? null : driver,
                    isInternal, attachable, subnet, gateway, labels, ct).ConfigureAwait(false);
                await Audit("network.create", name.Trim(), requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, doc.RootElement.GetRawText());
            }

            case "connect_container":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var netId = string.IsNullOrWhiteSpace(Arg("networkId")) ? Arg("network") : Arg("networkId");
                var contId = string.IsNullOrWhiteSpace(Arg("containerId")) ? Arg("container") : Arg("containerId");
                if (string.IsNullOrWhiteSpace(netId) || string.IsNullOrWhiteSpace(contId))
                    return Error(idNode, -32602, "network (or networkId) and container (or containerId) are required.");
                List<string>? aliases = null;
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("aliases", out var alEl) && alEl.ValueKind == JsonValueKind.Array)
                    aliases = alEl.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList();
                await client.ConnectNetworkAsync(netId, contId, Arg("ipv4Address"), aliases, ct).ConfigureAwait(false);
                await Audit("network.connect", $"{netId} <- {contId}", requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, JsonSerializer.Serialize(new { connected = true, networkId = netId, containerId = contId }));
            }

            case "disconnect_container":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var netId = string.IsNullOrWhiteSpace(Arg("networkId")) ? Arg("network") : Arg("networkId");
                var contId = string.IsNullOrWhiteSpace(Arg("containerId")) ? Arg("container") : Arg("containerId");
                if (string.IsNullOrWhiteSpace(netId) || string.IsNullOrWhiteSpace(contId))
                    return Error(idNode, -32602, "network (or networkId) and container (or containerId) are required.");
                await client.DisconnectNetworkAsync(netId, contId, ArgBool("force"), ct).ConfigureAwait(false);
                await Audit("network.disconnect", $"{netId} -> {contId}", requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, JsonSerializer.Serialize(new { disconnected = true, networkId = netId, containerId = contId }));
            }

            case "remove_network":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = string.IsNullOrWhiteSpace(Arg("id")) ? Arg("name") : Arg("id");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id (or name) is required.");
                using var doc = await client.InspectNetworkAsync(id, ct).ConfigureAwait(false);
                if (doc.RootElement.ValueKind == JsonValueKind.Null)
                    return Error(idNode, -32602, $"Network '{id}' not found.");
                var attachedCount = doc.RootElement.TryGetProperty("Containers", out var contEl) && contEl.ValueKind == JsonValueKind.Object
                    ? contEl.EnumerateObject().Count()
                    : 0;
                if (attachedCount > 0)
                    return Error(idNode, -32602, $"Network '{id}' still has {attachedCount} attached container(s). Disconnect them first.");
                if (!ArgBool("confirm"))
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "remove_network",
                        id,
                        attachedContainers = attachedCount,
                        message = "Pass confirm: true to remove this network."
                    }));
                await client.RemoveNetworkAsync(id, ct).ConfigureAwait(false);
                await Audit("network.remove", id, requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, JsonSerializer.Serialize(new { removed = true, id }));
            }

            // ── Image lifecycle (P4.3) & Container recreate (P4.4) ───────────
            case "build_image":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var tag = Arg("tag");
                if (string.IsNullOrWhiteSpace(tag)) return Error(idNode, -32602, "tag is required.");
                var dockerfile = Arg("dockerfile");
                var ctxB64 = Arg("contextTarBase64");
                if (string.IsNullOrWhiteSpace(dockerfile) && string.IsNullOrWhiteSpace(ctxB64))
                    return Error(idNode, -32602, "dockerfile or contextTarBase64 is required.");
                Stream tarStream;
                if (!string.IsNullOrWhiteSpace(ctxB64))
                {
                    byte[] raw;
                    try { raw = Convert.FromBase64String(ctxB64); }
                    catch (FormatException) { return Error(idNode, -32602, "contextTarBase64 is not valid base64."); }
                    tarStream = new MemoryStream(raw);
                }
                else
                {
                    tarStream = DockerSocketClient.CreateDockerfileTar(dockerfile);
                }
                await using (tarStream.ConfigureAwait(false))
                {
                    await using var stream = await client.BuildImageAsync(tarStream, tag.Trim(), "Dockerfile", ArgBool("noCache"), ct)
                        .ConfigureAwait(false);
                    using var reader = new StreamReader(stream);
                    var output = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                    const int maxBytes = 64 * 1024;
                    if (output.Length > maxBytes)
                        output = output[^maxBytes..] + "\n[truncated: true — build output capped at 64 KB]";
                    await Audit("image.build", tag.Trim(), requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                    return TextResult(idNode, output);
                }
            }

            case "tag_image":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                var repo = Arg("repo");
                var tag = string.IsNullOrWhiteSpace(Arg("tag")) ? "latest" : Arg("tag").Trim();
                if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(repo))
                    return Error(idNode, -32602, "id and repo are required.");
                await client.TagImageAsync(id, repo.Trim(), tag, ct).ConfigureAwait(false);
                await Audit("image.tag", $"{repo.Trim()}:{tag}", id);
                return TextResult(idNode, JsonSerializer.Serialize(new { tagged = true, id, repo = repo.Trim(), tag }));
            }

            case "push_image":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var image = Arg("image");
                if (string.IsNullOrWhiteSpace(image)) return Error(idNode, -32602, "image is required.");
                var tag = string.IsNullOrWhiteSpace(Arg("tag")) ? "latest" : Arg("tag").Trim();
                Registry? registry = null;
                var registryId = ArgInt("registryId");
                if (registryId > 0) registry = await _store.GetRegistryByIdAsync(registryId, ct).ConfigureAwait(false);
                await using var stream = await client.PushImageAsync(image.Trim(), tag, registry, ct).ConfigureAwait(false);
                using var reader = new StreamReader(stream);
                var output = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                await Audit("image.push", $"{image.Trim()}:{tag}", requestedHostId.HasValue ? $"host={requestedHostId.Value}" : null);
                return TextResult(idNode, output);
            }

            case "recreate_container":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                var id = Arg("id");
                if (string.IsNullOrWhiteSpace(id)) return Error(idNode, -32602, "id is required.");
                var image = Arg("image");
                var env = ArgArray("env");
                var ports = ArgArray("ports");
                var restartPolicy = Arg("restartPolicy");
                var (newId, backupName, wasRunning) = await client.RecreateContainerAsync(
                    id,
                    string.IsNullOrWhiteSpace(image) ? null : image,
                    env.Length > 0 ? env : null,
                    ports.Length > 0 ? ports : null,
                    string.IsNullOrWhiteSpace(restartPolicy) ? null : restartPolicy,
                    ct).ConfigureAwait(false);
                await Audit("container.recreate", id, $"newId={newId[..Math.Min(12, newId.Length)]} backup={backupName} running={wasRunning}");
                return TextResult(idNode, JsonSerializer.Serialize(new { recreated = true, id = newId, backupName, wasRunning }));
            }

            // ── Kubernetes breadth (P4.7) ────────────────────────────────────
            case "list_k8s_statefulsets":
            case "list_k8s_daemonsets":
            case "list_k8s_jobs":
            case "list_k8s_cronjobs":
            case "list_k8s_configmaps":
            case "list_k8s_ingresses":
            case "list_k8s_pvcs":
            case "list_k8s_events":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var ns = Arg("namespace");
                var nsArg = string.IsNullOrEmpty(ns) ? "*" : ns;
                var node = toolName switch
                {
                    "list_k8s_statefulsets" => await _kube.ListStatefulSetsAsync(cluster, nsArg, ct).ConfigureAwait(false),
                    "list_k8s_daemonsets" => await _kube.ListDaemonSetsAsync(cluster, nsArg, ct).ConfigureAwait(false),
                    "list_k8s_jobs" => await _kube.ListJobsAsync(cluster, nsArg, ct).ConfigureAwait(false),
                    "list_k8s_cronjobs" => await _kube.ListCronJobsAsync(cluster, nsArg, ct).ConfigureAwait(false),
                    "list_k8s_configmaps" => await _kube.ListConfigMapsAsync(cluster, nsArg, ct).ConfigureAwait(false),
                    "list_k8s_ingresses" => await _kube.ListIngressesAsync(cluster, nsArg, ct).ConfigureAwait(false),
                    "list_k8s_pvcs" => await _kube.ListPvcsAsync(cluster, nsArg, ct).ConfigureAwait(false),
                    _ => await _kube.ListEventsAsync(cluster, nsArg, ct).ConfigureAwait(false)
                };
                var items = node is JsonObject obj && obj.TryGetPropertyValue("items", out var it) && it is JsonArray arr
                    ? arr
                    : (node as JsonArray ?? new JsonArray());
                return TextResult(idNode, PaginateList(items, args, 500, ["name", "namespace"]).ToJsonString());
            }

            case "list_k8s_secrets":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var ns = Arg("namespace");
                var arr = await _kube.ListSecretsMetadataAsync(cluster, string.IsNullOrEmpty(ns) ? "*" : ns, ct).ConfigureAwait(false);
                return TextResult(idNode, PaginateList(arr, args, 500, ["name", "namespace"]).ToJsonString());
            }

            case "list_k8s_nodes":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var node = await _kube.ListNodesAsync(cluster, ct).ConfigureAwait(false);
                var items = node is JsonObject obj && obj.TryGetPropertyValue("items", out var it) && it is JsonArray arr
                    ? arr
                    : (node as JsonArray ?? new JsonArray());
                return TextResult(idNode, PaginateList(items, args, 500, ["name"]).ToJsonString());
            }

            case "create_k8s_namespace":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var name = Arg("name");
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                var ok = await _kube.CreateNamespaceAsync(cluster, name.Trim(), ct).ConfigureAwait(false);
                await Audit("cluster.namespace.create", $"{cluster.Name}/{name.Trim()}", null, ok);
                return TextResult(idNode, JsonSerializer.Serialize(new { ok, name = name.Trim() }));
            }

            case "delete_pod":
            {
                var clusterArg = string.IsNullOrWhiteSpace(Arg("cluster")) ? Arg("clusterId") : Arg("cluster");
                var cluster = await ResolveClusterAsync(clusterArg, ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var name = Arg("name");
                var ns = string.IsNullOrWhiteSpace(Arg("namespace")) ? "default" : Arg("namespace").Trim();
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                if (!ArgBool("confirm"))
                    return TextResult(idNode, JsonSerializer.Serialize(new { dryRun = true, action = "delete_pod", cluster = cluster.Name, namespaceName = ns, name, message = "Pass confirm: true to delete this pod." }));
                var ok = await _kube.DeletePodAsync(cluster, name.Trim(), ns, ct).ConfigureAwait(false);
                await Audit("cluster.pod.delete", $"{cluster.Name}/{ns}/{name.Trim()}", null, ok);
                return TextResult(idNode, JsonSerializer.Serialize(new { ok, name = name.Trim(), namespaceName = ns }));
            }

            case "delete_deployment":
            {
                var clusterArg = string.IsNullOrWhiteSpace(Arg("cluster")) ? Arg("clusterId") : Arg("cluster");
                var cluster = await ResolveClusterAsync(clusterArg, ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var name = Arg("name");
                var ns = string.IsNullOrWhiteSpace(Arg("namespace")) ? "default" : Arg("namespace").Trim();
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                if (!ArgBool("confirm"))
                    return TextResult(idNode, JsonSerializer.Serialize(new { dryRun = true, action = "delete_deployment", cluster = cluster.Name, namespaceName = ns, name, message = "Pass confirm: true to delete this deployment." }));
                var ok = await _kube.DeleteDeploymentAsync(cluster, name.Trim(), ns, ct).ConfigureAwait(false);
                await Audit("cluster.deployment.delete", $"{cluster.Name}/{ns}/{name.Trim()}", null, ok);
                return TextResult(idNode, JsonSerializer.Serialize(new { ok, name = name.Trim(), namespaceName = ns }));
            }

            case "restart_statefulset":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var name = Arg("name");
                var ns = string.IsNullOrWhiteSpace(Arg("namespace")) ? "default" : Arg("namespace").Trim();
                if (string.IsNullOrWhiteSpace(name)) return Error(idNode, -32602, "name is required.");
                var ok = await _kube.RestartStatefulSetAsync(cluster, name.Trim(), ns, ct).ConfigureAwait(false);
                await Audit("cluster.statefulset.restart", $"{cluster.Name}/{ns}/{name.Trim()}", null, ok);
                return TextResult(idNode, JsonSerializer.Serialize(new { ok }));
            }

            case "set_deployment_image":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var name = Arg("name");
                var image = Arg("image");
                var ns = string.IsNullOrWhiteSpace(Arg("namespace")) ? "default" : Arg("namespace").Trim();
                var containerName = Arg("container");
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(image))
                    return Error(idNode, -32602, "name and image are required.");
                var ok = await _kube.SetDeploymentImageAsync(cluster, name.Trim(), ns,
                    string.IsNullOrWhiteSpace(containerName) ? null : containerName.Trim(), image.Trim(), ct).ConfigureAwait(false);
                await Audit("cluster.deployment.set_image", $"{cluster.Name}/{ns}/{name.Trim()}", image.Trim(), ok);
                return TextResult(idNode, JsonSerializer.Serialize(new { ok, image = image.Trim() }));
            }

            // ── Host Monitor (P5.7) ──────────────────────────────────────────
            case "get_host_capabilities":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var caps = await collector.GetCapabilitiesAsync(requestedHostId, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(caps));
            }

            case "get_host_metrics":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var sample = await collector.SampleOnceAsync(requestedHostId, ct).ConfigureAwait(false);
                var includeAlerts = args.ValueKind != JsonValueKind.Object
                    || !args.TryGetProperty("includeAlerts", out _)
                    || ArgBool("includeAlerts");
                IReadOnlyList<HostAlertItem>? alerts = null;
                if (includeAlerts)
                {
                    var (_, rules) = await collector.GetAlertRulesAsync(sample.HostId, ct).ConfigureAwait(false);
                    alerts = collector.EvaluateAlertItems(sample, rules);
                }
                var sections = ArgArray("sections");
                if (sections.Length == 0)
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        sample.HostId,
                        sample.TimestampUtc,
                        sample.Capabilities,
                        sample.Cpu,
                        sample.Mem,
                        sample.Pressure,
                        sample.Load,
                        sample.DiskIo,
                        sample.Mounts,
                        sample.Network,
                        sample.Sensors,
                        sample.Identity,
                        sample.Processes,
                        alerts
                    }));
                }
                var set = new HashSet<string>(sections, StringComparer.OrdinalIgnoreCase);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    sample.HostId,
                    sample.TimestampUtc,
                    sample.Capabilities,
                    cpu = set.Contains("cpu") ? sample.Cpu : null,
                    mem = set.Contains("mem") ? sample.Mem : null,
                    pressure = set.Contains("pressure") ? sample.Pressure : null,
                    load = set.Contains("load") ? sample.Load : null,
                    diskIo = set.Contains("diskIO") || set.Contains("disk") ? sample.DiskIo : null,
                    mounts = set.Contains("mounts") || set.Contains("disk") ? sample.Mounts : null,
                    network = set.Contains("network") ? sample.Network : null,
                    sensors = set.Contains("sensors") ? sample.Sensors : null,
                    identity = set.Contains("identity") ? sample.Identity : null,
                    processes = set.Contains("processes") ? sample.Processes : null,
                    alerts = includeAlerts || set.Contains("alerts") ? alerts : null
                }));
            }

            case "get_host_alerts":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var sample = await collector.SampleOnceAsync(requestedHostId, ct).ConfigureAwait(false);
                var (resolvedId, rules) = await collector.GetAlertRulesAsync(sample.HostId, ct).ConfigureAwait(false);
                var alerts = collector.EvaluateAlertItems(sample, rules);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    hostId = resolvedId,
                    timestampUtc = sample.TimestampUtc,
                    rules,
                    count = alerts.Count,
                    alerts
                }));
            }

            case "get_host_history":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var range = string.IsNullOrWhiteSpace(Arg("range")) ? "15m" : Arg("range").Trim();
                if (!HostMetricsCollector.IsSupportedHistoryRange(range))
                    return Error(idNode, -32602, "range must be one of: 1m | 5m | 10m | 15m | 30m | 1h | 12h | 1d | 24h | 7d | 1M.");
                var (resolvedId, sinceUtc, points) = await collector.GetHistoryWithMetaAsync(requestedHostId, range, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new { hostId = resolvedId, range, sinceUtc, count = points.Count, points }));
            }

            case "list_host_processes":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var sample = await collector.SampleOnceAsync(requestedHostId, ct).ConfigureAwait(false);
                if (!sample.Capabilities.Processes.Available || sample.Processes is null)
                    return TextResult(idNode, JsonSerializer.Serialize(new { available = false, reason = sample.Capabilities.Processes.Reason, processes = Array.Empty<object>() }));
                var sort = string.IsNullOrWhiteSpace(Arg("sort")) ? "cpu" : Arg("sort").Trim().ToLowerInvariant();
                var filter = Arg("filter").Trim();
                var limit = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("limit", out _) ? Math.Clamp(ArgInt("limit"), 1, 50) : 10;
                IEnumerable<HostProcessSample> filtered = sample.Processes;
                if (!string.IsNullOrEmpty(filter))
                    filtered = filtered.Where(p =>
                        p.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)
                        || p.User.Contains(filter, StringComparison.OrdinalIgnoreCase)
                        || p.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture).Contains(filter, StringComparison.OrdinalIgnoreCase));
                IEnumerable<HostProcessSample> ordered = sort switch
                {
                    "name" => filtered.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Pid),
                    "pid" => filtered.OrderBy(p => p.Pid),
                    "user" => filtered.OrderBy(p => p.User, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
                    "mem" => filtered.OrderByDescending(p => p.MemPercent),
                    "rss" => filtered.OrderByDescending(p => p.RssBytes),
                    "threads" => filtered.OrderByDescending(p => p.Threads),
                    _ => filtered.OrderByDescending(p => p.CpuPercent)
                };
                return TextResult(idNode, JsonSerializer.Serialize(new { available = true, processes = ordered.Take(limit) }));
            }

            case "list_host_sensors":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var sample = await collector.SampleOnceAsync(requestedHostId, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    available = sample.Capabilities.Sensors.Available,
                    reason = sample.Capabilities.Sensors.Reason,
                    sensors = sample.Sensors ?? Array.Empty<HostSensorSample>()
                }));
            }

            case "get_host_disks":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var sample = await collector.SampleOnceAsync(requestedHostId, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    diskIoAvailable = sample.Capabilities.DiskIo.Available,
                    mountsAvailable = sample.Capabilities.Mounts.Available,
                    mountsReason = sample.Capabilities.Mounts.Reason,
                    diskIo = sample.DiskIo ?? Array.Empty<HostDiskIoSample>(),
                    mounts = sample.Mounts ?? Array.Empty<HostMountSample>()
                }));
            }

            case "get_host_network":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var sample = await collector.SampleOnceAsync(requestedHostId, ct).ConfigureAwait(false);
                return TextResult(idNode, JsonSerializer.Serialize(new
                {
                    available = sample.Capabilities.Network.Available,
                    reason = sample.Capabilities.Network.Reason,
                    interfaces = sample.Network ?? Array.Empty<HostNetworkSample>()
                }));
            }

            case "signal_host_process":
            {
                var collector = OptionalService<HostMetricsCollector>();
                if (collector is null) return Error(idNode, -32603, "HostMetricsCollector is unavailable.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                var pid = ArgInt("pid");
                var signal = string.IsNullOrWhiteSpace(Arg("signal")) ? "SIGTERM" : Arg("signal").Trim();
                if (pid <= 1) return Error(idNode, -32602, "pid must be > 1.");
                if (!ArgBool("confirm"))
                    return TextResult(idNode, JsonSerializer.Serialize(new { dryRun = true, action = "signal_host_process", hostId = requestedHostId ?? 0, pid, signal, message = "Pass confirm: true to send signal." }));
                var host = requestedHostId.HasValue ? await _store.GetDockerHostByIdAsync(requestedHostId.Value, ct).ConfigureAwait(false) : null;
                var client = host is not null ? await _docker.GetAsync(host.Id, ct).ConfigureAwait(false) : null;
                var source = collector.GetSourceFor(host, client);
                var ok = await source.SignalProcessAsync(pid, signal, ct).ConfigureAwait(false);
                await Audit("host.process.signal", $"host:{requestedHostId ?? 0}/pid:{pid}", signal, ok);
                return TextResult(idNode, JsonSerializer.Serialize(new { ok, pid, signal }));
            }

            case "get_image":
            {
                var (client, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                if (client is null) return Error(idNode, -32602, hostErr!);
                using var doc = await client.InspectImageAsync(Arg("id"), ct).ConfigureAwait(false);
                return TextResult(idNode, doc.RootElement.GetRawText());
            }

            // ── Hosts (save / delete) ───────────────────────────────────────
            case "save_host":
            {
                var id = ArgInt("id");
                var host = id > 0 ? await _store.GetDockerHostByIdAsync(id, ct).ConfigureAwait(false) : null;
                host ??= new DockerHost();
                host.Id = id;
                host.Name = Arg("name");
                if (Arg("endpoint").Length > 0) host.Endpoint = Arg("endpoint");
                if (Enum.TryParse<DockerHostKind>(Arg("kind"), true, out var kind)) host.Kind = kind;
                if (host.Kind != DockerHostKind.UnixSocket)
                    host.Endpoint = DockerSocketClient.NormalizeEndpoint(host.Endpoint);
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("enabled", out _)) host.Enabled = ArgBool("enabled");
                if (Arg("wakeOnLanMac").Length > 0) host.WakeOnLanMac = Arg("wakeOnLanMac");
                if (Arg("wakeOnLanBroadcast").Length > 0) host.WakeOnLanBroadcast = Arg("wakeOnLanBroadcast");
                if (Arg("clientCertPem").Length > 0) host.ClientCertPem = Arg("clientCertPem");
                if (Arg("clientKeyPem").Length > 0) host.ClientKeyPem = _vault.ProtectSecret(Arg("clientKeyPem"));
                if (Arg("caCertPem").Length > 0) host.CaCertPem = Arg("caCertPem");
                await _store.UpsertDockerHostAsync(host, ct).ConfigureAwait(false);
                _docker.Invalidate(host.Id);
                await Audit("host.save", host.Name, null);
                return TextResult(idNode, new JsonObject { ["id"] = host.Id, ["name"] = host.Name }.ToJsonString());
            }

            case "delete_host":
            {
                var id = ArgInt("id");
                if (id <= 0) return Error(idNode, -32602, "id is required.");
                var host = await _store.GetDockerHostByIdAsync(id, ct).ConfigureAwait(false);
                if (host is null) return Error(idNode, -32602, $"Host {id} not found.");
                if (host.Kind == DockerHostKind.UnixSocket)
                    return Error(idNode, -32003, "The local Docker host that owns DockManager cannot be deleted.");
                if (!ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "delete_host",
                        id = host.Id,
                        name = host.Name,
                        kind = host.Kind.ToString(),
                        message = "Pass confirm: true to delete this Docker host."
                    }));
                }
                await _store.DeleteDockerHostAsync(id, ct).ConfigureAwait(false);
                _docker.Invalidate(id);
                await Audit("host.delete", $"{host.Name} (#{id})", null);
                return TextResult(idNode, JsonSerializer.Serialize(new { deleted = true, id, name = host.Name }));
            }

            case "get_host_alert_rules":
            {
                var collector = OptionalService<HostMetricsCollector>();
                long resolvedId;
                HostAlertRules rules;
                if (collector is not null)
                {
                    (resolvedId, rules) = await collector.GetAlertRulesAsync(requestedHostId, ct).ConfigureAwait(false);
                }
                else
                {
                    var hosts = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false);
                    resolvedId = requestedHostId is > 0
                        ? requestedHostId.Value
                        : hosts.FirstOrDefault(h => h.Enabled && h.Kind == DockerHostKind.UnixSocket)?.Id ?? 0;
                    rules = await _store.GetConfigObjectAsync($"host.alerts.{resolvedId}", new HostAlertRules(), ct).ConfigureAwait(false);
                }
                return TextResult(idNode, JsonSerializer.Serialize(new { hostId = resolvedId, rules }));
            }

            case "update_host_alert_rules":
            {
                var collector = OptionalService<HostMetricsCollector>();
                long resolvedId;
                HostAlertRules existing;
                if (collector is not null)
                {
                    (resolvedId, existing) = await collector.GetAlertRulesAsync(requestedHostId, ct).ConfigureAwait(false);
                }
                else
                {
                    var hosts = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false);
                    resolvedId = requestedHostId is > 0
                        ? requestedHostId.Value
                        : hosts.FirstOrDefault(h => h.Enabled && h.Kind == DockerHostKind.UnixSocket)?.Id ?? 0;
                    existing = await _store.GetConfigObjectAsync($"host.alerts.{resolvedId}", new HostAlertRules(), ct).ConfigureAwait(false);
                }
                var rulesEl = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("rules", out var re) && re.ValueKind == JsonValueKind.Object
                    ? re
                    : args;
                double ReadDbl(string prop, double fallback) => rulesEl.ValueKind == JsonValueKind.Object
                    && rulesEl.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number
                    ? v.GetDouble() : fallback;
                bool ReadBool(string prop, bool fallback) => rulesEl.ValueKind == JsonValueKind.Object
                    && rulesEl.TryGetProperty(prop, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? v.GetBoolean() : fallback;

                var updated = new HostAlertRules(
                    CpuWarnPercent: Math.Clamp(ReadDbl("cpuWarnPercent", existing.CpuWarnPercent), 1, 100),
                    MemWarnPercent: Math.Clamp(ReadDbl("memWarnPercent", existing.MemWarnPercent), 1, 100),
                    SwapWarnPercent: Math.Clamp(ReadDbl("swapWarnPercent", existing.SwapWarnPercent), 1, 100),
                    MountWarnPercent: Math.Clamp(ReadDbl("mountWarnPercent", existing.MountWarnPercent), 1, 100),
                    MountCritPercent: Math.Clamp(ReadDbl("mountCritPercent", existing.MountCritPercent), 1, 100),
                    TempWarnCelsius: Math.Clamp(ReadDbl("tempWarnCelsius", existing.TempWarnCelsius), 20, 130),
                    PressureSomeWarn: Math.Clamp(ReadDbl("pressureSomeWarn", existing.PressureSomeWarn), 1, 100),
                    ForwardToWebhooks: ReadBool("forwardToWebhooks", existing.ForwardToWebhooks));
                if (collector is not null)
                    resolvedId = await collector.SaveAlertRulesAsync(resolvedId, updated, ct).ConfigureAwait(false);
                else
                    await _store.SetConfigObjectAsync($"host.alerts.{resolvedId}", updated, ct).ConfigureAwait(false);
                await Audit("host.alert_rules.update", $"host#{resolvedId}", null);
                return TextResult(idNode, JsonSerializer.Serialize(new { saved = true, hostId = resolvedId, rules = updated }));
            }

            // ── Kubernetes (cluster CRUD, HTTPRoutes, pod logs) ─────────────
            case "save_cluster":
            {
                var id = ArgInt("id");
                var cluster = id > 0 ? await _store.GetKubeClusterByIdAsync(id, ct).ConfigureAwait(false) : null;
                cluster ??= new KubeCluster();
                cluster.Id = id;
                cluster.Name = Arg("name");
                if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("enabled", out _)) cluster.Enabled = ArgBool("enabled");
                if (Arg("kubeConfigYaml").Length > 0) cluster.KubeConfigYaml = _vault.ProtectSecret(Arg("kubeConfigYaml"));
                if (Arg("token").Length > 0) cluster.Token = _vault.ProtectSecret(Arg("token"));
                if (Arg("clientCertPem").Length > 0) cluster.ClientCertPem = Arg("clientCertPem");
                if (Arg("clientKeyPem").Length > 0) cluster.ClientKeyPem = _vault.ProtectSecret(Arg("clientKeyPem"));
                if (Arg("caCertPem").Length > 0) cluster.CaCertPem = Arg("caCertPem");
                if (Arg("serverUrl").Length > 0) cluster.ServerUrl = Arg("serverUrl");
                if (Arg("context").Length > 0) cluster.Context = Arg("context");
                await _store.UpsertKubeClusterAsync(cluster, ct).ConfigureAwait(false);
                await Audit("cluster.save", cluster.Name, null);
                return TextResult(idNode, new JsonObject { ["id"] = cluster.Id, ["name"] = cluster.Name }.ToJsonString());
            }

            case "delete_cluster":
            {
                var id = ArgInt("id");
                if (id <= 0) return Error(idNode, -32602, "id is required.");
                var cluster = await _store.GetKubeClusterByIdAsync(id, ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, $"Cluster {id} not found.");
                if (!ArgBool("confirm"))
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new
                    {
                        dryRun = true,
                        action = "delete_cluster",
                        id = cluster.Id,
                        name = cluster.Name,
                        message = "Pass confirm: true to delete this Kubernetes cluster."
                    }));
                }
                await _store.DeleteKubeClusterAsync(id, ct).ConfigureAwait(false);
                await Audit("cluster.delete", $"{cluster.Name} (#{id})", null);
                return TextResult(idNode, JsonSerializer.Serialize(new { deleted = true, id, name = cluster.Name }));
            }

            case "list_k8s_httproutes":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var routes = await _kube.ListHttpRoutesAsync(cluster, Arg("namespace"), ct).ConfigureAwait(false);
                return TextResult(idNode, PaginateList(routes.AsArray(), args, 500, ["name", "namespace"]).ToJsonString());
            }

            case "get_k8s_pod_logs":
            {
                var cluster = await ResolveClusterAsync(Arg("cluster"), ct).ConfigureAwait(false);
                if (cluster is null) return Error(idNode, -32602, "No Kubernetes cluster available.");
                var pod = Arg("pod");
                if (pod.Length == 0) return Error(idNode, -32602, "pod is required.");
                var ns = Arg("namespace");
                if (ns.Length == 0) ns = "default";
                var tail = ArgInt("tail");
                if (tail <= 0) tail = 200;
                var logs = await _kube.GetPodLogsAsync(cluster, pod, ns, Arg("container"), tail, ct).ConfigureAwait(false);
                return TextResult(idNode, logs);
            }

            // ── Stack secrets ───────────────────────────────────────────────
            case "save_stack_secret":
            {
                var name = Arg("name");
                var secretName = Arg("secretName");
                if (name.Length == 0 || secretName.Length == 0)
                    return Error(idNode, -32602, "name and secretName are required.");
                if (requestedHostId.HasValue)
                {
                    var (_, hostErr) = await ResolveDockerAsync(requestedHostId, ct).ConfigureAwait(false);
                    if (hostErr is not null) return Error(idNode, -32602, hostErr);
                }
                await _compose.SetStackSecretAsync(name, secretName, Arg("value"), ct).ConfigureAwait(false);
                await Audit("stack.secret", name, requestedHostId.HasValue ? $"{secretName} host={requestedHostId.Value}" : secretName);
                return TextResult(idNode, $"Secret '{secretName}' stored for stack '{name}'.");
            }

            // ── SSO connection probes (P8.13) ───────────────────────────────
            case "test_oidc_provider":
            {
                var provider = Arg("provider");
                if (string.IsNullOrWhiteSpace(provider)) provider = Arg("id");
                if (string.IsNullOrWhiteSpace(provider)) return Error(idNode, -32602, "provider (or id) is required.");
                var cfg = await _store.GetConfigObjectAsync("oidc." + provider, new OidcProviderConfig { Provider = provider }, ct).ConfigureAwait(false);
                var authority = !string.IsNullOrWhiteSpace(cfg.Authority)
                    ? cfg.Authority.TrimEnd('/')
                    : provider.ToLowerInvariant() switch
                    {
                        "google" => "https://accounts.google.com",
                        "microsoft" => $"https://login.microsoftonline.com/{(string.IsNullOrWhiteSpace(cfg.TenantId) ? "common" : cfg.TenantId.Trim())}/v2.0",
                        _ => ""
                    };
                if (string.IsNullOrWhiteSpace(authority))
                    return Error(idNode, -32602, "Authority URL or provider is not configured.");
                var discoveryUrl = authority + "/.well-known/openid-configuration";
                var (allowed, urlErr) = await UrlSecurity.ValidateOutboundUrlAsync(discoveryUrl, allowPrivateNetworks: false, ct).ConfigureAwait(false);
                if (!allowed) return Error(idNode, -32602, urlErr ?? "Invalid OIDC discovery URL.");
                var httpFactory = OptionalService<IHttpClientFactory>();
                if (httpFactory is null) return Error(idNode, -32603, "IHttpClientFactory is unavailable.");
                try
                {
                    var http = httpFactory.CreateClient("import");
                    using var resp = await http.GetAsync(discoveryUrl, ct).ConfigureAwait(false);
                    return TextResult(idNode, JsonSerializer.Serialize(new { ok = resp.IsSuccessStatusCode, statusCode = (int)resp.StatusCode, url = discoveryUrl }));
                }
                catch (Exception ex)
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new { ok = false, statusCode = 0, url = discoveryUrl, error = ex.Message }));
                }
            }

            case "test_saml_sp":
            {
                var cfg = await _store.GetConfigObjectAsync("saml.sp", new SamlSpConfig(), ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(cfg.IdpMetadataUrl))
                    return Error(idNode, -32602, "IdP metadata URL is not configured.");
                var (allowed, urlErr) = await UrlSecurity.ValidateOutboundUrlAsync(cfg.IdpMetadataUrl, allowPrivateNetworks: false, ct).ConfigureAwait(false);
                if (!allowed) return Error(idNode, -32602, urlErr ?? "Invalid IdP metadata URL.");
                var httpFactory = OptionalService<IHttpClientFactory>();
                if (httpFactory is null) return Error(idNode, -32603, "IHttpClientFactory is unavailable.");
                try
                {
                    var http = httpFactory.CreateClient("saml");
                    using var resp = await http.GetAsync(cfg.IdpMetadataUrl, ct).ConfigureAwait(false);
                    return TextResult(idNode, JsonSerializer.Serialize(new { ok = resp.IsSuccessStatusCode, statusCode = (int)resp.StatusCode, url = cfg.IdpMetadataUrl }));
                }
                catch (Exception ex)
                {
                    return TextResult(idNode, JsonSerializer.Serialize(new { ok = false, statusCode = 0, url = cfg.IdpMetadataUrl, error = ex.Message }));
                }
            }

            default:
                return Error(idNode, -32602, $"Unknown tool '{toolName}'.");
        }
    }

    private async Task<(DockerSocketClient? Client, string? Error)> ResolveDockerAsync(long? hostId, CancellationToken ct)
    {
        if (!hostId.HasValue)
            return (await _docker.GetDefaultAsync(ct).ConfigureAwait(false), null);
        if (hostId.Value <= 0)
            return (null, "hostId must be a positive integer.");
        var host = await _store.GetDockerHostByIdAsync(hostId.Value, ct).ConfigureAwait(false);
        if (host is null)
            return (null, $"Unknown Docker host {hostId.Value}.");
        return (await _docker.GetAsync(hostId.Value, ct).ConfigureAwait(false), null);
    }

    private static async Task<string> ResolveContainerKeyAsync(DockerSocketClient client, string idOrName, CancellationToken ct)
    {
        try
        {
            using var doc = await client.InspectContainerAsync(idOrName, ct).ConfigureAwait(false);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("Id", out var idProp)
                && idProp.GetString() is { Length: > 0 } resolved)
                return resolved;
        }
        catch { /* unresolvable identifier: fall back to the raw value */ }
        return idOrName;
    }

    private static string CurrentBuildVersion()
    {
        var attr = typeof(McpServer).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault();
        var raw = attr?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(raw)) return "1.0.0";
        var plus = raw.IndexOf('+');
        return plus > 0 ? raw[..plus] : raw;
    }

    private static long? ParseUnixSeconds(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        if (long.TryParse(raw.Trim(), out var unix)) return unix;
        if (DateTimeOffset.TryParse(raw.Trim(), out var dto)) return dto.ToUnixTimeSeconds();
        return null;
    }

    private static string ComputeContentRevision(string content)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content ?? string.Empty))).ToLowerInvariant()[..16];

    internal static JsonNode PaginateList(JsonArray source, JsonElement args, int maxCap = 500,
        string[]? nameFields = null, string[]? statusFields = null)
    {
        string GetStr(string name) => args.ValueKind == JsonValueKind.Object && args.TryGetProperty(name, out var v)
            ? (v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.ToString())
            : "";

        var filter = GetStr("filter").Trim();
        var status = GetStr("status").Trim();
        JsonElement limEl = default;
        var hasLimit = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("limit", out limEl) && limEl.ValueKind == JsonValueKind.Number;
        var cursorRaw = GetStr("cursor").Trim();
        var hasCursor = cursorRaw.Length > 0;

        IEnumerable<JsonNode?> items = source;

        if (filter.Length > 0)
        {
            items = items.Where(node =>
            {
                if (node is not JsonObject obj) return false;
                if (nameFields is { Length: > 0 })
                {
                    foreach (var field in nameFields)
                    {
                        if (!obj.TryGetPropertyValue(field, out var val) || val is null) continue;
                        if (val is JsonArray arr)
                        {
                            if (arr.Any(x => x is not null && x.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase)))
                                return true;
                        }
                        else if (val.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase))
                            return true;
                    }
                    return false;
                }
                return obj.ToJsonString().Contains(filter, StringComparison.OrdinalIgnoreCase);
            });
        }

        if (status.Length > 0 && statusFields is { Length: > 0 })
        {
            items = items.Where(node =>
            {
                if (node is not JsonObject obj) return false;
                foreach (var field in statusFields)
                {
                    if (obj.TryGetPropertyValue(field, out var val) && val is not null
                        && string.Equals(val.ToString(), status, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                return false;
            });
        }

        var matched = items.Where(n => n is not null).Select(n => n!.DeepClone()).ToList();
        var total = matched.Count;
        var limit = hasLimit ? Math.Clamp(limEl.GetInt32(), 1, maxCap) : maxCap;
        var offset = int.TryParse(cursorRaw, out var parsedCursor) ? Math.Max(0, parsedCursor) : 0;

        if (!hasLimit && !hasCursor && total <= maxCap)
            return new JsonArray(matched.ToArray());

        var page = matched.Skip(offset).Take(limit).ToList();
        var nextOffset = offset + page.Count;
        var hasMore = nextOffset < total;
        return new JsonObject
        {
            ["items"] = new JsonArray(page.ToArray()),
            ["total"] = total,
            ["limit"] = limit,
            ["offset"] = offset,
            ["nextCursor"] = hasMore ? JsonValue.Create(nextOffset.ToString()) : null,
            ["truncated"] = hasMore
        };
    }

    private async Task<KubeCluster?> ResolveClusterAsync(string? nameOrId, CancellationToken ct)
    {
        var clusters = await _store.GetKubeClustersAsync(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(nameOrId))
            return clusters.FirstOrDefault(c => c.Enabled);
        if (long.TryParse(nameOrId.Trim(), out var cid))
            return clusters.FirstOrDefault(c => c.Id == cid)
                ?? clusters.FirstOrDefault(c => string.Equals(c.Name, nameOrId, StringComparison.OrdinalIgnoreCase));
        return clusters.FirstOrDefault(c => string.Equals(c.Name, nameOrId, StringComparison.OrdinalIgnoreCase));
    }

    private static JsonArray FilterTargets(McpScopes scopes, string resource, JsonArray items, params string[] nameKeys)
    {
        if (!scopes.TargetLimited(resource)) return items;
        var filtered = new JsonArray();
        foreach (var item in items)
        {
            var name = nameKeys
                .Select(key => item?[key] switch
                {
                    JsonArray array when array.Count > 0 => array[0]?.GetValue<string>()?.TrimStart('/'),
                    JsonValue value => value.GetValue<string>(),
                    _ => null
                })
                .FirstOrDefault(value => !string.IsNullOrEmpty(value));
            if (name is not null && scopes.AllowsTarget(resource, name))
                filtered.Add(item?.DeepClone());
        }
        return filtered;
    }

    private static JsonNode TextResult(JsonNode? id, string text, bool isError = false)
        => Result(id, new JsonObject
        {
            ["content"] = new JsonArray { new JsonObject { ["type"] = "text", ["text"] = text } },
            ["isError"] = isError
        });

    private static JsonNode Result(JsonNode? id, JsonNode result) => new JsonObject
    {
        ["jsonrpc"] = "2.0",
        ["id"] = id?.DeepClone(),
        ["result"] = result
    };

    private static JsonNode Error(JsonNode? id, int code, string message) => new JsonObject
    {
        ["jsonrpc"] = "2.0",
        ["id"] = id?.DeepClone(),
        ["error"] = new JsonObject { ["code"] = code, ["message"] = message }
    };

    public static bool IsVaultActionBlockedForMcp(string resource, string action)
        => string.Equals(resource, "vault", StringComparison.OrdinalIgnoreCase)
           && (string.Equals(action, "reveal", StringComparison.OrdinalIgnoreCase)
               || string.Equals(action, "backup", StringComparison.OrdinalIgnoreCase));

    /// <summary>Resource + required action for each tool, and which argument names the resource instance.</summary>
    private sealed record ToolAccess(string Resource, string Action, string? TargetArg);

    private static readonly Dictionary<string, ToolAccess> Access = new(StringComparer.Ordinal)
    {
        ["list_stacks"] = new("stack", "list", null),
        ["list_app_templates"] = new("stack", "list", null),
        ["render_app_template"] = new("stack", "read", null),
        ["get_stack"] = new("stack", "read", "name"),
        ["validate_stack"] = new("stack", "read", null),
        ["deploy_stack"] = new("stack", "write", "name"),
        ["save_stack"] = new("stack", "write", "name"),
        ["delete_stack"] = new("stack", "delete", "name"),
        ["stack_action"] = new("stack", "write", "name"),
        ["set_stack_autoupdate"] = new("stack", "write", "name"),
        ["convert_docker_run"] = new("convert", "read", null),
        ["convert_compose_to_k8s"] = new("convert", "read", null),
        ["list_containers"] = new("container", "list", null),
        ["get_container"] = new("container", "read", "id"),
        ["container_action"] = new("container", "write", "id"),
        ["get_container_logs"] = new("container", "read", "id"),
        ["exec_command"] = new("exec", "write", "id"),
        ["list_images"] = new("image", "list", null),
        ["pull_image"] = new("image", "write", "image"),
        ["remove_image"] = new("image", "delete", "id"),
        ["prune_unused_images"] = new("image", "delete", null),
        ["list_registries"] = new("registry", "list", null),
        ["save_registry"] = new("registry", "write", "name"),
        ["delete_registry"] = new("registry", "delete", "id"),
        ["list_hosts"] = new("host", "list", null),
        ["test_host"] = new("host", "read", "id"),
        ["wake_host"] = new("host", "write", "id"),
        ["list_clusters"] = new("cluster", "list", null),
        ["list_k8s_namespaces"] = new("cluster", "read", "cluster"),
        ["list_k8s_pods"] = new("cluster", "read", "cluster"),
        ["list_k8s_deployments"] = new("cluster", "read", "cluster"),
        ["list_k8s_services"] = new("cluster", "read", "cluster"),
        ["restart_k8s_deployment"] = new("cluster", "write", "cluster"),
        ["scale_k8s_deployment"] = new("cluster", "write", "cluster"),
        ["apply_k8s_manifest"] = new("cluster", "write", "cluster"),
        ["list_webhooks"] = new("webhook", "list", null),
        ["save_webhook"] = new("webhook", "write", "name"),
        ["delete_webhook"] = new("webhook", "delete", "id"),
        ["test_webhook"] = new("webhook", "write", "id"),
        ["list_users"] = new("user", "list", null),
        ["get_user"] = new("user", "read", "username"),
        ["create_user"] = new("user", "write", "username"),
        ["update_user"] = new("user", "write", "username"),
        ["list_portal_apps"] = new("portal", "list", null),
        ["save_portal_app"] = new("portal", "write", "subdomain"),
        ["delete_portal_app"] = new("portal", "delete", "subdomain"),
        ["refresh_portal"] = new("portal", "write", null),
        ["get_settings"] = new("system", "read", null),
        ["update_settings"] = new("system", "write", null),
        ["list_audit"] = new("audit", "list", null),
        ["get_events"] = new("audit", "list", null),
        ["list_volumes"] = new("volume", "list", null),
        ["inspect_volume"] = new("volume", "read", "name"),
        ["create_volume"] = new("volume", "write", "name"),
        ["remove_volume"] = new("volume", "delete", "name"),
        ["prune_volumes"] = new("volume", "delete", null),
        ["list_networks"] = new("network", "list", null),
        ["inspect_network"] = new("network", "read", "id"),
        ["create_network"] = new("network", "write", "name"),
        ["connect_container"] = new("network", "write", "networkId"),
        ["disconnect_container"] = new("network", "write", "networkId"),
        ["remove_network"] = new("network", "delete", "id"),
        ["build_image"] = new("image", "write", "tag"),
        ["tag_image"] = new("image", "write", "id"),
        ["push_image"] = new("image", "write", "image"),
        ["recreate_container"] = new("container", "write", "id"),
        ["list_k8s_statefulsets"] = new("cluster", "read", "cluster"),
        ["list_k8s_daemonsets"] = new("cluster", "read", "cluster"),
        ["list_k8s_jobs"] = new("cluster", "read", "cluster"),
        ["list_k8s_cronjobs"] = new("cluster", "read", "cluster"),
        ["list_k8s_configmaps"] = new("cluster", "read", "cluster"),
        ["list_k8s_secrets"] = new("cluster", "read", "cluster"),
        ["list_k8s_ingresses"] = new("cluster", "read", "cluster"),
        ["list_k8s_nodes"] = new("cluster", "read", "cluster"),
        ["list_k8s_pvcs"] = new("cluster", "read", "cluster"),
        ["list_k8s_events"] = new("cluster", "read", "cluster"),
        ["create_k8s_namespace"] = new("cluster", "write", "cluster"),
        ["delete_pod"] = new("cluster", "delete", "cluster"),
        ["delete_deployment"] = new("cluster", "delete", "cluster"),
        ["restart_statefulset"] = new("cluster", "write", "cluster"),
        ["set_deployment_image"] = new("cluster", "write", "cluster"),
        ["get_host_metrics"] = new("host", "read", null),
        ["get_host_history"] = new("host", "read", null),
        ["list_host_processes"] = new("host", "read", null),
        ["list_host_sensors"] = new("host", "read", null),
        ["get_host_disks"] = new("host", "read", null),
        ["get_host_network"] = new("host", "read", null),
        ["get_host_capabilities"] = new("host", "read", null),
        ["signal_host_process"] = new("host", "write", null),
        ["get_host_alert_rules"] = new("host", "read", null),
        ["update_host_alert_rules"] = new("host", "write", null),
        ["get_system_settings"] = new("system", "read", null),
        ["update_system_settings"] = new("system", "write", null),
        ["create_backup"] = new("system", "read", null),
        ["restore_backup"] = new("system", "write", null),
        ["create_container"] = new("container", "write", "name"),
        ["list_container_files"] = new("container", "read", "id"),
        ["read_container_file"] = new("container", "read", "id"),
        ["get_container_stats"] = new("container", "read", "id"),
        ["get_container_metrics"] = new("container", "read", "id"),
        ["get_container_network"] = new("container", "read", "id"),
        ["scan_container_cves"] = new("container", "read", "id"),
        ["export_container_compose"] = new("container", "read", "id"),
        ["write_container_file"] = new("container", "write", "id"),
        ["download_container_file"] = new("container", "read", "id"),
        ["import_stack"] = new("stack", "write", "name"),
        ["get_stack_stats"] = new("stack", "read", "name"),
        ["list_stack_secrets"] = new("stack", "list", null),
        ["delete_stack_secret"] = new("stack", "delete", "name"),
        ["list_portal_candidates"] = new("portal", "read", null),
        ["bulk_add_portal_apps"] = new("portal", "write", null),
        ["reorder_portal_apps"] = new("portal", "write", null),
        ["get_portal_app_logs"] = new("portal", "read", "subdomain"),
        ["get_portal_landing"] = new("portal", "list", null),
        ["enroll_host_agent"] = new("host", "write", "name"),
        ["test_cluster"] = new("cluster", "read", "id"),
        ["get_system_info"] = new("system", "read", null),
        ["get_system_health"] = new("system", "read", null),
        ["get_system_dashboard"] = new("system", "read", null),
        ["get_system_network"] = new("system", "read", null),
        ["regenerate_certificate"] = new("system", "write", null),
        ["get_certificate_download"] = new("system", "read", null),
        ["get_acme_settings"] = new("system", "read", null),
        ["update_acme_settings"] = new("system", "write", null),
        ["issue_acme_certificate"] = new("system", "write", null),
        ["get_self_update"] = new("system", "read", null),
        ["update_self_update"] = new("system", "write", null),
        ["check_self_update"] = new("system", "read", null),
        ["apply_self_update"] = new("system", "write", null),
        ["get_oidc_provider"] = new("system", "read", null),
        ["save_oidc_provider"] = new("system", "write", null),
        ["test_oidc_provider"] = new("system", "read", null),
        ["get_saml_sp"] = new("system", "read", null),
        ["save_saml_sp"] = new("system", "write", null),
        ["test_saml_sp"] = new("system", "read", null),
        ["get_saml_idp"] = new("system", "read", null),
        ["save_saml_idp"] = new("system", "write", null),
        ["get_image"] = new("image", "read", "id"),
        ["save_host"] = new("host", "write", "name"),
        ["delete_host"] = new("host", "delete", "id"),
        ["save_cluster"] = new("cluster", "write", "name"),
        ["delete_cluster"] = new("cluster", "delete", "id"),
        ["list_k8s_httproutes"] = new("cluster", "read", "cluster"),
        ["get_k8s_pod_logs"] = new("cluster", "read", "cluster"),
        ["save_stack_secret"] = new("stack", "write", "name"),
        ["get_host_alerts"] = new("host", "read", null),
        ["list_pending_users"] = new("user", "list", null),
        ["set_stack_settings"] = new("stack", "write", "name"),
        ["check_stack_updates"] = new("stack", "read", "name"),
        ["get_stack_update_history"] = new("stack", "read", "name"),
        ["rollback_stack"] = new("stack", "write", "name"),
        ["get_self_update_history"] = new("system", "read", null),
        ["rollback_self_update"] = new("system", "write", null),
        ["list_update_history"] = new("audit", "read", null),
        ["get_recommendations"] = new("system", "read", null),
        ["list_rbac_roles"] = new("user", "list", null),
        ["list_rbac_teams"] = new("user", "list", null),
        ["list_vault_secrets"] = new("vault", "list", null),
        ["sync_stack_secrets"] = new("vault", "write", "stack")
    };

    /// <summary>Looks up a tool's effective resource and action for policy/UI confirmation checks.</summary>
    public static bool TryGetToolPolicy(string toolName, JsonElement? args, out string resource, out string action)
    {
        if (!Access.TryGetValue(toolName, out var access))
        {
            resource = "";
            action = "";
            return false;
        }
        resource = access.Resource;
        action = access.Action;
        if (toolName == "container_action" && args is { ValueKind: JsonValueKind.Object } obj
            && obj.TryGetProperty("action", out var actEl)
            && string.Equals(actEl.GetString(), "remove", StringComparison.OrdinalIgnoreCase))
        {
            action = "delete";
        }
        return true;
    }

    private static JsonArray ToolDefinitions(McpScopes scopes)
    {
        static JsonObject Tool(string name, string description, JsonObject properties, JsonArray required)
            => new()
            {
                ["name"] = name,
                ["description"] = description,
                ["inputSchema"] = new JsonObject
                {
                    ["type"] = "object",
                    ["properties"] = properties,
                    ["required"] = required
                }
            };

        static JsonObject Str(string description) => new() { ["type"] = "string", ["description"] = description };
        static JsonObject Num(string description) => new() { ["type"] = "number", ["description"] = description };
        static JsonObject Bool(string description) => new() { ["type"] = "boolean", ["description"] = description };
        static JsonObject Arr(string description) => new() { ["type"] = "array", ["items"] = Str("Value"), ["description"] = description };
        static JsonArray Req(params string[] names) => new(names.Select(n => (JsonNode)JsonValue.Create(n)!).ToArray());

        var tools = new List<(string Name, JsonNode Definition)>
        {
            ("list_stacks", Tool("list_stacks", "List compose stacks with their live Docker state and auto-update counters (capped at 500; supports filter, status, limit, cursor).", new JsonObject { ["filter"] = Str("Name substring filter (optional)"), ["status"] = Str("State filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)"), ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("list_app_templates", Tool("list_app_templates", "List curated ready-to-deploy Compose app templates (Monitoring, Databases, Utilities, Networking, Media, Developer, Productivity, including Zabbix, Grafana, Uptime Kuma, PostgreSQL, etc.).", new JsonObject { ["category"] = Str("Optional category filter"), ["filter"] = Str("Optional search substring") }, Req())),
            ("render_app_template", Tool("render_app_template", "Render a curated app template into ready-to-save Compose YAML (auto-generates any omitted secret variables). Follow with save_stack and deploy_stack.", new JsonObject { ["id"] = Str("Template id from list_app_templates (e.g. zabbix, uptime-kuma, postgres-redis)"), ["variables"] = new JsonObject { ["type"] = "object", ["description"] = "Optional key/value overrides for template variables" } }, Req("id"))),
            ("get_stack", Tool("get_stack", "Return a stack's compose YAML, revision hash, and metadata. Optional hostId validates the target Docker host.", new JsonObject { ["name"] = Str("Stack name"), ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("validate_stack", Tool("validate_stack", "Validate compose YAML against the schema: parse errors with line/column, unknown keys, invalid enum values and bad port mappings. Pass 'yaml', or a saved stack 'name'.", new JsonObject { ["yaml"] = Str("Compose YAML to validate"), ["name"] = Str("Existing stack name (alternative to yaml)") }, Req())),
            ("deploy_stack", Tool("deploy_stack", "Deploy (or reconcile) a compose stack by name.", new JsonObject { ["name"] = Str("Stack name"), ["hostId"] = Num("Docker host id (optional; defaults to local host)") }, Req("name"))),
            ("save_stack", Tool("save_stack", "Save a compose stack's YAML. Last-write-wins unless expectedRevision is provided (from get_stack); optional hostId targets a remote Docker host.", new JsonObject { ["name"] = Str("Stack name"), ["yaml"] = Str("Compose YAML"), ["hostId"] = Num("Docker host id (optional)"), ["expectedRevision"] = Str("Optional revision hash from get_stack for optimistic concurrency") }, Req("name", "yaml"))),
            ("delete_stack", Tool("delete_stack", "Delete a compose stack and its files. Returns a dry-run preview unless confirm: true. Optional hostId validates the target Docker host.", new JsonObject { ["name"] = Str("Stack name"), ["hostId"] = Num("Docker host id (optional)"), ["confirm"] = Bool("Set true to execute deletion; omit or false for dry-run preview") }, Req("name"))),
            ("stack_action", Tool("stack_action", "Run a lifecycle action on a stack.", new JsonObject { ["name"] = Str("Stack name"), ["action"] = Str("start | stop | restart | down | update"), ["hostId"] = Num("Docker host id (optional; defaults to local host)") }, Req("name", "action"))),
            ("set_stack_autoupdate", Tool("set_stack_autoupdate", "Configure per-stack auto-update.", new JsonObject { ["name"] = Str("Stack name"), ["enabled"] = Bool("Enabled"), ["intervalMinutes"] = Num("Check interval"), ["pruneOldImages"] = Bool("Prune old images"), ["keepRollbackImages"] = Num("Old images to retain for rollback (0-10, default 2)"), ["rollbackOnFailure"] = Bool("Roll back on failure") }, Req("name"))),
            ("convert_docker_run", Tool("convert_docker_run", "Convert a 'docker run' command line into a compose document.", new JsonObject { ["command"] = Str("The docker run command") }, Req("command"))),
            ("convert_compose_to_k8s", Tool("convert_compose_to_k8s", "Convert compose YAML (or a saved stack) into Kubernetes manifests.", new JsonObject { ["yaml"] = Str("Compose YAML"), ["stack"] = Str("Existing stack name (alternative to yaml)") }, Req())),
            ("list_containers", Tool("list_containers", "List containers on a Docker host (defaults to the local host; capped at 500; supports filter, status, limit, cursor).", new JsonObject { ["hostId"] = Num("Docker host id (optional)"), ["filter"] = Str("Name/ID/image substring filter (optional)"), ["status"] = Str("Container state filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("get_container", Tool("get_container", "Inspect one container.", new JsonObject { ["id"] = Str("Container id or name"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("container_action", Tool("container_action", "Start, stop, restart, pause, unpause, or remove a container. When action is 'remove', returns a dry-run preview unless confirm: true.", new JsonObject { ["id"] = Str("Container id or name"), ["action"] = Str("start | stop | restart | remove | pause | unpause"), ["confirm"] = Bool("Required true when action is 'remove'; omit or false for dry-run preview"), ["hostId"] = Num("Docker host id (optional)") }, Req("id", "action"))),
            ("get_container_logs", Tool("get_container_logs", "Fetch recent logs from a container (64 KB cap; optional since, until, timestamps, and server-side grep).", new JsonObject { ["id"] = Str("Container id or name"), ["tail"] = Num("Number of lines (default 200)"), ["since"] = Str("Start time (ISO-8601 or Unix seconds)"), ["until"] = Str("End time (ISO-8601 or Unix seconds)"), ["timestamps"] = Bool("Include timestamps (default true)"), ["grep"] = Str("Server-side case-insensitive substring filter"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("exec_command", Tool("exec_command", "Execute a command inside a container with optional env, workdir, user, stdin, and timeoutSeconds (default 30s, 64 KB output cap). Non-zero exits return exitCode + stderr without raising a tool error.", new JsonObject { ["id"] = Str("Container id or name"), ["command"] = new JsonObject { ["type"] = "array", ["items"] = Str("Argument") }, ["env"] = Arr("Optional KEY=VALUE environment variables"), ["workdir"] = Str("Optional working directory"), ["user"] = Str("Optional user (name or uid[:gid])"), ["timeoutSeconds"] = Num("Optional timeout in seconds (1-300, default 30)"), ["stdin"] = Str("Optional stdin text fed then closed"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("list_images", Tool("list_images", "List images on a Docker host (defaults to the local host; capped at 500; supports filter, limit, cursor).", new JsonObject { ["hostId"] = Num("Docker host id (optional)"), ["filter"] = Str("RepoTag/ID substring filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("pull_image", Tool("pull_image", "Pull an image from a registry.", new JsonObject { ["image"] = Str("Repository"), ["tag"] = Str("Tag"), ["registryId"] = Num("Registry id"), ["hostId"] = Num("Docker host id (optional)") }, Req("image"))),
            ("remove_image", Tool("remove_image", "Remove an image from a Docker host. Returns a dry-run preview unless confirm: true.", new JsonObject { ["id"] = Str("Image id"), ["confirm"] = Bool("Set true to execute removal; omit or false for dry-run preview"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("prune_unused_images", Tool("prune_unused_images", "Remove all unused images from a Docker host (defaults to the local host). Returns a dry-run preview unless confirm: true.", new JsonObject { ["confirm"] = Bool("Set true to execute prune; omit or false for dry-run preview"), ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("list_registries", Tool("list_registries", "List configured image registries.", new JsonObject(), Req())),
            ("save_registry", Tool("save_registry", "Create or update a private registry.", new JsonObject { ["id"] = Num("Existing id"), ["name"] = Str("Name"), ["url"] = Str("Registry URL"), ["username"] = Str("Username"), ["password"] = Str("Password / token"), ["ignoreSslErrors"] = Bool("Ignore SSL"), ["isDefault"] = Bool("Default registry") }, Req("name"))),
            ("delete_registry", Tool("delete_registry", "Delete a registry. Returns a dry-run preview unless confirm: true.", new JsonObject { ["id"] = Num("Registry id"), ["confirm"] = Bool("Set true to execute deletion; omit or false for dry-run preview") }, Req("id"))),
            ("list_hosts", Tool("list_hosts", "List Docker hosts.", new JsonObject(), Req())),
            ("test_host", Tool("test_host", "Check that a Docker host is reachable.", new JsonObject { ["id"] = Num("Host id") }, Req("id"))),
            ("wake_host", Tool("wake_host", "Send a Wake-on-LAN packet to a host.", new JsonObject { ["id"] = Num("Host id") }, Req("id"))),
            ("list_clusters", Tool("list_clusters", "List Kubernetes clusters.", new JsonObject(), Req())),
            ("list_k8s_namespaces", Tool("list_k8s_namespaces", "List namespaces in a cluster (capped at 500; supports filter, status, limit, cursor).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["filter"] = Str("Name substring filter (optional)"), ["status"] = Str("Phase/status filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_pods", Tool("list_k8s_pods", "List pods across a cluster (capped at 500; supports filter, status, limit, cursor).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace, or '*' for all"), ["filter"] = Str("Name/namespace substring filter (optional)"), ["status"] = Str("Pod phase filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_deployments", Tool("list_k8s_deployments", "List deployments in a cluster (capped at 500; supports filter, status, limit, cursor).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace, or '*' for all"), ["filter"] = Str("Name/namespace substring filter (optional)"), ["status"] = Str("Status filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_services", Tool("list_k8s_services", "List services in a cluster (capped at 500; supports filter, status, limit, cursor).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace, or '*' for all"), ["filter"] = Str("Name/namespace substring filter (optional)"), ["status"] = Str("Service type filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("restart_k8s_deployment", Tool("restart_k8s_deployment", "Roll out (restart) a deployment.", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace"), ["name"] = Str("Deployment name") }, Req("name"))),
            ("scale_k8s_deployment", Tool("scale_k8s_deployment", "Scale a deployment.", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace"), ["name"] = Str("Deployment name"), ["replicas"] = Num("Replica count") }, Req("name", "replicas"))),
            ("apply_k8s_manifest", Tool("apply_k8s_manifest", "Apply a multi-document Kubernetes manifest.", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["yaml"] = Str("Manifest YAML"), ["namespace"] = Str("Default namespace") }, Req("yaml"))),
            ("list_webhooks", Tool("list_webhooks", "List webhook notifications.", new JsonObject(), Req())),
            ("save_webhook", Tool("save_webhook", "Create or update a webhook.", new JsonObject { ["id"] = Num("Existing id"), ["name"] = Str("Name"), ["kind"] = Str("Discord | Telegram | Slack | Ntfy | Gotify | GenericHmac"), ["url"] = Str("Webhook URL"), ["chatId"] = Str("Telegram chat id"), ["secret"] = Str("Secret / token"), ["events"] = Str("Comma-separated events"), ["enabled"] = Bool("Enabled") }, Req("name", "url"))),
            ("delete_webhook", Tool("delete_webhook", "Delete a webhook. Returns a dry-run preview unless confirm: true.", new JsonObject { ["id"] = Num("Webhook id"), ["confirm"] = Bool("Set true to execute deletion; omit or false for dry-run preview") }, Req("id"))),
            ("test_webhook", Tool("test_webhook", "Send a test notification through a webhook.", new JsonObject { ["id"] = Num("Webhook id") }, Req("id"))),
            ("list_users", Tool("list_users", "List user accounts (Admin accounts are marked protected and cannot be modified via MCP).", new JsonObject(), Req())),
            ("list_pending_users", Tool("list_pending_users", "List pending/unapproved user accounts awaiting admin approval (never returns password hashes).", new JsonObject(), Req())),
            ("get_user", Tool("get_user", "Inspect a non-admin user account by username or id.", new JsonObject { ["username"] = Str("Username"), ["id"] = Num("User id (optional)") }, Req())),
            ("create_user", Tool("create_user", "Create a non-admin user account (Viewer or Pending only; Admin is forbidden).", new JsonObject { ["username"] = Str("Username"), ["password"] = Str("Password (>= 8 chars)"), ["email"] = Str("Email (optional)"), ["role"] = Str("Viewer | Pending") }, Req("username", "password"))),
            ("update_user", Tool("update_user", "Update or disable a non-admin user (Admin accounts, promotion to Admin, activating/enabling disabled users, approving pending users, and user deletion are forbidden via MCP).", new JsonObject { ["username"] = Str("Target username"), ["id"] = Num("Target user id (alternative)"), ["role"] = Str("Viewer | Pending"), ["disabled"] = Bool("Set true to disable account (activating/enabling is refused)"), ["email"] = Str("Email"), ["password"] = Str("New password (>= 8 chars)") }, Req())),
            ("list_portal_apps", Tool("list_portal_apps", "List portal applications with full read-modify-write fields (capped at 500; supports filter, status, limit, cursor).", new JsonObject { ["filter"] = Str("Subdomain/name/category substring filter (optional)"), ["status"] = Str("Auth mode filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("save_portal_app", Tool("save_portal_app", "Create or update a portal app.", new JsonObject { ["subdomain"] = Str("Subdomain"), ["name"] = Str("Display name"), ["category"] = Str("Category"), ["icon"] = Str("Icon URL"), ["auth"] = Str("Public | Sso | Admin"), ["autoscale"] = Str("None | Idle15m | Idle1h"), ["targetPort"] = Num("Container port"), ["targetScheme"] = Str("http | https"), ["ignoreSslErrors"] = Bool("Ignore upstream SSL certificate errors"), ["expectedHost"] = Str("Optional Host header sent to upstream"), ["containerName"] = Str("Target container name (optional)"), ["externalUrl"] = Str("External URL"), ["hidden"] = Bool("Hide from the portal"), ["disableOpen"] = Bool("Disable the Open button on the portal card"), ["sortOrder"] = Num("Sort order within category (optional)") }, Req("subdomain"))),
            ("delete_portal_app", Tool("delete_portal_app", "Delete a portal app (DockManager's own entry is protected). Returns a dry-run preview unless confirm: true.", new JsonObject { ["subdomain"] = Str("Subdomain"), ["confirm"] = Bool("Set true to execute deletion; omit or false for dry-run preview") }, Req("subdomain"))),
            ("refresh_portal", Tool("refresh_portal", "Re-run portal auto-discovery.", new JsonObject(), Req())),
            ("get_settings", Tool("get_settings", "[Deprecated alias — prefer get_system_settings] Read the flat portal-domain subset of settings (delegates to get_system_settings).", new JsonObject(), Req())),
            ("update_settings", Tool("update_settings", "[Deprecated alias — prefer update_system_settings] Update portal domain / LAN IP (optionally regenerate the certificate) by delegating to update_system_settings.", new JsonObject { ["portalDomain"] = Str("Portal domain"), ["lanIp"] = Str("LAN IP"), ["regenerateCertificate"] = Bool("Regenerate certificate") }, Req())),
            ("get_system_settings", Tool("get_system_settings", "Read the full /api/system/settings object (portalDomain, portalDomainSource, portalDomainFromEnv, lanIp, dataDirectory, version, and nested certificate details), unlike get_settings which returns the portal-domain subset.", new JsonObject(), Req())),
            ("update_system_settings", Tool("update_system_settings", "Update system settings (portalDomain, lanIp, regenerateCertificate) and return the full /api/system/settings response object. Accepts either top-level fields or a nested settings object.", new JsonObject { ["settings"] = new JsonObject { ["type"] = "object", ["description"] = "Optional nested settings object { portalDomain?, lanIp?, regenerateCertificate? }" }, ["portalDomain"] = Str("Portal domain (optional)"), ["lanIp"] = Str("LAN IP (optional)"), ["regenerateCertificate"] = Bool("Regenerate certificate (optional)") }, Req())),
            ("create_backup", Tool("create_backup", "Create a consistent zip backup (dockmanager.db, config/system.json, stacks/*) written to EHDM_BACKUP_DIR (default /data/backups) and return {path, bytes, sha256}. Never returns inline base64; unpinned backups are auto-deleted after 1 hour.", new JsonObject { ["pin"] = Bool("Pin backup to prevent automatic deletion after 1 hour (default false)") }, Req())),
            ("restore_backup", Tool("restore_backup", "Validate and restore a DockManager backup zip from path (inside EHDM_BACKUP_DIR) or contentBase64 (64 MB cap). Returns a dry-run validation summary unless confirm is true; with confirm: true, takes a pre-restore DB copy and triggers restart.", new JsonObject { ["path"] = Str("Backup file path inside EHDM_BACKUP_DIR (optional if contentBase64 is set)"), ["contentBase64"] = Str("Base64-encoded backup zip (optional if path is set; 64 MB cap)"), ["confirm"] = Bool("Set true to execute restore and restart DockManager") }, Req())),
            ("list_audit", Tool("list_audit", "Read the recent audit log with optional actor, action, from/to, filter, offset/cursor, and limit (<=200).", new JsonObject { ["actor"] = Str("Actor kind or detail filter (optional)"), ["action"] = Str("Action substring filter (optional)"), ["from"] = Str("Start timestamp ISO-8601 (optional)"), ["to"] = Str("End timestamp ISO-8601 (optional)"), ["filter"] = Str("Target/detail substring filter (optional)"), ["offset"] = Num("Pagination offset (optional)"), ["cursor"] = Str("Pagination cursor (optional)"), ["limit"] = Num("Max entries (1-200, default 50)") }, Req())),
            ("get_events", Tool("get_events", "Read recent control-plane and container events from the 500-event SQLite-backed ring buffer (7-day retention) without SSE polling.", new JsonObject { ["sinceId"] = Num("Only return events with id > sinceId (optional)"), ["limit"] = Num("Max events (1-500, default 100)"), ["kind"] = Str("Filter by event kind, action substring, or actor (optional)"), ["level"] = Str("Filter by level: info | warn | error (optional)") }, Req())),
            ("create_container", Tool("create_container", "Create and optionally start a container from an image with full compose-service options (volumes, networks, networkMode, labels, devices, privileged, limits, capabilities, healthcheck, user, workingDir, entrypoint, command). Optional hostId targets a remote Docker host.", new JsonObject { ["image"] = Str("Image reference"), ["name"] = Str("Container name (optional)"), ["command"] = new JsonObject { ["description"] = "Command string or argv array (optional)" }, ["entrypoint"] = new JsonObject { ["description"] = "Entrypoint string or argv array (optional)" }, ["env"] = Arr("KEY=VALUE entries"), ["ports"] = Arr("host:container[/proto] mappings"), ["volumes"] = Arr("Bind/volume specs (host:container[:ro|rw])"), ["networks"] = Arr("Docker network names to attach"), ["networkMode"] = Str("Network mode (bridge | host | none | container:...)"), ["labels"] = new JsonObject { ["description"] = "Labels object {k: v} or array ['k=v']" }, ["devices"] = Arr("Device mappings (host:container[:rwm])"), ["privileged"] = Bool("Run container in privileged mode"), ["capAdd"] = Arr("Linux capabilities to add"), ["capDrop"] = Arr("Linux capabilities to drop"), ["memoryLimitMb"] = Num("Memory limit in MiB"), ["cpuLimit"] = Num("CPU core limit (e.g. 1.5)"), ["workingDir"] = Str("Working directory inside container"), ["user"] = Str("User (name or uid[:gid])"), ["healthcheck"] = new JsonObject { ["type"] = "object", ["description"] = "{ test: string[], intervalSeconds?, timeoutSeconds?, retries?, startPeriodSeconds? }" }, ["restartPolicy"] = Str("no | always | unless-stopped | on-failure"), ["start"] = Bool("Start immediately (default true)"), ["hostId"] = Num("Docker host id (optional)") }, Req("image"))),
            ("list_container_files", Tool("list_container_files", "List a directory inside a container.", new JsonObject { ["id"] = Str("Container id or name"), ["path"] = Str("Directory path"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("read_container_file", Tool("read_container_file", "Read a file from a container (text or base64, capped at 128 KB).", new JsonObject { ["id"] = Str("Container id or name"), ["path"] = Str("File path"), ["hostId"] = Num("Docker host id (optional)") }, Req("id", "path"))),
            ("get_container_stats", Tool("get_container_stats", "Read a one-shot live CPU, memory, block I/O and network stats snapshot for a container. Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Container id or name"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("get_container_metrics", Tool("get_container_metrics", "Read extended stats and sampled network traffic timeline for a container. Optional hostId targets a remote Docker host; optional since filters samples.", new JsonObject { ["id"] = Str("Container id or name"), ["hostId"] = Num("Docker host id (optional)"), ["since"] = Str("Optional ISO-8601 timestamp or Unix seconds") }, Req("id"))),
            ("get_container_network", Tool("get_container_network", "Read the sampled 24-hour network traffic timeline (rates, totals, drops/errors, TCP resets) for a container. Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Container id or name"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("scan_container_cves", Tool("scan_container_cves", "Run an agentless OSV.dev vulnerability scan against packages inside a container. Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Container id or name"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("export_container_compose", Tool("export_container_compose", "Export a container's inspect configuration as a compose YAML document. Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Container id or name"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("write_container_file", Tool("write_container_file", "Write a base64-encoded file into a container via /archive (1 MB cap). Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Container id or name"), ["path"] = Str("Target file path inside container"), ["contentBase64"] = Str("Base64-encoded file bytes (max 1 MB)"), ["hostId"] = Num("Docker host id (optional)") }, Req("id", "path", "contentBase64"))),
            ("download_container_file", Tool("download_container_file", "Download a file from a container as base64 with byte size (1 MB cap; oversized files are rejected). Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Container id or name"), ["path"] = Str("File path inside container"), ["hostId"] = Num("Docker host id (optional)") }, Req("id", "path"))),
            ("import_stack", Tool("import_stack", "Import a compose stack YAML from an HTTPS URL, including GitHub/GitLab file, tree, and repo URLs (1 MB cap, SSRF-guarded). Optional hostId is accepted for parity.", new JsonObject { ["name"] = Str("Stack name"), ["url"] = Str("Compose YAML URL"), ["hostId"] = Num("Docker host id (optional)") }, Req("name", "url"))),
            ("get_stack_stats", Tool("get_stack_stats", "Read per-service container state and resource stats for a compose stack. Optional hostId targets a remote Docker host.", new JsonObject { ["name"] = Str("Stack name"), ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("list_stack_secrets", Tool("list_stack_secrets", "List stored vault secret names and metadata (values are never returned). Optional stack filters to one stack.", new JsonObject { ["stack"] = Str("Stack name (optional)") }, Req())),
            ("delete_stack_secret", Tool("delete_stack_secret", "Delete a stored vault secret by name (optionally scoped to a stack). Returns a dry-run preview unless confirm: true. Optional hostId validates the target Docker host.", new JsonObject { ["name"] = Str("Secret name"), ["stack"] = Str("Stack name (optional)"), ["hostId"] = Num("Docker host id (optional)"), ["confirm"] = Bool("Set true to execute deletion; omit or false for dry-run preview") }, Req("name"))),
            ("list_portal_candidates", Tool("list_portal_candidates", "List available not-yet-catalogued portal app candidates for a Docker host or Kubernetes cluster. Pass either hostId or clusterId.", new JsonObject { ["hostId"] = Num("Docker host id (optional)"), ["clusterId"] = Num("Kubernetes cluster id (optional)") }, Req())),
            ("bulk_add_portal_apps", Tool("bulk_add_portal_apps", "Bulk-add portal applications (fails atomically if any subdomain conflicts).", new JsonObject { ["apps"] = new JsonObject { ["type"] = "array", ["description"] = "Array of portal app candidate objects (subdomain, name, targetPort, etc.)" } }, Req("apps"))),
            ("reorder_portal_apps", Tool("reorder_portal_apps", "Persist manual display order of portal applications by subdomain list.", new JsonObject { ["order"] = Arr("Ordered list of portal app subdomains") }, Req("order"))),
            ("get_portal_app_logs", Tool("get_portal_app_logs", "Read recent reverse-proxy request logs for a portal app (max 250 entries).", new JsonObject { ["subdomain"] = Str("Portal app subdomain"), ["limit"] = Num("Max log entries (1-250, default 100)") }, Req("subdomain"))),
            ("get_portal_landing", Tool("get_portal_landing", "Read the portal landing catalogue with resolved URLs (optionally including hidden apps).", new JsonObject { ["includeHidden"] = Bool("Include hidden apps (default false)") }, Req())),
            ("enroll_host_agent", Tool("enroll_host_agent", "Issue mTLS client/server certificates and generate a docker-compose snippet to enroll a remote Docker host agent.", new JsonObject { ["name"] = Str("Agent common name"), ["host"] = Str("Agent hostname or IP (optional)"), ["port"] = Num("Agent mTLS port (default 2376)") }, Req("name"))),
            ("test_cluster", Tool("test_cluster", "Test connectivity to a Kubernetes cluster by id.", new JsonObject { ["id"] = Num("Cluster id") }, Req("id"))),
            ("get_system_info", Tool("get_system_info", "Read DockManager version, portal domain, host/cluster counts, uptime and SSO status.", new JsonObject(), Req())),
            ("get_system_health", Tool("get_system_health", "Read DockManager health status, current UTC time and build version.", new JsonObject(), Req())),
            ("get_system_dashboard", Tool("get_system_dashboard", "Read aggregated dashboard totals and per-container metrics. Optional hostId targets a remote Docker host; fresh bypasses the 1s cache.", new JsonObject { ["hostId"] = Num("Docker host id (optional)"), ["fresh"] = Bool("Bypass 1s cache (default false)") }, Req())),
            ("get_system_network", Tool("get_system_network", "Read host network traffic summary (1h/24h totals, drops/errors, TCP resets, interfaces). Optional hostId targets a remote Docker host.", new JsonObject { ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("regenerate_certificate", Tool("regenerate_certificate", "Regenerate the internal CA-signed TLS server certificate with custom DNS names and IP addresses.", new JsonObject { ["dnsNames"] = Arr("DNS SANs (optional)"), ["ipAddresses"] = Arr("IP SANs (optional)") }, Req())),
            ("get_certificate_download", Tool("get_certificate_download", "Download the internal Root CA certificate in PEM format.", new JsonObject(), Req())),
            ("get_acme_settings", Tool("get_acme_settings", "Read Let's Encrypt ACME configuration and active certificate details.", new JsonObject(), Req())),
            ("update_acme_settings", Tool("update_acme_settings", "Update Let's Encrypt ACME configuration (enabled, domain, email, useStaging, directoryUrl).", new JsonObject { ["enabled"] = Bool("Enabled"), ["domain"] = Str("Comma-separated domain(s)"), ["email"] = Str("Contact email"), ["useStaging"] = Bool("Use Let's Encrypt staging directory"), ["directoryUrl"] = Str("Custom ACME directory URL (optional)") }, Req())),
            ("issue_acme_certificate", Tool("issue_acme_certificate", "Trigger an immediate Let's Encrypt ACME http-01 certificate issuance for the configured domain(s).", new JsonObject(), Req())),
            ("get_self_update", Tool("get_self_update", "Read DockManager self-update configuration and update check status.", new JsonObject(), Req())),
            ("update_self_update", Tool("update_self_update", "Configure DockManager self-update schedule and image pruning.", new JsonObject { ["enabled"] = Bool("Enabled"), ["intervalMinutes"] = Num("Check interval in minutes (1440=daily, 10080=weekly)"), ["dailyTime"] = Str("Daily HH:mm UTC/local"), ["pruneOldImages"] = Bool("Prune old images after update"), ["keepRollbackImages"] = Num("Old DockManager images to retain for rollback (0-10, default 2)"), ["schedule"] = new JsonObject { ["type"] = "array", ["description"] = "Weekly schedule slots [{day, time}]" } }, Req())),
            ("check_self_update", Tool("check_self_update", "Check if a newer DockManager container image is available.", new JsonObject(), Req())),
            ("apply_self_update", Tool("apply_self_update", "Start a self-update of DockManager to the latest pulled image.", new JsonObject(), Req())),
            ("get_oidc_provider", Tool("get_oidc_provider", "Read OIDC provider configuration (never returns the client secret).", new JsonObject { ["provider"] = Str("Provider id (e.g. google, microsoft)") }, Req("provider"))),
            ("save_oidc_provider", Tool("save_oidc_provider", "Create or update an OIDC provider configuration.", new JsonObject { ["provider"] = Str("Provider id"), ["enabled"] = Bool("Enabled"), ["clientId"] = Str("Client ID"), ["clientSecret"] = Str("Client secret (optional; leave empty to keep existing)"), ["authority"] = Str("Authority URL"), ["tenantId"] = Str("Tenant ID"), ["displayName"] = Str("Display name") }, Req("provider"))),
            ("test_oidc_provider", Tool("test_oidc_provider", "Probe an OIDC provider's /.well-known/openid-configuration discovery endpoint.", new JsonObject { ["provider"] = Str("Provider id (e.g. google, microsoft)"), ["id"] = Str("Alias for provider") }, Req())),
            ("get_saml_sp", Tool("get_saml_sp", "Read SAML 2.0 Service Provider configuration (never returns signing certificate or password).", new JsonObject(), Req())),
            ("save_saml_sp", Tool("save_saml_sp", "Update SAML 2.0 Service Provider configuration.", new JsonObject { ["enabled"] = Bool("Enabled"), ["entityId"] = Str("SP Entity ID"), ["idpMetadataUrl"] = Str("IdP metadata URL"), ["idpMetadataXml"] = Str("IdP metadata XML"), ["idpEntityId"] = Str("IdP Entity ID"), ["idpSsoUrl"] = Str("IdP SSO URL"), ["wantAssertionsSigned"] = Bool("Require signed assertions"), ["spSigningCertPfxBase64"] = Str("SP signing PFX base64 (optional)"), ["spSigningCertPassword"] = Str("SP signing PFX password (optional)"), ["attributeEmail"] = Str("Email claim"), ["attributeName"] = Str("Name claim"), ["attributeGroups"] = Str("Groups claim"), ["adminGroup"] = Str("Admin group"), ["viewerGroup"] = Str("Viewer group") }, Req())),
            ("test_saml_sp", Tool("test_saml_sp", "Probe the configured SAML 2.0 Service Provider IdP metadata URL.", new JsonObject(), Req())),
            ("get_saml_idp", Tool("get_saml_idp", "Read SAML 2.0 Identity Provider configuration.", new JsonObject(), Req())),
            ("save_saml_idp", Tool("save_saml_idp", "Update SAML 2.0 Identity Provider configuration and allowed SPs.", new JsonObject { ["enabled"] = Bool("Enabled"), ["entityId"] = Str("IdP Entity ID"), ["allowedSps"] = new JsonObject { ["type"] = "array", ["description"] = "Allowed SP entries [{entityId, acsUrl, name}]" } }, Req())),
            ("list_volumes", Tool("list_volumes", "List Docker volumes with driver, mountpoint, size, refCount and labels (capped at 500). Optional hostId targets a remote Docker host.", new JsonObject { ["hostId"] = Num("Docker host id (optional)"), ["filter"] = Str("Name/driver substring filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("inspect_volume", Tool("inspect_volume", "Inspect a Docker volume by name. Optional hostId targets a remote Docker host.", new JsonObject { ["name"] = Str("Volume name"), ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("create_volume", Tool("create_volume", "Create a Docker volume with optional driver and labels. Optional hostId targets a remote Docker host.", new JsonObject { ["name"] = Str("Volume name"), ["driver"] = Str("Volume driver (default local)"), ["labels"] = new JsonObject { ["type"] = "object", ["description"] = "Optional key/value volume labels" }, ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("remove_volume", Tool("remove_volume", "Remove a Docker volume (refuses when in use unless force is true; returns dry-run summary unless confirm is true). Optional hostId targets a remote Docker host.", new JsonObject { ["name"] = Str("Volume name"), ["confirm"] = Bool("Set true to execute removal"), ["force"] = Bool("Force removal even if in use (optional)"), ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("prune_volumes", Tool("prune_volumes", "Prune dangling (unused) Docker volumes (returns dry-run preview with reclaimable list and total bytes unless confirm is true). Optional hostId targets a remote Docker host.", new JsonObject { ["confirm"] = Bool("Set true to execute prune"), ["filter"] = Str("Optional volume name substring filter for dry-run preview"), ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("list_networks", Tool("list_networks", "List Docker networks with driver, scope, IPAM subnet/gateway and attached containers (capped at 500). Optional hostId targets a remote Docker host.", new JsonObject { ["hostId"] = Num("Docker host id (optional)"), ["filter"] = Str("Name/ID/driver substring filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("inspect_network", Tool("inspect_network", "Inspect a Docker network by ID or name. Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Network id or name"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("create_network", Tool("create_network", "Create a Docker network with optional driver, subnet, gateway and labels. Optional hostId targets a remote Docker host.", new JsonObject { ["name"] = Str("Network name"), ["driver"] = Str("Driver (default bridge)"), ["internal"] = Bool("Restrict external access (default false)"), ["attachable"] = Bool("Allow manual container attach (default true)"), ["subnet"] = Str("Optional CIDR subnet"), ["gateway"] = Str("Optional gateway IP"), ["labels"] = new JsonObject { ["type"] = "object", ["description"] = "Optional key/value network labels" }, ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("connect_container", Tool("connect_container", "Connect a container to a Docker network (accepts network/container or networkId/containerId, plus optional aliases and ipv4Address). Optional hostId targets a remote Docker host.", new JsonObject { ["network"] = Str("Network id or name"), ["container"] = Str("Container id or name"), ["networkId"] = Str("Alias for network (optional)"), ["containerId"] = Str("Alias for container (optional)"), ["aliases"] = Arr("Optional DNS aliases for the container on this network"), ["ipv4Address"] = Str("Optional static IPv4 address"), ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("disconnect_container", Tool("disconnect_container", "Disconnect a container from a Docker network (accepts network/container or networkId/containerId). Optional hostId targets a remote Docker host.", new JsonObject { ["network"] = Str("Network id or name"), ["container"] = Str("Container id or name"), ["networkId"] = Str("Alias for network (optional)"), ["containerId"] = Str("Alias for container (optional)"), ["force"] = Bool("Force disconnect (optional)"), ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("remove_network", Tool("remove_network", "Remove a Docker network (refuses while containers are attached; returns dry-run unless confirm is true; accepts id or name). Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Network id or name"), ["name"] = Str("Alias for id (optional)"), ["confirm"] = Bool("Set true to execute removal"), ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("build_image", Tool("build_image", "Build a Docker image from an inline Dockerfile or base64 tar context (64 KB output cap). Optional hostId targets a remote Docker host.", new JsonObject { ["tag"] = Str("Image repository:tag"), ["dockerfile"] = Str("Inline Dockerfile content (optional if contextTarBase64 is set)"), ["contextTarBase64"] = Str("Base64-encoded tar build context (optional)"), ["noCache"] = Bool("Disable build cache (default false)"), ["hostId"] = Num("Docker host id (optional)") }, Req("tag"))),
            ("tag_image", Tool("tag_image", "Tag an existing Docker image with a new repository and tag. Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Source image id or reference"), ["repo"] = Str("Target repository"), ["tag"] = Str("Target tag (default latest)"), ["hostId"] = Num("Docker host id (optional)") }, Req("id", "repo"))),
            ("push_image", Tool("push_image", "Push a Docker image to a registry (using saved registry credentials when registryId is provided). Optional hostId targets a remote Docker host.", new JsonObject { ["image"] = Str("Image repository"), ["tag"] = Str("Tag (default latest)"), ["registryId"] = Num("Saved registry id (optional)"), ["hostId"] = Num("Docker host id (optional)") }, Req("image"))),
            ("recreate_container", Tool("recreate_container", "Recreate a standalone container in place (stop -> rename-with-suffix -> create -> verify -> remove old, rolling back on failure). Optional hostId targets a remote Docker host.", new JsonObject { ["id"] = Str("Container id or name"), ["image"] = Str("New image reference (optional)"), ["env"] = Arr("Replacement KEY=VALUE env entries (optional)"), ["ports"] = Arr("Replacement host:container[/proto] port mappings (optional)"), ["restartPolicy"] = Str("Replacement restart policy (optional)"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("list_k8s_statefulsets", Tool("list_k8s_statefulsets", "List Kubernetes StatefulSets in a cluster (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_daemonsets", Tool("list_k8s_daemonsets", "List Kubernetes DaemonSets in a cluster (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_jobs", Tool("list_k8s_jobs", "List Kubernetes Jobs in a cluster (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_cronjobs", Tool("list_k8s_cronjobs", "List Kubernetes CronJobs in a cluster (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_configmaps", Tool("list_k8s_configmaps", "List Kubernetes ConfigMaps in a cluster (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_secrets", Tool("list_k8s_secrets", "List Kubernetes Secret metadata and key names only (values are never returned; capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_ingresses", Tool("list_k8s_ingresses", "List Kubernetes Ingresses in a cluster (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_nodes", Tool("list_k8s_nodes", "List Kubernetes cluster nodes (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_pvcs", Tool("list_k8s_pvcs", "List Kubernetes PersistentVolumeClaims in a cluster (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("list_k8s_events", Tool("list_k8s_events", "List Kubernetes Events in a cluster (capped at 500).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace or '*' (optional)"), ["filter"] = Str("Filter substring (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("create_k8s_namespace", Tool("create_k8s_namespace", "Create a Kubernetes namespace in a cluster.", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["name"] = Str("Namespace name") }, Req("name"))),
            ("delete_pod", Tool("delete_pod", "Delete a Kubernetes pod (accepts cluster name or clusterId; returns dry-run unless confirm is true).", new JsonObject { ["cluster"] = Str("Cluster name or id (optional)"), ["clusterId"] = Num("Cluster id (optional alias for cluster)"), ["namespace"] = Str("Namespace (default 'default')"), ["name"] = Str("Pod name"), ["confirm"] = Bool("Set true to execute deletion") }, Req("name"))),
            ("delete_deployment", Tool("delete_deployment", "Delete a Kubernetes deployment (accepts cluster name or clusterId; returns dry-run unless confirm is true).", new JsonObject { ["cluster"] = Str("Cluster name or id (optional)"), ["clusterId"] = Num("Cluster id (optional alias for cluster)"), ["namespace"] = Str("Namespace (default 'default')"), ["name"] = Str("Deployment name"), ["confirm"] = Bool("Set true to execute deletion") }, Req("name"))),
            ("restart_statefulset", Tool("restart_statefulset", "Trigger a rolling restart of a Kubernetes StatefulSet.", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace (default 'default')"), ["name"] = Str("StatefulSet name") }, Req("name"))),
            ("set_deployment_image", Tool("set_deployment_image", "Update the container image of a Kubernetes Deployment.", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace (default 'default')"), ["name"] = Str("Deployment name"), ["image"] = Str("New container image"), ["container"] = Str("Container name (defaults to first container)") }, Req("name", "image"))),
            ("get_host_metrics", Tool("get_host_metrics", "Read live host CPU, memory, pressure, load, disk, mount, network, sensor, identity, process metrics, and computed alerts. Optional hostId (0 or omitted resolves to local host); unsupported fields return null with capability reasons.", new JsonObject { ["hostId"] = Num("Docker host id (optional; 0 or omitted resolves to local host)"), ["sections"] = Arr("Optional section filter: cpu, mem, pressure, load, disk, mounts, network, sensors, identity, processes, alerts"), ["includeAlerts"] = Bool("Include server-computed alerts array (default true)") }, Req())),
            ("get_host_alerts", Tool("get_host_alerts", "Read server-computed active host alerts (ruleId, severity, observed, threshold, target, message) evaluated against the host's configured alert rules. Optional hostId (0 or omitted resolves to local host).", new JsonObject { ["hostId"] = Num("Docker host id (optional; 0 or omitted resolves to local host)") }, Req())),
            ("get_host_history", Tool("get_host_history", "Read downsampled host metrics history (<= 360 points, SQLite-backed across restarts) for 1m, 5m, 15m, 30m, 1h, 12h, 1d, 7d, or 1M (legacy 10m/24h aliases accepted). Optional hostId (0 or omitted resolves to local host).", new JsonObject { ["hostId"] = Num("Docker host id (optional; 0 or omitted resolves to local host)"), ["range"] = Str("1m | 5m | 15m | 30m | 1h | 12h | 1d | 7d | 1M (default 15m)"), ["series"] = Arr("Optional series names") }, Req())),
            ("list_host_processes", Tool("list_host_processes", "List top host processes (sorted by cpu, mem, or threads; max 50). Returns available:false with reason when host PID namespace is unavailable.", new JsonObject { ["hostId"] = Num("Docker host id (optional)"), ["sort"] = Str("cpu | mem | threads (default cpu)"), ["limit"] = Num("Max processes (1-50, default 10)") }, Req())),
            ("list_host_sensors", Tool("list_host_sensors", "List host thermal zones and hwmon temperature sensors. Optional hostId targets a remote host.", new JsonObject { ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("get_host_disks", Tool("get_host_disks", "Read host block-device I/O rates and filesystem mount usage. Optional hostId targets a remote host.", new JsonObject { ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("get_host_network", Tool("get_host_network", "Read host-namespace network interface rates, errors, drops and default route. Optional hostId targets a remote host.", new JsonObject { ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("get_host_capabilities", Tool("get_host_capabilities", "Report which host-metrics panels are available on a host and why any panel is unavailable.", new JsonObject { ["hostId"] = Num("Docker host id (optional)") }, Req())),
            ("signal_host_process", Tool("signal_host_process", "Send a signal (SIGTERM, SIGKILL, SIGHUP, SIGINT) to a host process (returns dry-run unless confirm is true).", new JsonObject { ["hostId"] = Num("Docker host id (optional)"), ["pid"] = Num("Process ID (> 1)"), ["signal"] = Str("SIGTERM | SIGKILL | SIGHUP | SIGINT"), ["confirm"] = Bool("Set true to send signal") }, Req("pid", "signal"))),
            ("get_host_alert_rules", Tool("get_host_alert_rules", "Read Monitor threshold alert rules (CPU, memory, swap, mount %, temperature, pressure, webhook forwarding) for a Docker host. Optional hostId defaults to local host (0).", new JsonObject { ["hostId"] = Num("Docker host id (optional; default 0 for local host)") }, Req())),
            ("update_host_alert_rules", Tool("update_host_alert_rules", "Update Monitor threshold alert rules for a Docker host (same rule shape edited by the Monitor UI). Optional hostId defaults to local host (0).", new JsonObject { ["hostId"] = Num("Docker host id (optional; default 0 for local host)"), ["rules"] = new JsonObject { ["type"] = "object", ["description"] = "Alert rule thresholds { cpuWarnPercent?, memWarnPercent?, swapWarnPercent?, mountWarnPercent?, mountCritPercent?, tempWarnCelsius?, pressureSomeWarn?, forwardToWebhooks? }" } }, Req())),
            ("get_image", Tool("get_image", "Inspect an image on a Docker host.", new JsonObject { ["id"] = Str("Image id or reference"), ["hostId"] = Num("Docker host id (optional)") }, Req("id"))),
            ("save_host", Tool("save_host", "Create or update a Docker host.", new JsonObject { ["id"] = Num("Existing id"), ["name"] = Str("Name"), ["endpoint"] = Str("Endpoint"), ["kind"] = Str("UnixSocket | HttpsMutualTls | AgentMtls"), ["enabled"] = Bool("Enabled"), ["wakeOnLanMac"] = Str("Wake-on-LAN MAC"), ["wakeOnLanBroadcast"] = Str("Broadcast address"), ["clientCertPem"] = Str("mTLS client certificate PEM"), ["clientKeyPem"] = Str("mTLS client key PEM"), ["caCertPem"] = Str("CA certificate PEM") }, Req("name", "endpoint"))),
            ("delete_host", Tool("delete_host", "Delete a remote Docker host (refuses to delete the local UnixSocket host that owns DockManager; returns dry-run unless confirm is true).", new JsonObject { ["id"] = Num("Host id"), ["confirm"] = Bool("Set true to execute deletion") }, Req("id"))),
            ("save_cluster", Tool("save_cluster", "Import or update a Kubernetes cluster.", new JsonObject { ["id"] = Num("Existing id"), ["name"] = Str("Name"), ["enabled"] = Bool("Enabled"), ["kubeConfigYaml"] = Str("kubeconfig YAML"), ["token"] = Str("Bearer token"), ["clientCertPem"] = Str("Client certificate PEM"), ["clientKeyPem"] = Str("Client key PEM"), ["caCertPem"] = Str("CA certificate PEM"), ["serverUrl"] = Str("API server URL"), ["context"] = Str("kubeconfig context") }, Req("name"))),
            ("delete_cluster", Tool("delete_cluster", "Delete a Kubernetes cluster (returns dry-run unless confirm is true).", new JsonObject { ["id"] = Num("Cluster id"), ["confirm"] = Bool("Set true to execute deletion") }, Req("id"))),
            ("list_k8s_httproutes", Tool("list_k8s_httproutes", "List Gateway API HTTPRoutes in a namespace (capped at 500; supports filter, limit, cursor).", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace"), ["filter"] = Str("Name/namespace substring filter (optional)"), ["limit"] = Num("Max items (1-500, optional)"), ["cursor"] = Str("Pagination cursor (optional)") }, Req())),
            ("get_k8s_pod_logs", Tool("get_k8s_pod_logs", "Fetch recent logs from a pod.", new JsonObject { ["cluster"] = Str("Cluster name (optional)"), ["namespace"] = Str("Namespace"), ["pod"] = Str("Pod name"), ["container"] = Str("Container (optional)"), ["tail"] = Num("Lines") }, Req("pod"))),
            ("save_stack_secret", Tool("save_stack_secret", "Store an encrypted secret for stacks. Optional hostId validates the target Docker host.", new JsonObject { ["name"] = Str("Stack name"), ["secretName"] = Str("Secret name"), ["value"] = Str("Secret value"), ["hostId"] = Num("Docker host id (optional)") }, Req("name", "secretName", "value"))),
            ("set_stack_settings", Tool("set_stack_settings", "Update per-stack settings such as startDelayAfterRebootSeconds (0-86400s). Accepts either top-level fields or a nested settings object.", new JsonObject { ["name"] = Str("Stack name"), ["startDelayAfterRebootSeconds"] = Num("Delay in seconds after host reboot before starting the stack (0-86400)"), ["settings"] = new JsonObject { ["type"] = "object", ["description"] = "Optional nested settings object { startDelayAfterRebootSeconds? }" } }, Req("name"))),
            ("check_stack_updates", Tool("check_stack_updates", "Check registries for newer images for a compose stack without restarting containers, recording check timestamp and audit log.", new JsonObject { ["name"] = Str("Stack name"), ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("get_stack_update_history", Tool("get_stack_update_history", "Return structured update check/apply/rollback/image-deletion history and retained rollback images for a compose stack.", new JsonObject { ["name"] = Str("Stack name"), ["limit"] = Num("Max history entries (1-200, default 50)"), ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("rollback_stack", Tool("rollback_stack", "Roll back a compose stack to a retained previous image snapshot (dry-run preview unless confirm: true).", new JsonObject { ["name"] = Str("Stack name"), ["imageId"] = Str("Specific retained rollback image ID (optional; defaults to latest snapshot)"), ["serviceName"] = Str("Optional single service name"), ["confirm"] = Bool("Set true to execute rollback"), ["hostId"] = Num("Docker host id (optional)") }, Req("name"))),
            ("get_self_update_history", Tool("get_self_update_history", "Return DockManager self-update history (checks, applies, rollbacks, image deletions) and retained rollback images.", new JsonObject { ["limit"] = Num("Max entries (1-200, default 50)") }, Req())),
            ("rollback_self_update", Tool("rollback_self_update", "Roll back DockManager itself to a retained local image ID (dry-run unless confirm: true).", new JsonObject { ["imageId"] = Str("Target local DockManager image ID"), ["confirm"] = Bool("Set true to execute rollback") }, Req("imageId"))),
            ("list_update_history", Tool("list_update_history", "Query unified update/rollback/prune audit history across stacks, DockManager self-update, and containers.", new JsonObject { ["targetKind"] = Str("stack | self | container (optional)"), ["targetName"] = Str("Target name (optional)"), ["eventKind"] = Str("check | update | rollback | prune (optional)"), ["limit"] = Num("Max entries (1-200, default 100)") }, Req())),
            ("get_recommendations", Tool("get_recommendations", "Return contextual security, reliability, performance, and hygiene recommendations for a view or resource.", new JsonObject { ["view"] = Str("dashboard | monitor | stacks | containers | images | hosts | updates | security | users | settings | portal (optional)"), ["hostId"] = Num("Docker host id (optional)"), ["target"] = Str("Optional stack or container name") }, Req())),
            ("list_rbac_roles", Tool("list_rbac_roles", "List built-in and custom RBAC roles and their scope sets.", new JsonObject(), Req())),
            ("list_rbac_teams", Tool("list_rbac_teams", "List enterprise teams, assigned roles, external SSO group mappings, and member user IDs.", new JsonObject(), Req())),
            ("list_vault_secrets", Tool("list_vault_secrets", "List Vault secret metadata, scopes, bindings, drift status, and expiry (never plaintext values).", new JsonObject { ["scope"] = Str("global | stack (optional)"), ["stack"] = Str("Stack name filter (optional)"), ["health"] = Str("drifted | expiring | expired | unused (optional)"), ["query"] = Str("Search text (optional)") }, Req())),
            ("sync_stack_secrets", Tool("sync_stack_secrets", "Re-materialize bound Vault secrets to a stack's RAM /run/secrets tmpfs and run configured post-rotation hooks.", new JsonObject { ["stack"] = Str("Stack name"), ["hostId"] = Num("Docker host id (optional)") }, Req("stack")))
        };

        var permitted = new JsonArray();
        foreach (var (name, definition) in tools)
        {
            if (Access.TryGetValue(name, out var access) && scopes.AllowsResourceAction(access.Resource, access.Action))
                permitted.Add(definition);
        }
        return permitted;
    }

    private sealed record SystemSettingsSnapshot(
        string PortalDomain,
        string PortalDomainSource,
        string PortalDomainFromEnv,
        string LanIp,
        string DataDirectory,
        string Version,
        ServerCertificateInfo Certificate);

    private async Task<SystemSettingsSnapshot> ReadSystemSettingsSnapshotAsync(CancellationToken ct)
    {
        var lanIp = await _store.GetConfigAsync("portal.lanIp", ct).ConfigureAwait(false);
        var persistedDomain = await _store.GetConfigAsync("portal.domain", ct).ConfigureAwait(false);
        var envDomain = Environment.GetEnvironmentVariable("EHDM_PORTAL_DOMAIN");
        var source = !string.IsNullOrWhiteSpace(persistedDomain)
            ? "database"
            : !string.IsNullOrWhiteSpace(envDomain) ? "EHDM_PORTAL_DOMAIN" : "default";
        var cert = _certs.GetServerCertificateInfo();
        var appVer = typeof(McpServer).Assembly.GetName().Version?.ToString() ?? "1.0.0";
        return new SystemSettingsSnapshot(
            _portal.PortalDomain ?? "",
            source,
            envDomain ?? string.Empty,
            string.IsNullOrWhiteSpace(lanIp) ? Environment.GetEnvironmentVariable("EHDM_LAN_IP") ?? string.Empty : lanIp,
            EhConstants.DataDir,
            appVer,
            cert);
    }

    private async Task<(string? Error, string PortalDomain, string LanIp, ServerCertificateInfo? Cert)> ApplySystemSettingsAsync(
        JsonElement args,
        Func<string, string?, string?, bool, Task> audit,
        CancellationToken ct)
    {
        var settingsObj = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("settings", out var so) && so.ValueKind == JsonValueKind.Object
            ? so
            : args;
        string GetSettingStr(string prop) => settingsObj.ValueKind == JsonValueKind.Object && settingsObj.TryGetProperty(prop, out var v)
            ? (v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.ToString())
            : "";
        bool GetSettingBool(string prop) => settingsObj.ValueKind == JsonValueKind.Object && settingsObj.TryGetProperty(prop, out var v)
            && (v.ValueKind == JsonValueKind.True || (v.ValueKind == JsonValueKind.String && bool.TryParse(v.GetString(), out var b) && b));

        var domain = GetSettingStr("portalDomain").Trim().Trim('.').ToLowerInvariant();
        if (domain.Length > 0)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(domain,
                    "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"))
                return ("Enter a valid DNS name such as dock.lan or home.example.com.", "", "", null);
            await _portal.SetPortalDomainAsync(domain, ct).ConfigureAwait(false);
            _certs.SetPortalDomain(domain);
        }
        var lanIp = GetSettingStr("lanIp").Trim();
        if (lanIp.Length > 0) await _store.SetConfigAsync("portal.lanIp", lanIp, ct).ConfigureAwait(false);
        var regen = GetSettingBool("regenerateCertificate");
        if (regen && domain.Length > 0)
        {
            var dns = PortalHostHelper.DefaultDnsSans(domain);
            var ips = new List<string> { "127.0.0.1", "::1" };
            if (lanIp.Length > 0) ips.Add(lanIp);
            _certs.RegenerateServerCertificate(dns, ips);
        }
        await audit("settings.update", _portal.PortalDomain, regen ? "domain+certificate" : "domain", true).ConfigureAwait(false);
        var cert = _certs.GetServerCertificateInfo();
        var effectiveLanIp = string.IsNullOrWhiteSpace(lanIp)
            ? (await _store.GetConfigAsync("portal.lanIp", ct).ConfigureAwait(false) ?? "")
            : lanIp;
        return (null, _portal.PortalDomain ?? "", effectiveLanIp, cert);
    }
}

public sealed record AppPushEvent(long Seq, string EventType, string Title, string Message, DateTimeOffset Timestamp);

/// <summary>
/// Fan-out notifier with native payload formats for Discord, Telegram, Slack, Ntfy, Gotify and a
/// generic HMAC-SHA256 webhook (<c>X-Hub-Signature-256</c>), plus an in-memory ring for live
/// browser / PWA push notifications over SSE.
/// </summary>
public sealed class WebhookNotifier : IEventNotifier
{
    private readonly SqliteWalStore _store;
    private readonly IHttpClientFactory _http;
    private readonly CryptoVault _vault;
    private readonly ILogger<WebhookNotifier> _log;
    private readonly object _pushLock = new();
    private readonly Queue<AppPushEvent> _recentPushes = new();
    private long _pushSeq;

    public long LatestSeq { get { lock (_pushLock) return _pushSeq; } }

    public IReadOnlyList<AppPushEvent> GetEventsSince(long afterSeq)
    {
        lock (_pushLock)
        {
            if (_recentPushes.Count == 0 || _pushSeq <= afterSeq) return Array.Empty<AppPushEvent>();
            var list = new List<AppPushEvent>();
            foreach (var ev in _recentPushes)
                if (ev.Seq > afterSeq) list.Add(ev);
            return list;
        }
    }

    private void RecordAppPush(string eventType, string title, string message)
    {
        lock (_pushLock)
        {
            var seq = ++_pushSeq;
            _recentPushes.Enqueue(new AppPushEvent(seq, eventType, title, message, DateTimeOffset.UtcNow));
            while (_recentPushes.Count > 50) _recentPushes.Dequeue();
        }
    }

    public WebhookNotifier(SqliteWalStore store, IHttpClientFactory http, CryptoVault vault, ILogger<WebhookNotifier> log)
    {
        _store = store;
        _http = http;
        _vault = vault;
        _log = log;
    }

    public Task NotifyAsync(string eventType, string title, string message, CancellationToken ct = default)
        => NotifyAsync(eventType, title, message, null, ct);

    public async Task NotifyAsync(string eventType, string title, string message, object? payload,
        CancellationToken ct = default)
    {
        RecordAppPush(eventType, title, message);

        var webhooks = await _store.GetWebhooksAsync(ct).ConfigureAwait(false);
        var targets = webhooks.Where(w => w.Enabled && EventMatches(w.Events, eventType)).ToList();
        if (targets.Count == 0) return;

        var client = _http.CreateClient("webhook");
        foreach (var hook in targets)
        {
            try
            {
                await SendAsync(client, hook, eventType, title, message, payload, ct).ConfigureAwait(false);
                hook.LastFiredAt = DateTimeOffset.UtcNow;
                hook.LastStatus = "ok";
            }
            catch (Exception ex)
            {
                hook.LastStatus = "error: " + ex.Message;
                _log.LogWarning(ex, "Webhook '{Name}' ({Kind}) failed.", hook.Name, hook.Kind);
            }
            await _store.UpsertWebhookAsync(hook, ct).ConfigureAwait(false);
        }
    }

    public async Task<Webhook> TestAsync(Webhook hook, CancellationToken ct = default)
    {
        try
        {
            await SendAsync(_http.CreateClient("webhook"), hook, "test", "eh.DockManager test",
                "This is a test notification.", null, ct).ConfigureAwait(false);
            hook.LastStatus = "ok";
            hook.LastFiredAt = DateTimeOffset.UtcNow;
        }
        catch (Exception ex)
        {
            hook.LastStatus = "error: " + ex.Message;
        }
        return hook;
    }

    private static bool EventMatches(string configured, string eventType)
    {
        if (string.IsNullOrWhiteSpace(configured)) return true;
        if (configured.Contains('*', StringComparison.Ordinal)) return true;
        return configured.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(e => string.Equals(e, eventType, StringComparison.OrdinalIgnoreCase));
    }

    private async Task SendAsync(HttpClient client, Webhook hook, string eventType, string title, string message,
        object? payload, CancellationToken ct)
    {
        var (urlOk, urlErr) = await UrlSecurity.ValidateOutboundUrlAsync(hook.Url, allowPrivateNetworks: true, ct)
            .ConfigureAwait(false);
        if (!urlOk)
            throw new InvalidOperationException(urlErr ?? "Blocked webhook destination URL.");

        var secret = _vault.UnprotectSecret(hook.Secret, tryLegacyCiphertext: true);
        var text = $"{title}\n{message}";
        switch (hook.Kind)
        {
            case WebhookKind.Discord:
            {
                var body = new
                {
                    content = $"**{title}**\n{message}",
                    embeds = new object[]
                    {
                        new { title, description = message, footer = new { text = "eh.DockManager • " + eventType } }
                    }
                };
                await PostJsonAsync(client, hook.Url, body, ct).ConfigureAwait(false);
                break;
            }
            case WebhookKind.Telegram:
            {
                var trimmed = (hook.Url ?? string.Empty).Trim().TrimEnd('/');
                if (string.IsNullOrEmpty(trimmed) && !string.IsNullOrEmpty(secret))
                    trimmed = $"https://api.telegram.org/bot{secret.Trim()}";
                else if (!trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                    && !trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                    && trimmed.Contains(':', StringComparison.Ordinal))
                    trimmed = $"https://api.telegram.org/bot{trimmed}";
                var url = trimmed.EndsWith("/sendMessage", StringComparison.OrdinalIgnoreCase)
                    ? trimmed
                    : trimmed + "/sendMessage";
                await PostJsonAsync(client, url, new
                {
                    chat_id = hook.ChatId,
                    text = $"*{title}*\n{message}",
                    parse_mode = "Markdown"
                }, ct).ConfigureAwait(false);
                break;
            }
            case WebhookKind.Slack:
                await PostJsonAsync(client, hook.Url, new
                {
                    text = text,
                    blocks = new object[]
                    {
                        new { type = "section", text = new { type = "mrkdwn", text = $"*{title}*\n{message}" } }
                    }
                }, ct).ConfigureAwait(false);
                break;
            case WebhookKind.Ntfy:
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, hook.Url) { Content = new StringContent(text) };
                request.Headers.TryAddWithoutValidation("Title", title);
                request.Headers.TryAddWithoutValidation("Tags", "container,server");
                if (!string.IsNullOrEmpty(secret))
                    request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + secret);
                await SendAsync(client, request, ct).ConfigureAwait(false);
                break;
            }
            case WebhookKind.Gotify:
            {
                var url = hook.Url.TrimEnd('/') + "/message";
                if (!string.IsNullOrEmpty(secret)) url += "?token=" + Uri.EscapeDataString(secret);
                await PostJsonAsync(client, url, new { title, message, priority = 5 }, ct).ConfigureAwait(false);
                break;
            }
            case WebhookKind.GenericHmac:
            default:
            {
                var json = JsonSerializer.Serialize(new
                {
                    @event = eventType,
                    title,
                    message,
                    timestamp = DateTimeOffset.UtcNow,
                    payload
                });
                using var request = new HttpRequestMessage(HttpMethod.Post, hook.Url)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                };
                request.Headers.TryAddWithoutValidation("X-EHDM-Event", eventType);
                if (!string.IsNullOrEmpty(secret))
                {
                    using var mac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
                    var signature = Convert.ToHexString(mac.ComputeHash(Encoding.UTF8.GetBytes(json))).ToLowerInvariant();
                    request.Headers.TryAddWithoutValidation("X-Hub-Signature-256", "sha256=" + signature);
                }
                await SendAsync(client, request, ct).ConfigureAwait(false);
                break;
            }
        }
    }

    private static async Task PostJsonAsync(HttpClient client, string url, object body, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
        await SendAsync(client, request, ct).ConfigureAwait(false);
    }

    private static async Task SendAsync(HttpClient client, HttpRequestMessage request, CancellationToken ct)
    {
        using var response = await client.SendAsync(request, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new HttpRequestException($"Webhook returned {(int)response.StatusCode}: {body}");
        }
    }
}
