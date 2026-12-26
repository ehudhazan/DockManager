// File: src/eh.DockManager.Server/Portal/YarpPortalProxy.cs
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Docker;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;
using Microsoft.Extensions.Primitives;
using Yarp.ReverseProxy.Configuration;

namespace eh.DockManager.Server.Portal;

/// <summary>
/// Mutable YARP configuration provider. Route/cluster updates are published atomically with a
/// <see cref="CancellationTokenSource"/> so the proxy reloads in memory with zero restarts.
/// </summary>
public sealed class DynamicProxyConfigProvider : IProxyConfigProvider
{
    private readonly object _sync = new();
    private CancellationTokenSource _changeToken;
    private volatile Snapshot _snapshot;

    public DynamicProxyConfigProvider()
    {
        _changeToken = new CancellationTokenSource();
        _snapshot = new Snapshot(Array.Empty<RouteConfig>(), Array.Empty<ClusterConfig>(), _changeToken.Token);
    }

    public IProxyConfig GetConfig() => _snapshot;

    public void Update(IReadOnlyList<RouteConfig> routes, IReadOnlyList<ClusterConfig> clusters)
    {
        CancellationTokenSource previous;
        lock (_sync)
        {
            previous = _changeToken;
            _changeToken = new CancellationTokenSource();
            _snapshot = new Snapshot(routes, clusters, _changeToken.Token);
        }
        try { previous.Cancel(); } catch (ObjectDisposedException) { /* already gone */ }
        previous.Dispose();
    }

    public int RouteCount => _snapshot.Routes.Count;

    private sealed class Snapshot : IProxyConfig
    {
        public Snapshot(IReadOnlyList<RouteConfig> routes, IReadOnlyList<ClusterConfig> clusters,
            CancellationToken changeToken)
        {
            Routes = routes;
            Clusters = clusters;
            ChangeToken = new CancellationChangeToken(changeToken);
        }

        public IReadOnlyList<RouteConfig> Routes { get; }
        public IReadOnlyList<ClusterConfig> Clusters { get; }
        public IChangeToken ChangeToken { get; }
    }
}

/// <summary>Builds YARP routes and clusters from the persisted portal app catalogue.</summary>
public sealed class PortalProxyConfigurator
{
    private readonly SqliteWalStore _store;
    private readonly DynamicProxyConfigProvider _provider;
    private readonly DockerClientFactory? _docker;
    private readonly ILogger<PortalProxyConfigurator> _log;
    private readonly SemaphoreSlim _rebuildLock = new(1, 1);
    private volatile string _portalDomain;

    public PortalProxyConfigurator(SqliteWalStore store, DynamicProxyConfigProvider provider,
        IConfiguration configuration, ILogger<PortalProxyConfigurator> log, DockerClientFactory? docker = null)
    {
        _store = store;
        _provider = provider;
        _docker = docker;
        _log = log;
        _portalDomain = configuration["EHDM_PORTAL_DOMAIN"] ?? EhConstants.DefaultPortalDomain;
    }

    public string PortalDomain => _portalDomain;

    /// <summary>Persists a new portal domain and rebuilds the proxy routes so every subdomain follows it.</summary>
    public async Task SetPortalDomainAsync(string domain, CancellationToken ct = default)
    {
        var normalized = domain.Trim().Trim('.').ToLowerInvariant();
        if (normalized.Length == 0) return;
        await _store.SetConfigAsync("portal.domain", normalized, ct).ConfigureAwait(false);
        _portalDomain = normalized;
        await RebuildAsync(ct).ConfigureAwait(false);
    }

    public async Task RebuildAsync(CancellationToken ct = default)
    {
        await _rebuildLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var persistedDomain = await _store.GetConfigAsync("portal.domain", ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(persistedDomain)) _portalDomain = persistedDomain.Trim();
            var apps = await _store.GetPortalAppsAsync(ct).ConfigureAwait(false);
            var hostSnapshots = await LoadHostSnapshotsAsync(apps, ct).ConfigureAwait(false);
            var clusters = new List<ClusterConfig>();
            var routes = new List<RouteConfig>();

            // Hidden apps are only removed from the landing page; their route is kept so the
            // published URL keeps working (an admin unhides them again from the Portal view).
            foreach (var app in apps)
            {
                var address = ResolveAddress(app, hostSnapshots);
                if (address is null)
                {
                    // Manual external link with no proxy target; intentionally not proxied.
                    continue;
                }

                var clusterId = "portal-" + app.Subdomain;
                var expectedHost = string.IsNullOrWhiteSpace(app.ExpectedHost) ? null : app.ExpectedHost.Trim();
                clusters.Add(new ClusterConfig
                {
                    ClusterId = clusterId,
                    LoadBalancingPolicy = "RoundRobin",
                    HttpClient = new HttpClientConfig
                    {
                        DangerousAcceptAnyServerCertificate = app.IgnoreSslErrors
                    },
                    Destinations = new Dictionary<string, DestinationConfig>
                    {
                        ["primary"] = new DestinationConfig { Address = address }
                    },
                    Metadata = new Dictionary<string, string>
                    {
                        ["portal.subdomain"] = app.Subdomain,
                        ["portal.container"] = app.ContainerName ?? string.Empty,
                        ["portal.autoscale"] = app.Autoscale.ToString()
                    }
                });

                if (!PortalSelf.IsSelf(app))
                {
                    var pathTransforms = new List<Dictionary<string, string>>
                    {
                        new() { ["PathRemovePrefix"] = "/" + app.Subdomain },
                        new()
                        {
                            ["RequestHeader"] = "X-Forwarded-Prefix",
                            ["Set"] = "/" + app.Subdomain
                        }
                    };
                    if (expectedHost is not null)
                    {
                        pathTransforms.Add(new()
                        {
                            ["RequestHeader"] = "Host",
                            ["Set"] = expectedHost
                        });
                    }
                    AppendCustomHeaderTransforms(pathTransforms, app);
                    routes.Add(new RouteConfig
                    {
                        RouteId = "portal-path-" + app.Subdomain,
                        ClusterId = clusterId,
                        Order = 100,
                        Match = new RouteMatch
                        {
                            Path = $"/{app.Subdomain}/{{**catch-all}}"
                        },
                        Transforms = pathTransforms,
                        AuthorizationPolicy = app.Auth switch
                        {
                            PortalAuthMode.Admin => "eh-admin",
                            PortalAuthMode.Sso => "eh-authenticated",
                            _ => null
                        },
                        Metadata = new Dictionary<string, string>
                        {
                            ["portal.auth"] = app.Auth.ToString(),
                            ["portal.subdomain"] = app.Subdomain
                        }
                    });
                }

                var hostTransforms = new List<Dictionary<string, string>>();
                if (expectedHost is not null)
                    hostTransforms.Add(new() { ["RequestHeader"] = "Host", ["Set"] = expectedHost });
                if (!string.IsNullOrWhiteSpace(app.StripPrefix))
                {
                    var sp = app.StripPrefix.Trim();
                    if (!sp.StartsWith('/')) sp = "/" + sp;
                    hostTransforms.Add(new() { ["PathRemovePrefix"] = sp });
                }
                AppendCustomHeaderTransforms(hostTransforms, app);
                routes.Add(new RouteConfig
                {
                    RouteId = "portal-route-" + app.Subdomain,
                    ClusterId = clusterId,
                    Order = 110,
                    Match = new RouteMatch
                    {
                        Hosts = PortalHostHelper.MatchHosts(app.Subdomain, _portalDomain),
                        Path = "/{**catch-all}"
                    },
                    Transforms = hostTransforms.Count > 0 ? hostTransforms : null,
                    AuthorizationPolicy = app.Auth switch
                    {
                        PortalAuthMode.Admin => "eh-admin",
                        PortalAuthMode.Sso => "eh-authenticated",
                        _ => null
                    },
                    Metadata = new Dictionary<string, string>
                    {
                        ["portal.auth"] = app.Auth.ToString(),
                        ["portal.subdomain"] = app.Subdomain
                    }
                });
            }

            _provider.Update(routes, clusters);
            _log.LogInformation("Portal proxy reconfigured: {Routes} routes, {Clusters} clusters.",
                routes.Count, clusters.Count);
        }
        finally
        {
            _rebuildLock.Release();
        }
    }

    internal static void AppendCustomHeaderTransforms(List<Dictionary<string, string>> transforms, PortalApp app)
    {
        foreach (var (k, v) in ParseHeaderLines(app.CustomRequestHeaders))
            transforms.Add(new() { ["RequestHeader"] = k, ["Set"] = v });
        foreach (var (k, v) in ParseHeaderLines(app.CustomResponseHeaders))
            transforms.Add(new() { ["ResponseHeader"] = k, ["Set"] = v, ["When"] = "Always" });
    }

    public static List<(string Key, string Value)> ParseHeaderLines(string? raw)
    {
        var list = new List<(string, string)>();
        if (string.IsNullOrWhiteSpace(raw)) return list;
        foreach (var line in raw.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var idx = line.IndexOf(':');
            if (idx <= 0) continue;
            var k = line[..idx].Trim();
            var v = line[(idx + 1)..].Trim();
            if (k.Length > 0 && !k.Contains('\r') && !v.Contains('\r'))
                list.Add((k, v));
        }
        return list;
    }

    private sealed record ContainerNetInfo(
        string Id,
        string Name,
        HashSet<string> Networks,
        string? FirstIp,
        List<(int PrivatePort, int PublicPort, string? HostIp)> Ports);

    private sealed record HostSnapshot(
        DockerHost Host,
        HashSet<string> SelfNetworks,
        string? SelfGateway,
        List<ContainerNetInfo> Containers);

    private async Task<Dictionary<long, HostSnapshot>> LoadHostSnapshotsAsync(List<PortalApp> apps, CancellationToken ct)
    {
        var result = new Dictionary<long, HostSnapshot>();
        if (_docker is null) return result;
        if (!apps.Any(a => string.IsNullOrWhiteSpace(a.ExternalUrl) && (!string.IsNullOrWhiteSpace(a.ContainerName) || !string.IsNullOrWhiteSpace(a.ContainerId))))
            return result;

        List<DockerHost> hosts;
        try { hosts = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false); }
        catch { return result; }

        var selfHost = Environment.MachineName;
        var selfOverride = Environment.GetEnvironmentVariable("EHDM_SELF_CONTAINER");

        var existingBySubdomain = (await _store.GetPortalAppsAsync(ct).ConfigureAwait(false))
            .GroupBy(a => a.Subdomain, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var host in hosts.Where(h => h.Enabled))
        {
            try
            {
                var client = await _docker.GetAsync(host.Id, ct).ConfigureAwait(false);
                using var list = await client.ListContainersAsync(true, ct).ConfigureAwait(false);
                var containers = new List<ContainerNetInfo>();
                var selfNetworks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string? selfGateway = null;

                foreach (var c in list.RootElement.EnumerateArray())
                {
                    var id = c.TryGetProperty("Id", out var idEl) ? idEl.GetString() ?? "" : "";
                    var name = c.TryGetProperty("Names", out var namesEl) && namesEl.ValueKind == JsonValueKind.Array
                        ? namesEl.EnumerateArray().FirstOrDefault().GetString()?.TrimStart('/') ?? ""
                        : "";
                    var nets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    string? firstIp = null;
                    string? firstGw = null;

                    if (c.TryGetProperty("NetworkSettings", out var ns)
                        && ns.TryGetProperty("Networks", out var netMap)
                        && netMap.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in netMap.EnumerateObject())
                        {
                            nets.Add(prop.Name);
                            if (firstIp is null && prop.Value.TryGetProperty("IPAddress", out var ipEl))
                            {
                                var ip = ipEl.GetString();
                                if (!string.IsNullOrWhiteSpace(ip)) firstIp = ip;
                            }
                            if (firstGw is null && prop.Value.TryGetProperty("Gateway", out var gwEl))
                            {
                                var gw = gwEl.GetString();
                                if (!string.IsNullOrWhiteSpace(gw)) firstGw = gw;
                            }
                        }
                    }

                    var ports = new List<(int, int, string?)>();
                    if (c.TryGetProperty("Ports", out var portsEl) && portsEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var p in portsEl.EnumerateArray())
                        {
                            var priv = p.TryGetProperty("PrivatePort", out var pp) && pp.ValueKind == JsonValueKind.Number ? pp.GetInt32() : 0;
                            var pub = p.TryGetProperty("PublicPort", out var pubEl) && pubEl.ValueKind == JsonValueKind.Number ? pubEl.GetInt32() : 0;
                            var hostIp = p.TryGetProperty("IP", out var hi) ? hi.GetString() : null;
                            var type = p.TryGetProperty("Type", out var ty) ? ty.GetString() : "tcp";
                            if (priv > 0 && pub > 0 && string.Equals(type, "tcp", StringComparison.OrdinalIgnoreCase))
                                ports.Add((priv, pub, hostIp));
                        }
                    }

                    var isSelf = (selfOverride is { Length: > 0 } && (string.Equals(name, selfOverride, StringComparison.OrdinalIgnoreCase) || id.StartsWith(selfOverride, StringComparison.OrdinalIgnoreCase)))
                                 || (!string.IsNullOrEmpty(id) && id.StartsWith(selfHost, StringComparison.OrdinalIgnoreCase))
                                 || string.Equals(name, selfHost, StringComparison.OrdinalIgnoreCase);
                    if (isSelf)
                    {
                        foreach (var n in nets) selfNetworks.Add(n);
                        selfGateway ??= firstGw;
                    }

                    containers.Add(new ContainerNetInfo(id, name, nets, firstIp, ports));
                }

                result[host.Id] = new HostSnapshot(host, selfNetworks, selfGateway, containers);
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "Could not inspect containers on host {Host} during proxy rebuild.", host.Name);
            }
        }
        return result;
    }

    private static string NormalizeScheme(string? scheme)
        => string.Equals(scheme?.Trim(), "https", StringComparison.OrdinalIgnoreCase) ? "https" : "http";

    private static string? ResolveAddress(PortalApp app, Dictionary<long, HostSnapshot> snapshots)
    {
        if (!string.IsNullOrWhiteSpace(app.ExternalUrl)) return app.ExternalUrl.TrimEnd('/');
        var scheme = NormalizeScheme(app.TargetScheme);
        var port = app.TargetPort ?? (scheme == "https" ? 443 : 80);
        if (string.IsNullOrWhiteSpace(app.ContainerName) && string.IsNullOrWhiteSpace(app.ContainerId))
            return null;

        HostSnapshot? snap = null;
        if (app.HostId.HasValue) snapshots.TryGetValue(app.HostId.Value, out snap);
        snap ??= snapshots.Values.FirstOrDefault(s => s.Host.Kind == DockerHostKind.UnixSocket) ?? snapshots.Values.FirstOrDefault();

        if (snap is not null)
        {
            var c = snap.Containers.FirstOrDefault(x =>
                (!string.IsNullOrWhiteSpace(app.ContainerId) && string.Equals(x.Id, app.ContainerId, StringComparison.OrdinalIgnoreCase))
                || (!string.IsNullOrWhiteSpace(app.ContainerName) && string.Equals(x.Name, app.ContainerName.TrimStart('/'), StringComparison.OrdinalIgnoreCase)));

            if (c is not null)
            {
                // 1. If DockManager shares a Docker network with the container, container DNS works directly.
                if (snap.SelfNetworks.Count > 0 && c.Networks.Any(n => snap.SelfNetworks.Contains(n)))
                    return $"{scheme}://{c.Name}:{port}";

                // 2. If the container publishes a host port, route via the remote host IP or local Docker gateway.
                var mapped = c.Ports.FirstOrDefault(p => p.PrivatePort == port);
                if (mapped.PublicPort == 0 && !app.TargetPort.HasValue && c.Ports.Count > 0)
                    mapped = c.Ports[0];

                if (mapped.PublicPort > 0)
                {
                    if (snap.Host.Kind != DockerHostKind.UnixSocket
                        && Uri.TryCreate(snap.Host.Endpoint, UriKind.Absolute, out var ep)
                        && !string.IsNullOrWhiteSpace(ep.Host))
                    {
                        return $"{scheme}://{ep.Host}:{mapped.PublicPort}";
                    }
                    var isLoopbackOnly = string.Equals(mapped.HostIp, "127.0.0.1", StringComparison.Ordinal)
                                         || string.Equals(mapped.HostIp, "::1", StringComparison.Ordinal);
                    if (!isLoopbackOnly)
                    {
                        var gateway = !string.IsNullOrWhiteSpace(snap.SelfGateway) ? snap.SelfGateway : "127.0.0.1";
                        return $"{scheme}://{gateway}:{mapped.PublicPort}";
                    }
                    if (string.IsNullOrWhiteSpace(snap.SelfGateway))
                        return $"{scheme}://127.0.0.1:{mapped.PublicPort}";
                }

                // 3. Direct container IP fallback for internal-only containers.
                if (!string.IsNullOrWhiteSpace(c.FirstIp))
                    return $"{scheme}://{c.FirstIp}:{port}";
            }
        }

        return !string.IsNullOrWhiteSpace(app.ContainerName)
            ? $"{scheme}://{app.ContainerName.TrimStart('/')}:{port}"
            : null;
    }
}

/// <summary>IEEE 802.3 Wake-on-LAN magic packet sender.</summary>
public sealed class WakeOnLanService
{
    private readonly ILogger<WakeOnLanService> _log;

    public WakeOnLanService(ILogger<WakeOnLanService> log) => _log = log;

    public async Task<bool> WakeAsync(string mac, string broadcast = "255.255.255.255", int port = 9,
        CancellationToken ct = default)
    {
        var macBytes = ParseMac(mac);
        if (macBytes is null)
        {
            _log.LogWarning("Invalid Wake-on-LAN MAC address '{Mac}'.", mac);
            return false;
        }

        var packet = new byte[6 + 16 * 6];
        for (int i = 0; i < 6; i++) packet[i] = 0xFF;
        for (int i = 1; i <= 16; i++)
            Buffer.BlockCopy(macBytes, 0, packet, i * 6, 6);

        try
        {
            using var udp = new UdpClient { EnableBroadcast = true };
            await udp.SendAsync(packet, packet.Length, broadcast, port).ConfigureAwait(false);
            _log.LogInformation("Sent Wake-on-LAN magic packet to {Mac} via {Broadcast}:{Port}.", mac, broadcast, port);
            return true;
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Failed to send Wake-on-LAN packet to {Mac}.", mac);
            return false;
        }
    }

    private static byte[]? ParseMac(string mac)
    {
        var cleaned = new string(mac.Where(c => Uri.IsHexDigit(c)).ToArray());
        if (cleaned.Length != 12) return null;
        var result = new byte[6];
        for (int i = 0; i < 6; i++)
            result[i] = Convert.ToByte(cleaned.Substring(i * 2, 2), 16);
        return result;
    }
}

/// <summary>
/// Starts scale-to-zero containers (or wakes a sleeping Docker host) before a request is proxied.
/// Polls TCP readiness for up to 8 seconds so the first request succeeds transparently.
/// </summary>
public sealed record PortalProxyLogEntry(
    DateTimeOffset Timestamp,
    string Subdomain,
    string Method,
    string Path,
    int StatusCode,
    long DurationMs,
    string? ClientIp,
    string? User,
    string Protocol);

/// <summary>Bounded per-app in-memory ring buffer of recent reverse-proxy requests.</summary>
public sealed class PortalProxyLogService
{
    private const int MaxEntriesPerApp = 250;
    private readonly ConcurrentDictionary<string, ConcurrentQueue<PortalProxyLogEntry>> _logs =
        new(StringComparer.OrdinalIgnoreCase);

    public void Record(string subdomain, HttpContext context, TimeSpan elapsed)
    {
        if (string.IsNullOrWhiteSpace(subdomain)) return;
        var rawPath = (context.Request.Path.Value ?? "/") +
            (context.Request.QueryString.HasValue ? context.Request.QueryString.Value : "");
        if (rawPath.Length > 512) rawPath = rawPath[..512] + "…";
        var user = context.User.FindFirst(EhClaims.Username)?.Value ?? context.User.Identity?.Name;
        var entry = new PortalProxyLogEntry(
            DateTimeOffset.UtcNow,
            subdomain,
            context.Request.Method,
            rawPath,
            context.Response.StatusCode,
            (long)Math.Round(elapsed.TotalMilliseconds),
            context.Connection.RemoteIpAddress?.ToString(),
            string.IsNullOrWhiteSpace(user) ? null : user,
            context.Request.Protocol);
        var queue = _logs.GetOrAdd(subdomain, _ => new ConcurrentQueue<PortalProxyLogEntry>());
        queue.Enqueue(entry);
        while (queue.Count > MaxEntriesPerApp && queue.TryDequeue(out _)) { }
    }

    public IReadOnlyList<PortalProxyLogEntry> GetLogs(string subdomain, int limit = 100)
    {
        if (!_logs.TryGetValue(subdomain, out var queue)) return [];
        var clamped = Math.Clamp(limit, 1, MaxEntriesPerApp);
        return queue.ToArray().Reverse().Take(clamped).ToList();
    }

    public void Clear(string subdomain)
    {
        if (_logs.TryGetValue(subdomain, out var queue))
            while (queue.TryDequeue(out _)) { }
    }
}

/// <summary>
/// Fetches and caches the default favicon/icon from a portal app's configured proxy upstream
/// (respecting TargetScheme, TargetPort, ExternalUrl, ExpectedHost, and IgnoreSslErrors).
/// </summary>
public sealed partial class PortalAppIconService
{
    private const int MaxIconBytes = 256 * 1024;
    private static readonly TimeSpan HitTtl = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan MissTtl = TimeSpan.FromMinutes(2);

    private sealed record CacheEntry(DateTimeOffset ExpiresAt, byte[]? Bytes, string? ContentType);

    private readonly DynamicProxyConfigProvider _proxyConfig;
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

    public PortalAppIconService(DynamicProxyConfigProvider proxyConfig)
    {
        _proxyConfig = proxyConfig;
    }

    public void Invalidate(string subdomain) => _cache.TryRemove(subdomain, out _);

    public async Task<(byte[] Bytes, string ContentType)?> GetDefaultIconAsync(PortalApp app, CancellationToken ct)
    {
        if (PortalSelf.IsSelf(app))
        {
            var selfPath = Path.Combine(AppContext.BaseDirectory, "wwwroot", "icon.svg");
            if (File.Exists(selfPath))
                return (await File.ReadAllBytesAsync(selfPath, ct).ConfigureAwait(false), "image/svg+xml");
            return null;
        }

        var now = DateTimeOffset.UtcNow;
        if (_cache.TryGetValue(app.Subdomain, out var cached) && cached.ExpiresAt > now)
            return cached.Bytes is not null && cached.ContentType is not null ? (cached.Bytes, cached.ContentType) : null;

        var baseAddress = ResolveUpstreamBase(app);
        if (baseAddress is null)
        {
            _cache[app.Subdomain] = new CacheEntry(now + MissTtl, null, null);
            return null;
        }

        try
        {
            using var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = true,
                MaxAutomaticRedirections = 3,
                ConnectTimeout = TimeSpan.FromSeconds(2)
            };
            if (app.IgnoreSslErrors)
            {
                handler.SslOptions = new System.Net.Security.SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, _, _, _) => true
                };
            }
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(3) };
            var expectedHost = string.IsNullOrWhiteSpace(app.ExpectedHost) ? null : app.ExpectedHost.Trim();

            var faviconUri = new Uri(baseAddress, "favicon.ico");
            var fetched = await TryFetchImageAsync(http, faviconUri, expectedHost, ct).ConfigureAwait(false);
            if (fetched is null)
            {
                var html = await TryFetchHtmlAsync(http, baseAddress, expectedHost, ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(html))
                {
                    var iconHref = ExtractIconHref(html);
                    if (!string.IsNullOrWhiteSpace(iconHref)
                        && Uri.TryCreate(baseAddress, iconHref, out var resolvedIconUri)
                        && (resolvedIconUri.Scheme == Uri.UriSchemeHttp || resolvedIconUri.Scheme == Uri.UriSchemeHttps))
                    {
                        fetched = await TryFetchImageAsync(http, resolvedIconUri, expectedHost, ct).ConfigureAwait(false);
                    }
                }
            }

            if (fetched is not null)
            {
                _cache[app.Subdomain] = new CacheEntry(now + HitTtl, fetched.Value.Bytes, fetched.Value.ContentType);
                return fetched;
            }
        }
        catch
        {
            /* best effort */
        }

        _cache[app.Subdomain] = new CacheEntry(now + MissTtl, null, null);
        return null;
    }

    private Uri? ResolveUpstreamBase(PortalApp app)
    {
        var clusterId = "portal-" + app.Subdomain;
        var cluster = _proxyConfig.GetConfig().Clusters.FirstOrDefault(c =>
            string.Equals(c.ClusterId, clusterId, StringComparison.OrdinalIgnoreCase));
        var addr = cluster?.Destinations?.Values.FirstOrDefault()?.Address;
        if (string.IsNullOrWhiteSpace(addr) && !string.IsNullOrWhiteSpace(app.ExternalUrl))
            addr = app.ExternalUrl;
        if (string.IsNullOrWhiteSpace(addr)) return null;
        if (!addr.EndsWith('/')) addr += "/";
        return Uri.TryCreate(addr, UriKind.Absolute, out var uri) ? uri : null;
    }

    private static async Task<(byte[] Bytes, string ContentType)?> TryFetchImageAsync(
        HttpClient http, Uri uri, string? expectedHost, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        if (expectedHost is not null) req.Headers.Host = expectedHost;
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("image/*"));
        using var res = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode) return null;
        if (res.Content.Headers.ContentLength > MaxIconBytes) return null;

        var contentType = res.Content.Headers.ContentType?.MediaType ?? "";
        if (contentType.StartsWith("text/html", StringComparison.OrdinalIgnoreCase)) return null;

        await using var stream = await res.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buf = new byte[4096];
        int total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (read <= 0) break;
            total += read;
            if (total > MaxIconBytes) return null;
            ms.Write(buf, 0, read);
        }
        if (ms.Length == 0) return null;
        var bytes = ms.ToArray();
        if (!contentType.StartsWith("image/", StringComparison.OrdinalIgnoreCase) && !LooksLikeImage(bytes))
            return null;
        return (bytes, string.IsNullOrWhiteSpace(contentType) || contentType == "application/octet-stream" ? "image/x-icon" : contentType);
    }

    private static async Task<string?> TryFetchHtmlAsync(
        HttpClient http, Uri uri, string? expectedHost, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        if (expectedHost is not null) req.Headers.Host = expectedHost;
        using var res = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode) return null;
        var ctHeader = res.Content.Headers.ContentType?.MediaType ?? "";
        if (!ctHeader.Contains("html", StringComparison.OrdinalIgnoreCase)) return null;

        await using var stream = await res.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buf = new byte[64 * 1024];
        int offset = 0;
        while (offset < buf.Length)
        {
            var read = await stream.ReadAsync(buf.AsMemory(offset, buf.Length - offset), ct).ConfigureAwait(false);
            if (read <= 0) break;
            offset += read;
        }
        return System.Text.Encoding.UTF8.GetString(buf, 0, offset);
    }

    private static bool LooksLikeImage(byte[] bytes)
    {
        if (bytes.Length >= 4 && bytes[0] == 0x89 && bytes[1] == 0x50 && bytes[2] == 0x4E && bytes[3] == 0x47) return true; // PNG
        if (bytes.Length >= 4 && bytes[0] == 0x00 && bytes[1] == 0x00 && bytes[2] == 0x01 && bytes[3] == 0x00) return true; // ICO
        if (bytes.Length >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF) return true; // JPEG
        if (bytes.Length >= 4 && bytes[0] == 0x47 && bytes[1] == 0x49 && bytes[2] == 0x46 && bytes[3] == 0x38) return true; // GIF
        var head = System.Text.Encoding.UTF8.GetString(bytes, 0, Math.Min(bytes.Length, 128)).TrimStart();
        return head.StartsWith("<svg", StringComparison.OrdinalIgnoreCase) || head.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase);
    }

    private static string? ExtractIconHref(string html)
    {
        foreach (Match link in LinkTagRegex().Matches(html))
        {
            var tag = link.Value;
            var rel = RelAttrRegex().Match(tag).Groups[1].Value;
            if (!rel.Contains("icon", StringComparison.OrdinalIgnoreCase)) continue;
            var href = HrefAttrRegex().Match(tag).Groups[1].Value;
            if (!string.IsNullOrWhiteSpace(href)) return WebUtility.HtmlDecode(href.Trim());
        }
        return null;
    }

    [GeneratedRegex(@"<link\b[^>]*>", RegexOptions.IgnoreCase)]
    private static partial Regex LinkTagRegex();

    [GeneratedRegex(@"\brel\s*=\s*[""']([^""']+)[""']", RegexOptions.IgnoreCase)]
    private static partial Regex RelAttrRegex();

    [GeneratedRegex(@"\bhref\s*=\s*[""']([^""']+)[""']", RegexOptions.IgnoreCase)]
    private static partial Regex HrefAttrRegex();
}

public sealed class ServerlessWakeMiddleware
{
    private static readonly TimeSpan WakeTimeout = TimeSpan.FromSeconds(8);

    private readonly RequestDelegate _next;
    private readonly SqliteWalStore _store;
    private readonly DockerClientFactory _docker;
    private readonly WakeOnLanService _wol;
    private readonly PortalProxyConfigurator _configurator;
    private readonly PortalProxyLogService _proxyLogs;
    private readonly VaultService? _vaultService;
    private readonly ILogger<ServerlessWakeMiddleware> _log;

    public ServerlessWakeMiddleware(RequestDelegate next, SqliteWalStore store, DockerClientFactory docker,
        WakeOnLanService wol, PortalProxyConfigurator configurator, PortalProxyLogService proxyLogs,
        ILogger<ServerlessWakeMiddleware> log, VaultService? vaultService = null)
    {
        _next = next;
        _store = store;
        _docker = docker;
        _wol = wol;
        _configurator = configurator;
        _proxyLogs = proxyLogs;
        _log = log;
        _vaultService = vaultService;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var host = context.Request.Host.Host;
        var subdomain = PortalHostHelper.TryExtractSubdomain(host, _configurator.PortalDomain, out var hostSub)
            ? hostSub
            : PortalHostHelper.ExtractPathSubdomain(context.Request.Path.Value);
        if (string.IsNullOrWhiteSpace(subdomain))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }
        var app = await _store.GetPortalAppBySubdomainAsync(subdomain, context.RequestAborted).ConfigureAwait(false);
        if (app is null)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        // Optional per-route IP allowlist guard (empty = allow all, 100% backward compatible).
        if (!string.IsNullOrWhiteSpace(app.IpAllowlist)
            && !PortalRouteSecurity.IsIpAllowed(context.Connection.RemoteIpAddress, app.IpAllowlist))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new { error = "Access denied by route IP allowlist." }, context.RequestAborted)
                .ConfigureAwait(false);
            return;
        }

        // Optional per-route per-IP rate limiter (0 = disabled, 100% backward compatible).
        if (app.RateLimitPerMinute > 0
            && !PortalRouteSecurity.TryConsumeRateLimit(app.Subdomain, context.Connection.RemoteIpAddress, app.RateLimitPerMinute))
        {
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            context.Response.Headers["Retry-After"] = "60";
            await context.Response.WriteAsJsonAsync(new { error = "Route rate limit exceeded. Try again shortly." }, context.RequestAborted)
                .ConfigureAwait(false);
            return;
        }

        var startTs = Stopwatch.GetTimestamp();
        if (app.Autoscale != AutoscaleMode.None && !string.IsNullOrEmpty(app.ContainerName))
        {
            // Enforce portal auth before starting a stopped container or sending Wake-on-LAN packets.
            var permitted = app.Auth switch
            {
                PortalAuthMode.Admin => context.User.IsInRole(nameof(UserRole.Admin)),
                PortalAuthMode.Sso => context.User.Identity?.IsAuthenticated == true,
                _ => true
            };
            if (permitted)
            {
                try
                {
                    await EnsureAwakeAsync(app, context.RequestAborted).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "Scale-to-zero wake failed for {Subdomain}; forwarding anyway.", subdomain);
                }
            }
        }

        try
        {
            await _next(context).ConfigureAwait(false);
        }
        finally
        {
            _proxyLogs.Record(app.Subdomain, context, Stopwatch.GetElapsedTime(startTs));
        }
    }

    private async Task EnsureAwakeAsync(PortalApp app, CancellationToken ct)
    {
        var client = app.HostId.HasValue
            ? await _docker.GetAsync(app.HostId.Value, ct).ConfigureAwait(false)
            : await _docker.GetDefaultAsync(ct).ConfigureAwait(false);

        // Confirm the Docker host itself is reachable; wake it via WoL if it is asleep.
        if (!await client.PingAsync(ct).ConfigureAwait(false))
        {
            var hosts = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false);
            var host = hosts.FirstOrDefault(h => h.Id == client.Host.Id && !string.IsNullOrEmpty(h.WakeOnLanMac));
            if (host is not null)
            {
                await _wol.WakeAsync(host.WakeOnLanMac!, host.WakeOnLanBroadcast ?? "255.255.255.255",
                    host.WakeOnLanPort, ct).ConfigureAwait(false);
                var deadline = DateTimeOffset.UtcNow + WakeTimeout;
                while (DateTimeOffset.UtcNow < deadline && !await client.PingAsync(ct).ConfigureAwait(false))
                    await Task.Delay(500, ct).ConfigureAwait(false);
            }
        }

        using var inspect = await client.InspectContainerAsync(app.ContainerName!, ct).ConfigureAwait(false);
        if (inspect.RootElement.ValueKind != JsonValueKind.Object) return;

        var running = inspect.RootElement.TryGetProperty("State", out var state)
                      && state.TryGetProperty("Running", out var r) && r.GetBoolean();
        if (!running)
        {
            if (_vaultService is not null)
            {
                try
                {
                    await _vaultService.EnsureContainerMaterializedAsync(
                        client, app.ContainerName!, app.HostId, ActorKind.System, "scale-to-zero", ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "Scale-to-zero: Vault pre-materialization failed for {Container}.", app.ContainerName);
                }
            }
            _log.LogInformation("Scale-to-zero: starting container {Container}.", app.ContainerName);
            await client.StartContainerAsync(app.ContainerName!, ct).ConfigureAwait(false);
        }

        await WaitForTcpAsync(client, app, ct).ConfigureAwait(false);
    }

    private static async Task WaitForTcpAsync(DockerSocketClient client, PortalApp app, CancellationToken ct)
    {
        string? host = null;
        var scheme = string.Equals(app.TargetScheme?.Trim(), "https", StringComparison.OrdinalIgnoreCase) ? "https" : "http";
        int port = app.TargetPort ?? (scheme == "https" ? 443 : 80);

        using var inspect = await client.InspectContainerAsync(app.ContainerName!, ct).ConfigureAwait(false);
        if (inspect.RootElement.ValueKind == JsonValueKind.Object
            && inspect.RootElement.TryGetProperty("NetworkSettings", out var net)
            && net.TryGetProperty("Networks", out var networks)
            && networks.ValueKind == JsonValueKind.Object)
        {
            var first = networks.EnumerateObject().FirstOrDefault();
            if (first.Value.ValueKind == JsonValueKind.Object
                && first.Value.TryGetProperty("IPAddress", out var ip))
                host = ip.GetString();
        }
        if (string.IsNullOrEmpty(host)) return;

        var deadline = DateTimeOffset.UtcNow + WakeTimeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                using var tcp = new TcpClient();
                var connect = tcp.ConnectAsync(host, port, ct).AsTask();
                var completed = await Task.WhenAny(connect, Task.Delay(750, ct)).ConfigureAwait(false);
                if (completed == connect && tcp.Connected)
                {
                    await connect.ConfigureAwait(false);
                    return;
                }
            }
            catch (Exception)
            {
                // Retry until the deadline.
            }
            await Task.Delay(400, ct).ConfigureAwait(false);
        }
    }
}

/// <summary>
/// Background discovery engine. Watches Docker <c>/events</c> plus Kubernetes services and reconciles
/// the portal catalogue and the live YARP configuration.
/// </summary>
public sealed class PortalDiscoveryService : BackgroundService
{
    private readonly SqliteWalStore _store;
    private readonly DockerClientFactory _docker;
    private readonly PortalProxyConfigurator _configurator;
    private readonly ILogger<PortalDiscoveryService> _log;

    public PortalDiscoveryService(SqliteWalStore store, DockerClientFactory docker,
        PortalProxyConfigurator configurator, ILogger<PortalDiscoveryService> log)
    {
        _store = store;
        _docker = docker;
        _configurator = configurator;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await ReconcileAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Portal discovery cycle failed.");
            }

            try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>Triggers an immediate background reconciliation without blocking the caller.</summary>
    public void TriggerReconcile()
    {
        _ = Task.Run(async () =>
        {
            try { await ReconcileAsync(CancellationToken.None).ConfigureAwait(false); }
            catch (Exception ex) { _log.LogDebug(ex, "Triggered portal reconciliation failed."); }
        });
    }

    /// <summary>Reconciles portal apps from all enabled Docker hosts and rebuilds the YARP config.</summary>
    public async Task ReconcileAsync(CancellationToken ct = default)
    {
        var hosts = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false);
        var seenContainerIds = new HashSet<string>(StringComparer.Ordinal);
        var reconciledHostIds = new HashSet<long>();

        var existingBySubdomain = (await _store.GetPortalAppsAsync(ct).ConfigureAwait(false))
            .GroupBy(a => a.Subdomain, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var host in hosts.Where(h => h.Enabled))
        {
            DockerSocketClient client;
            try { client = await _docker.GetAsync(host.Id, ct).ConfigureAwait(false); }
            catch (Exception ex) { _log.LogDebug(ex, "Skipping Docker host {Host}.", host.Name); continue; }

            JsonDocument containers;
            try { containers = await client.ListContainersAsync(true, ct).ConfigureAwait(false); }
            catch (Exception ex) { _log.LogDebug(ex, "Cannot list containers on {Host}.", host.Name); continue; }

            reconciledHostIds.Add(host.Id);
            using (containers)
            {
                foreach (var container in containers.RootElement.EnumerateArray())
                {
                    var containerId = container.GetProperty("Id").GetString() ?? "";
                    var labels = container.TryGetProperty("Labels", out var l) && l.ValueKind == JsonValueKind.Object
                        ? l.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString() ?? "")
                        : new Dictionary<string, string>();
                    var name = container.TryGetProperty("Names", out var names) && names.ValueKind == JsonValueKind.Array
                        ? names.EnumerateArray().FirstOrDefault().GetString()?.TrimStart('/')
                        : null;

                    var expose = ShouldExpose(labels, container, name);
                    if (!expose)
                    {
                        var legacySlug = Slug(name ?? containerId);
                        if (existingBySubdomain.TryGetValue(legacySlug, out var legacy) && legacy is { AutoDiscovered: true, Manual: false })
                        {
                            await _store.DeleteAutoDiscoveredPortalAppAsync(containerId, ct).ConfigureAwait(false);
                            existingBySubdomain.Remove(legacySlug);
                        }
                        continue;
                    }

                    seenContainerIds.Add(containerId);
                    var subdomain = ResolveSubdomain(labels, name, containerId);
                    var port = ResolvePort(labels, container);
                    existingBySubdomain.TryGetValue(subdomain, out var existing);
                    if (existing is { Manual: true }) continue;

                    var nextName = labels.TryGetValue("eh.portal.name", out var nameLabel) ? nameLabel : (name ?? subdomain);
                    var nextIcon = labels.TryGetValue("eh.portal.icon", out var iconLabel) ? iconLabel : existing?.Icon;
                    var nextCategory = labels.TryGetValue("eh.portal.category", out var catLabel) ? catLabel : (existing?.Category ?? "Apps");
                    var nextTargetScheme = labels.TryGetValue("eh.portal.scheme", out var schemeLabel)
                        ? (string.Equals(schemeLabel.Trim(), "https", StringComparison.OrdinalIgnoreCase) ? "https" : "http")
                        : (existing?.TargetScheme ?? "http");
                    var nextIgnoreSsl = labels.TryGetValue("eh.portal.ignore_ssl", out var ignoreSslLabel)
                        ? ignoreSslLabel.Trim() is "1" or "true" or "yes"
                        : (existing?.IgnoreSslErrors ?? false);
                    var nextExpectedHost = labels.TryGetValue("eh.portal.expected_host", out var expectedHostLabel) && !string.IsNullOrWhiteSpace(expectedHostLabel)
                        ? expectedHostLabel.Trim()
                        : existing?.ExpectedHost;
                    var nextAuth = labels.GetValueOrDefault("eh.portal.auth") switch
                    {
                        "public" => PortalAuthMode.Public,
                        "admin" => PortalAuthMode.Admin,
                        "sso" => PortalAuthMode.Sso,
                        _ => existing?.Auth ?? PortalAuthMode.Sso
                    };
                    var nextAutoscale = labels.GetValueOrDefault("eh.portal.autoscale") switch
                    {
                        "idle-15m" => AutoscaleMode.Idle15m,
                        "idle-1h" => AutoscaleMode.Idle1h,
                        _ => AutoscaleMode.None
                    };
                    var nextStackName = labels.TryGetValue(EhConstants.ComposeProjectLabel, out var stackLabel) ? stackLabel : existing?.StackName;

                    if (existing is not null
                        && string.Equals(existing.Name, nextName, StringComparison.Ordinal)
                        && string.Equals(existing.Icon, nextIcon, StringComparison.Ordinal)
                        && string.Equals(existing.Category, nextCategory, StringComparison.Ordinal)
                        && existing.TargetPort == port
                        && string.Equals(existing.TargetScheme, nextTargetScheme, StringComparison.OrdinalIgnoreCase)
                        && existing.IgnoreSslErrors == nextIgnoreSsl
                        && string.Equals(existing.ExpectedHost, nextExpectedHost, StringComparison.Ordinal)
                        && string.Equals(existing.ContainerId, containerId, StringComparison.Ordinal)
                        && string.Equals(existing.ContainerName, name, StringComparison.Ordinal)
                        && existing.HostId == host.Id
                        && existing.AutoDiscovered
                        && existing.Auth == nextAuth
                        && existing.Autoscale == nextAutoscale
                        && string.Equals(existing.StackName, nextStackName, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var app = existing ?? new PortalApp { Subdomain = subdomain, CreatedAt = DateTimeOffset.UtcNow };
                    app.Name = nextName;
                    app.Icon = nextIcon;
                    app.Category = nextCategory;
                    app.TargetPort = port;
                    app.TargetScheme = nextTargetScheme;
                    app.IgnoreSslErrors = nextIgnoreSsl;
                    app.ExpectedHost = nextExpectedHost;
                    app.ContainerId = containerId;
                    app.ContainerName = name;
                    app.HostId = host.Id;
                    app.AutoDiscovered = true;
                    app.Auth = nextAuth;
                    app.Autoscale = nextAutoscale;
                    app.StackName = nextStackName;
                    await _store.UpsertPortalAppAsync(app, ct).ConfigureAwait(false);
                }
            }
        }

        // Prune stale auto-discovered apps whose containers have vanished (e.g. removed containers
        // or ephemeral self-updater containers) on hosts that were successfully reconciled.
        var existingApps = await _store.GetPortalAppsAsync(ct).ConfigureAwait(false);
        foreach (var stale in existingApps)
        {
            if (!stale.AutoDiscovered || stale.Manual || !string.IsNullOrWhiteSpace(stale.ExternalUrl))
                continue;

            if (PortalSelf.IsInternalEphemeralContainer(stale.ContainerName)
                || PortalSelf.IsInternalEphemeralContainer(stale.Subdomain))
            {
                await _store.DeletePortalAppAsync(stale.Subdomain, ct).ConfigureAwait(false);
                continue;
            }

            if (string.IsNullOrWhiteSpace(stale.ContainerId))
                continue;

            var hostReconciled = stale.HostId.HasValue
                ? reconciledHostIds.Contains(stale.HostId.Value)
                : reconciledHostIds.Count > 0;
            if (hostReconciled && !seenContainerIds.Contains(stale.ContainerId))
                await _store.DeleteAutoDiscoveredPortalAppAsync(stale.ContainerId, ct).ConfigureAwait(false);
        }

        await _configurator.RebuildAsync(ct).ConfigureAwait(false);
    }

    internal static bool ShouldExpose(Dictionary<string, string> labels, JsonElement container, string? name = null)
    {
        if (PortalSelf.IsInternalEphemeralContainer(name, labels))
            return false;
        if (labels.TryGetValue("eh.portal.enable", out var enabled))
            return enabled.Equals("true", StringComparison.OrdinalIgnoreCase) || enabled == "1";
        if (!container.TryGetProperty("Ports", out var ports) || ports.ValueKind != JsonValueKind.Array)
            return false;
        foreach (var p in ports.EnumerateArray())
        {
            if (p.TryGetProperty("PrivatePort", out var pp) && pp.ValueKind == JsonValueKind.Number
                && EhConstants.DiscoverablePorts.Contains(pp.GetInt32()))
                return true;
        }
        return false;
    }

    internal static string ResolveSubdomain(Dictionary<string, string> labels, string? name, string containerId)
    {
        if (labels.TryGetValue("eh.portal.subdomain", out var sub) && !string.IsNullOrWhiteSpace(sub))
            return Slug(sub);
        return Slug(name ?? containerId[..Math.Min(12, containerId.Length)]);
    }

    internal static int? ResolvePort(Dictionary<string, string> labels, JsonElement container)
    {
        if (labels.TryGetValue("eh.portal.port", out var portStr) && int.TryParse(portStr, out var explicitPort))
            return explicitPort;
        if (container.TryGetProperty("Ports", out var ports) && ports.ValueKind == JsonValueKind.Array)
        {
            var candidates = ports.EnumerateArray()
                .Where(p => p.TryGetProperty("PrivatePort", out var pp) && pp.ValueKind == JsonValueKind.Number)
                .Select(p => p.GetProperty("PrivatePort").GetInt32())
                .ToList();
            var preferred = candidates.FirstOrDefault(c => EhConstants.DiscoverablePorts.Contains(c));
            if (preferred != 0) return preferred;
            if (candidates.Count > 0) return candidates[0];
        }
        return null;
    }

    internal static string Slug(string value)
    {
        var sb = new System.Text.StringBuilder(value.Length);
        foreach (var c in value.ToLowerInvariant())
            sb.Append(char.IsLetterOrDigit(c) ? c : '-');
        return sb.ToString().Trim('-');
    }
}

/// <summary>
/// Per-route optional IP/CIDR allowlist and per-IP sliding-window rate limiter for YARP Portal routes.
/// Zero overhead when a route leaves <c>IpAllowlist</c> empty and <c>RateLimitPerMinute == 0</c>.
/// </summary>
public static class PortalRouteSecurity
{
    private static readonly ConcurrentDictionary<string, Queue<long>> RateBuckets = new(StringComparer.OrdinalIgnoreCase);

    public static bool IsIpAllowed(IPAddress? remoteIp, string allowlist)
    {
        if (string.IsNullOrWhiteSpace(allowlist)) return true;
        if (remoteIp is null) return false;
        var ip = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;
        var tokens = allowlist.Split(new[] { ',', ';', '\n', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0) return true;

        foreach (var token in tokens)
        {
            if (token.Equals("lan", StringComparison.OrdinalIgnoreCase))
            {
                if (IsPrivateOrLoopback(ip)) return true;
                continue;
            }
            if (token.Contains('/'))
            {
                if (MatchesCidr(ip, token)) return true;
            }
            else if (IPAddress.TryParse(token, out var exact))
            {
                var norm = exact.IsIPv4MappedToIPv6 ? exact.MapToIPv4() : exact;
                if (ip.Equals(norm)) return true;
            }
        }
        return false;
    }

    public static bool IsPrivateOrLoopback(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10
                   || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                   || (b[0] == 192 && b[1] == 168)
                   || (b[0] == 169 && b[1] == 254)
                   || (b[0] == 100 && b[1] >= 64 && b[1] <= 127); // CGNAT / Tailscale
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80);
        }
        return false;
    }

    public static bool MatchesCidr(IPAddress ip, string cidr)
    {
        var parts = cidr.Split('/', 2);
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var net) || !int.TryParse(parts[1], out var prefixLen))
            return false;
        if (net.IsIPv4MappedToIPv6) net = net.MapToIPv4();
        if (ip.AddressFamily != net.AddressFamily) return false;
        var ipBytes = ip.GetAddressBytes();
        var netBytes = net.GetAddressBytes();
        var maxBits = ipBytes.Length * 8;
        if (prefixLen < 0 || prefixLen > maxBits) return false;
        var fullBytes = prefixLen / 8;
        var remBits = prefixLen % 8;
        for (var i = 0; i < fullBytes; i++)
            if (ipBytes[i] != netBytes[i]) return false;
        if (remBits > 0)
        {
            var mask = (byte)(0xFF << (8 - remBits));
            if ((ipBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask)) return false;
        }
        return true;
    }

    private static long _lastRateSweepMs;

    public static bool TryConsumeRateLimit(string subdomain, IPAddress? remoteIp, int limitPerMinute)
    {
        if (limitPerMinute <= 0) return true;
        var key = $"{subdomain}:{remoteIp?.ToString() ?? "unknown"}";
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var cutoff = nowMs - 60_000;

        // Periodically evict stale IP buckets so internet-facing portals never leak memory.
        var lastSweep = Interlocked.Read(ref _lastRateSweepMs);
        if (RateBuckets.Count > 256 && nowMs - lastSweep > 60_000
            && Interlocked.CompareExchange(ref _lastRateSweepMs, nowMs, lastSweep) == lastSweep)
        {
            foreach (var kv in RateBuckets)
            {
                lock (kv.Value)
                {
                    while (kv.Value.Count > 0 && kv.Value.Peek() < cutoff)
                        kv.Value.Dequeue();
                    if (kv.Value.Count == 0)
                        RateBuckets.TryRemove(kv.Key, out _);
                }
            }
        }

        var queue = RateBuckets.GetOrAdd(key, _ => new Queue<long>());
        lock (queue)
        {
            while (queue.Count > 0 && queue.Peek() < cutoff)
                queue.Dequeue();
            if (queue.Count >= limitPerMinute)
                return false;
            queue.Enqueue(nowMs);
            return true;
        }
    }
}

/// <summary>
/// Optional synthetic uptime monitor for Portal apps (off by default). Keeps an in-memory rolling window
/// of probe samples per opted-in app and emits <c>app.down</c> / <c>app.recovered</c> webhooks on state changes.
/// </summary>
public sealed class PortalUptimeMonitor : BackgroundService
{
    public const string ConfigKey = "portal.uptime";
    private const int MaxSamplesPerApp = 48;

    private readonly SqliteWalStore _store;
    private readonly IHttpClientFactory _http;
    private readonly IEventNotifier _notifier;
    private readonly PortalProxyConfigurator _configurator;
    private readonly ILogger<PortalUptimeMonitor> _log;
    private readonly ConcurrentDictionary<string, List<PortalUptimeSample>> _samples = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, bool> _lastState = new(StringComparer.OrdinalIgnoreCase);

    public PortalUptimeMonitor(
        SqliteWalStore store,
        IHttpClientFactory http,
        IEventNotifier notifier,
        PortalProxyConfigurator configurator,
        ILogger<PortalUptimeMonitor> log)
    {
        _store = store;
        _http = http;
        _notifier = notifier;
        _configurator = configurator;
        _log = log;
    }

    public Task<PortalUptimeConfig> GetConfigAsync(CancellationToken ct = default)
        => _store.GetConfigObjectAsync(ConfigKey, new PortalUptimeConfig(), ct);

    public async Task<PortalUptimeConfig> SaveConfigAsync(PortalUptimeConfig incoming, CancellationToken ct = default)
    {
        incoming.IntervalSeconds = Math.Clamp(incoming.IntervalSeconds <= 0 ? 60 : incoming.IntervalSeconds, 15, 3600);
        incoming.TimeoutSeconds = Math.Clamp(incoming.TimeoutSeconds <= 0 ? 5 : incoming.TimeoutSeconds, 2, 30);
        await _store.SetConfigObjectAsync(ConfigKey, incoming, ct).ConfigureAwait(false);
        return incoming;
    }

    public List<PortalAppUptimeSummary> GetSummaries()
    {
        var list = new List<PortalAppUptimeSummary>();
        foreach (var kv in _samples)
        {
            List<PortalUptimeSample> snap;
            lock (kv.Value) { snap = kv.Value.ToList(); }
            if (snap.Count == 0) continue;
            var upCount = snap.Count(s => s.Up);
            var pct = Math.Round(100.0 * upCount / snap.Count, 1);
            var last = snap[^1];
            list.Add(new PortalAppUptimeSummary(kv.Key, last.Up, pct, last.StatusCode, last.LatencyMs, last.Timestamp, snap));
        }
        return list;
    }

    public async Task<List<PortalAppUptimeSummary>> ProbeAllNowAsync(CancellationToken ct = default)
    {
        var cfg = await GetConfigAsync(ct).ConfigureAwait(false);
        var apps = await _store.GetPortalAppsAsync(ct).ConfigureAwait(false);
        var targets = apps.Where(a => a.UptimeCheckEnabled && !PortalSelf.IsSelf(a)).ToList();
        if (targets.Count == 0) return GetSummaries();

        var timeout = TimeSpan.FromSeconds(Math.Clamp(cfg.TimeoutSeconds <= 0 ? 5 : cfg.TimeoutSeconds, 2, 30));
        using var sem = new SemaphoreSlim(6);
        await Task.WhenAll(targets.Select(async app =>
        {
            await sem.WaitAsync(ct).ConfigureAwait(false);
            try { await ProbeOneAsync(app, cfg, timeout, ct).ConfigureAwait(false); }
            finally { sem.Release(); }
        })).ConfigureAwait(false);
        return GetSummaries();
    }

    private async Task ProbeOneAsync(PortalApp app, PortalUptimeConfig cfg, TimeSpan timeout, CancellationToken ct)
    {
        var targetUrl = !string.IsNullOrWhiteSpace(app.ExternalUrl)
            ? app.ExternalUrl
            : $"https://127.0.0.1:{Environment.GetEnvironmentVariable("EHDM_PORTAL_PORT") ?? "443"}/{app.Subdomain}/";

        var sw = Stopwatch.StartNew();
        var up = false;
        var status = 0;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            var client = _http.CreateClient("uptime-probe");
            using var req = new HttpRequestMessage(HttpMethod.Get, targetUrl);
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            status = (int)resp.StatusCode;
            // 2xx, 3xx, 401/403 (auth-gated app is alive) count as Up; 5xx or network error = Down.
            up = status > 0 && status < 500;
        }
        catch
        {
            up = false;
            status = 0;
        }
        sw.Stop();

        var sample = new PortalUptimeSample(DateTimeOffset.UtcNow, up, status, (int)sw.ElapsedMilliseconds);
        var bucket = _samples.GetOrAdd(app.Subdomain, _ => new List<PortalUptimeSample>());
        lock (bucket)
        {
            bucket.Add(sample);
            if (bucket.Count > MaxSamplesPerApp)
                bucket.RemoveRange(0, bucket.Count - MaxSamplesPerApp);
        }

        if (_lastState.TryGetValue(app.Subdomain, out var prev) && prev != up)
        {
            if (!up && cfg.NotifyOnDown)
                await _notifier.NotifyAsync("app.down", $"Portal app '{app.Name}' is DOWN",
                    $"Synthetic probe failed for {app.Subdomain} (HTTP {status}, {sample.LatencyMs}ms).", ct).ConfigureAwait(false);
            else if (up && cfg.NotifyOnRecover)
                await _notifier.NotifyAsync("app.recovered", $"Portal app '{app.Name}' RECOVERED",
                    $"Synthetic probe recovered for {app.Subdomain} (HTTP {status}, {sample.LatencyMs}ms).", ct).ConfigureAwait(false);
        }
        _lastState[app.Subdomain] = up;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            var delaySec = 60;
            try
            {
                var cfg = await GetConfigAsync(stoppingToken).ConfigureAwait(false);
                delaySec = Math.Clamp(cfg.IntervalSeconds <= 0 ? 60 : cfg.IntervalSeconds, 15, 3600);
                if (cfg.Enabled)
                    await ProbeAllNowAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogWarning(ex, "PortalUptimeMonitor tick error.");
            }

            try { await Task.Delay(TimeSpan.FromSeconds(delaySec), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }
}
