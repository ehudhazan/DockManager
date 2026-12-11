// File: src/eh.DockManager.Server/Portal/PortalSelf.cs
using System.Net;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Portal;

/// <summary>
/// Identifies DockManager's own catalogue entry — the portal app that points at DockManager's own
/// container. Deleting it would remove the tile that opens the management interface, so the landing
/// flag, the REST delete endpoint and the MCP <c>delete_portal_app</c> tool all consult this single
/// rule.
/// </summary>
public static class PortalSelf
{
    /// <summary>
    /// True when <paramref name="app"/> is DockManager itself. Matched by <c>EHDM_SELF_CONTAINER</c>
    /// (container name or subdomain), by the container id against the running host name, or by the
    /// container name.
    /// </summary>
    public static bool IsSelf(PortalApp app)
    {
        var selfHost = Environment.MachineName;
        var selfOverride = Environment.GetEnvironmentVariable("EHDM_SELF_CONTAINER");
        return
            (selfOverride is { Length: > 0 } &&
             (string.Equals(app.ContainerName, selfOverride, StringComparison.OrdinalIgnoreCase) ||
              string.Equals(app.Subdomain, selfOverride, StringComparison.OrdinalIgnoreCase))) ||
            (!string.IsNullOrWhiteSpace(app.ContainerId) &&
             app.ContainerId.StartsWith(selfHost, StringComparison.OrdinalIgnoreCase)) ||
            string.Equals(app.ContainerName, selfHost, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// True for short-lived internal DockManager helper containers (such as detached self-update
    /// containers <c>eh-dockmanager-updater-*</c>, temporary pre-cutover backup renames
    /// <c>*__old_*</c>, or containers tagged with <c>eh.dockmanager.internal</c>) that must never
    /// be auto-discovered or offered as Portal apps.
    /// </summary>
    public static bool IsInternalEphemeralContainer(
        string? containerName,
        IReadOnlyDictionary<string, string>? labels = null)
    {
        if (labels is not null
            && labels.TryGetValue("eh.dockmanager.internal", out var internalKind)
            && !string.IsNullOrWhiteSpace(internalKind))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(containerName))
            return false;

        var clean = containerName.Trim().TrimStart('/');
        return clean.StartsWith("eh-dockmanager-updater-", StringComparison.OrdinalIgnoreCase)
               || clean.StartsWith("eh-dockmanager-mstat-", StringComparison.OrdinalIgnoreCase)
               || clean.Contains("__old_", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// Resolves and parses hostnames for proxied portal applications. When the portal domain is
/// itself a subdomain (3+ DNS labels, e.g. <c>ehapdm.duckdns.org</c>), apps are addressed as
/// <c>&lt;app&gt;-&lt;portalDomain&gt;</c> (<c>app-ehapdm.duckdns.org</c>) instead of a nested
/// sub-subdomain (<c>app.ehapdm.duckdns.org</c>).
/// </summary>
public static class PortalHostHelper
{
    public static bool UsesHyphenHost(string? portalDomain)
    {
        if (string.IsNullOrWhiteSpace(portalDomain)) return false;
        var clean = portalDomain.Trim().Trim('.');
        if (IPAddress.TryParse(clean, out _)) return false;
        return clean.Split('.', StringSplitOptions.RemoveEmptyEntries).Length >= 3;
    }

    public static string AppHost(string subdomain, string portalDomain)
    {
        var clean = (portalDomain ?? string.Empty).Trim().Trim('.');
        return UsesHyphenHost(clean) ? $"{subdomain}-{clean}" : $"{subdomain}.{clean}";
    }

    public static string[] MatchHosts(string subdomain, string portalDomain)
    {
        var clean = (portalDomain ?? string.Empty).Trim().Trim('.');
        var primary = AppHost(subdomain, clean);
        var dotHost = $"{subdomain}.{clean}";
        return string.Equals(primary, dotHost, StringComparison.OrdinalIgnoreCase)
            ? new[] { primary }
            : new[] { primary, dotHost };
    }

    public static bool TryExtractSubdomain(string? requestHost, string? portalDomain, out string subdomain)
    {
        subdomain = string.Empty;
        if (string.IsNullOrWhiteSpace(requestHost) || string.IsNullOrWhiteSpace(portalDomain)) return false;
        var host = requestHost.Trim().Trim('.');
        var domain = portalDomain.Trim().Trim('.');

        var hyphenSuffix = "-" + domain;
        if (host.EndsWith(hyphenSuffix, StringComparison.OrdinalIgnoreCase) && host.Length > hyphenSuffix.Length)
        {
            var prefix = host[..^hyphenSuffix.Length];
            if (!prefix.Contains('.'))
            {
                subdomain = prefix;
                return true;
            }
        }

        var dotSuffix = "." + domain;
        if (host.EndsWith(dotSuffix, StringComparison.OrdinalIgnoreCase) && host.Length > dotSuffix.Length)
        {
            subdomain = host[..^dotSuffix.Length];
            return true;
        }

        return false;
    }

    public static string[] DefaultDnsSans(string portalDomain)
    {
        var clean = (portalDomain ?? string.Empty).Trim().Trim('.');
        var sans = new List<string> { "localhost", "*." + clean, clean };
        if (UsesHyphenHost(clean))
        {
            var dotIdx = clean.IndexOf('.');
            if (dotIdx > 0 && dotIdx < clean.Length - 1)
                sans.Add("*." + clean[(dotIdx + 1)..]);
        }
        return sans.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static readonly string[] ReservedPrefixes =
    {
        "api", "ws", "mcp", "assets", ".well-known", "_dm"
    };

    public static bool IsDockManagerOwnPath(string? path)
    {
        if (string.IsNullOrEmpty(path) || path == "/") return true;
        var trimmed = path.TrimStart('/');
        if (trimmed.Length == 0) return true;
        var firstSeg = trimmed.Split('/', 2)[0];
        if (ReservedPrefixes.Any(p => string.Equals(firstSeg, p, StringComparison.OrdinalIgnoreCase)))
            return true;
        return firstSeg is "index.html" or "manifest.webmanifest" or "sw.js" or "robots.txt"
            or "favicon.ico" or "apple-touch-icon.png"
            || firstSeg.StartsWith("icon", StringComparison.OrdinalIgnoreCase);
    }

    public static string? ExtractPathSubdomain(string? path)
    {
        if (IsDockManagerOwnPath(path)) return null;
        var seg = path!.TrimStart('/').Split('/', 2)[0];
        return string.IsNullOrWhiteSpace(seg) ? null : seg;
    }

    public static bool ShouldBypassStaticFiles(string? requestHost, string? requestPath,
        string? portalDomain, IReadOnlyList<Yarp.ReverseProxy.Configuration.RouteConfig> routes)
    {
        if (TryExtractSubdomain(requestHost, portalDomain, out _))
            return true;

        var pathSub = ExtractPathSubdomain(requestPath);
        if (pathSub is null)
            return false;

        var expectedRouteId = "portal-path-" + pathSub;
        for (int i = 0; i < routes.Count; i++)
        {
            if (string.Equals(routes[i].RouteId, expectedRouteId, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}
